package darwin

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	defaultRedisTimeout = 2 * time.Second
	maxRESPBulkBytes    = 1 << 20 // 1 MiB RESP2 Bulk String 上限防 OOM
	redlockUnlockScript = `if redis.call("get", KEYS[1]) == ARGV[1] then return redis.call("del", KEYS[1]) else return 0 end`
)

// RedisNodeConfig 配置单个 Redis 节点（支持注入自定义 DialContext 以便测试）。
type RedisNodeConfig struct {
	Addr        string
	Password    string
	DB          int
	DialContext func(ctx context.Context, network, addr string) (net.Conn, error)
}

// RedisRedlock 基于纯 Go 标准库 RESP2 协议实现标准多节点 Redlock 分布式互斥锁。
type RedisRedlock struct {
	nodes       []RedisNodeConfig
	dialTimeout time.Duration
}

// NewRedisRedlock 创建多节点 Redlock 客户端。
func NewRedisRedlock(nodes []RedisNodeConfig) (*RedisRedlock, error) {
	if len(nodes) == 0 {
		return nil, errors.New("redis redlock requires at least 1 node")
	}
	copied := make([]RedisNodeConfig, 0, len(nodes))
	for _, n := range nodes {
		if strings.TrimSpace(n.Addr) == "" {
			return nil, errors.New("redis node addr cannot be empty")
		}
		copied = append(copied, n)
	}
	return &RedisRedlock{
		nodes:       copied,
		dialTimeout: defaultRedisTimeout,
	}, nil
}

func (r *RedisRedlock) TryAcquire(ctx context.Context, key string, ttl time.Duration) (LockLease, bool, error) {
	if strings.TrimSpace(key) == "" {
		return nil, false, errors.New("lock key is required")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if ttl <= 0 {
		ttl = 5 * time.Second
	}

	token := newRedlockToken()
	ttlMS := ttl.Milliseconds()
	if ttlMS <= 0 {
		ttlMS = 1
	}

	start := time.Now()
	quorum := len(r.nodes)/2 + 1

	type nodeOutcome struct {
		node RedisNodeConfig
		ok   bool
		err  error
	}
	outcomes := make([]nodeOutcome, len(r.nodes))
	var wg sync.WaitGroup
	for i, node := range r.nodes {
		wg.Add(1)
		go func(idx int, n RedisNodeConfig) {
			defer wg.Done()
			ok, err := r.lockNode(ctx, n, key, token, ttlMS)
			outcomes[idx] = nodeOutcome{node: n, ok: ok, err: err}
		}(i, node)
	}
	wg.Wait()

	var acquiredNodes []RedisNodeConfig
	var nodeErrs []error
	for _, out := range outcomes {
		if out.err != nil {
			nodeErrs = append(nodeErrs, out.err)
		} else if out.ok {
			acquiredNodes = append(acquiredNodes, out.node)
		}
	}

	elapsed := time.Since(start)
	drift := time.Duration(float64(ttl)*0.01) + 2*time.Millisecond
	validity := ttl - elapsed - drift

	if len(acquiredNodes) >= quorum && validity > 0 {
		return &redlockLease{
			redlock:   r,
			key:       key,
			token:     token,
			nodes:     acquiredNodes,
			expiresAt: time.Now().UTC().Add(validity),
		}, true, nil
	}

	// 未达成多数派或有效时间不足：立即回滚释放已抢占节点
	for _, node := range acquiredNodes {
		_ = r.unlockNode(context.Background(), node, key, token)
	}
	// 若因网络/鉴权故障导致可用节点数不足以达成多数派，返回明确错误而非误判为正常锁竞争
	healthyNodes := len(r.nodes) - len(nodeErrs)
	if healthyNodes < quorum && len(nodeErrs) > 0 {
		return nil, false, fmt.Errorf("redlock quorum unreachable (%d/%d nodes failed): %w", len(nodeErrs), len(r.nodes), errors.Join(nodeErrs...))
	}
	return nil, false, nil
}

func (r *RedisRedlock) lockNode(ctx context.Context, node RedisNodeConfig, key, token string, ttlMS int64) (bool, error) {
	c, err := r.dialNode(ctx, node)
	if err != nil {
		return false, err
	}
	defer c.Close()

	resp, err := c.do(ctx, "SET", key, token, "NX", "PX", strconv.FormatInt(ttlMS, 10))
	if err != nil {
		return false, err
	}
	return resp.kind == '+' && strings.EqualFold(resp.str, "OK"), nil
}

func (r *RedisRedlock) unlockNode(ctx context.Context, node RedisNodeConfig, key, token string) error {
	c, err := r.dialNode(ctx, node)
	if err != nil {
		return err
	}
	defer c.Close()

	_, err = c.do(ctx, "EVAL", redlockUnlockScript, "1", key, token)
	return err
}

func (r *RedisRedlock) dialNode(ctx context.Context, node RedisNodeConfig) (*respConn, error) {
	dialFn := node.DialContext
	if dialFn == nil {
		d := &net.Dialer{Timeout: r.dialTimeout}
		dialFn = d.DialContext
	}
	dialCtx, cancel := context.WithTimeout(ctx, r.dialTimeout)
	defer cancel()

	nc, err := dialFn(dialCtx, "tcp", node.Addr)
	if err != nil {
		return nil, err
	}
	rc := &respConn{
		nc: nc,
		r:  bufio.NewReaderSize(nc, 4096),
		w:  bufio.NewWriterSize(nc, 4096),
	}
	if node.Password != "" {
		if _, err := rc.do(ctx, "AUTH", node.Password); err != nil {
			_ = nc.Close()
			return nil, err
		}
	}
	if node.DB > 0 {
		if _, err := rc.do(ctx, "SELECT", strconv.Itoa(node.DB)); err != nil {
			_ = nc.Close()
			return nil, err
		}
	}
	return rc, nil
}

type redlockLease struct {
	redlock   *RedisRedlock
	key       string
	token     string
	nodes     []RedisNodeConfig
	expiresAt time.Time
	once      sync.Once
}

func (l *redlockLease) Key() string          { return l.key }
func (l *redlockLease) ExpiresAt() time.Time { return l.expiresAt }

func (l *redlockLease) Release(ctx context.Context) error {
	var errs []error
	l.once.Do(func() {
		if ctx == nil {
			ctx = context.Background()
		}
		for _, n := range l.nodes {
			if err := l.redlock.unlockNode(ctx, n, l.key, l.token); err != nil {
				errs = append(errs, err)
			}
		}
	})
	return errors.Join(errs...)
}

type respConn struct {
	nc net.Conn
	r  *bufio.Reader
	w  *bufio.Writer
}

func (c *respConn) Close() error { return c.nc.Close() }

type respValue struct {
	kind   byte
	str    string
	num    int64
	isNull bool
}

func (c *respConn) do(ctx context.Context, args ...string) (respValue, error) {
	dl := time.Now().Add(defaultRedisTimeout)
	if ctxDL, ok := ctx.Deadline(); ok && ctxDL.Before(dl) {
		dl = ctxDL
	}
	_ = c.nc.SetDeadline(dl)
	defer func() { _ = c.nc.SetDeadline(time.Time{}) }()

	if _, err := fmt.Fprintf(c.w, "*%d\r\n", len(args)); err != nil {
		return respValue{}, err
	}
	for _, arg := range args {
		if _, err := fmt.Fprintf(c.w, "$%d\r\n%s\r\n", len(arg), arg); err != nil {
			return respValue{}, err
		}
	}
	if err := c.w.Flush(); err != nil {
		return respValue{}, err
	}
	return readRESPValue(c.r)
}

func readRESPValue(r *bufio.Reader) (respValue, error) {
	line, err := r.ReadString('\n')
	if err != nil {
		return respValue{}, err
	}
	if len(line) < 3 {
		return respValue{}, fmt.Errorf("malformed resp line %q", line)
	}
	kind := line[0]
	body := strings.TrimRight(line[1:], "\r\n")
	switch kind {
	case '+':
		return respValue{kind: '+', str: body}, nil
	case '-':
		return respValue{}, fmt.Errorf("redis error: %s", body)
	case ':':
		n, err := strconv.ParseInt(body, 10, 64)
		if err != nil {
			return respValue{}, err
		}
		return respValue{kind: ':', num: n}, nil
	case '$':
		n, err := strconv.Atoi(body)
		if err != nil {
			return respValue{}, err
		}
		if n < 0 {
			return respValue{kind: '$', isNull: true}, nil
		}
		if n > maxRESPBulkBytes {
			return respValue{}, fmt.Errorf("resp bulk string length %d exceeds limit %d", n, maxRESPBulkBytes)
		}
		buf := make([]byte, n+2)
		if _, err := io.ReadFull(r, buf); err != nil {
			return respValue{}, err
		}
		if buf[n] != '\r' || buf[n+1] != '\n' {
			return respValue{}, errors.New("malformed resp bulk string terminator")
		}
		return respValue{kind: '$', str: string(buf[:n])}, nil
	default:
		return respValue{}, fmt.Errorf("unsupported resp prefix %q", kind)
	}
}

func newRedlockToken() string {
	var raw [12]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return fmt.Sprintf("rl-%d", time.Now().UnixNano())
	}
	return hex.EncodeToString(raw[:])
}
