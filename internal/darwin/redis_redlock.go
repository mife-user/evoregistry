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
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	defaultRedisTimeout = 2 * time.Second
	maxRESPBulkBytes    = 1 << 20 // 1 MiB RESP2 Bulk String 上限防 OOM
	maxRESPLineBytes    = 64 * 1024
	redlockUnlockScript = `if redis.call("get", KEYS[1]) == ARGV[1] then return redis.call("del", KEYS[1]) else return 0 end`
	redlockRenewScript  = `if redis.call("get", KEYS[1]) == ARGV[1] then return redis.call("pexpire", KEYS[1], ARGV[2]) else return 0 end`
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

func canonicalRedisNodeKey(addr string) (string, error) {
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return "", fmt.Errorf("invalid redis node addr %q: %w", addr, err)
	}
	host = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
	if host == "" {
		return "", fmt.Errorf("invalid redis node addr %q: empty host", addr)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port <= 0 || port > 65535 {
		return "", fmt.Errorf("invalid redis node port %q in %q", portStr, addr)
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		host = ip.Unmap().String()
	} else if host == "localhost" {
		host = "127.0.0.1"
	}
	return net.JoinHostPort(host, strconv.Itoa(port)), nil
}

// NewRedisRedlock 创建多节点 Redlock 客户端。
func NewRedisRedlock(nodes []RedisNodeConfig) (*RedisRedlock, error) {
	if len(nodes) == 0 {
		return nil, errors.New("redis redlock requires at least 1 node")
	}
	seen := make(map[string]struct{}, len(nodes))
	copied := make([]RedisNodeConfig, 0, len(nodes))
	for _, n := range nodes {
		addr := strings.TrimSpace(n.Addr)
		if addr == "" {
			return nil, errors.New("redis node addr cannot be empty")
		}
		if n.DB < 0 {
			return nil, fmt.Errorf("redis node db must be non-negative, got %d", n.DB)
		}
		key, err := canonicalRedisNodeKey(addr)
		if err != nil {
			return nil, err
		}
		if _, dup := seen[key]; dup {
			return nil, fmt.Errorf("duplicate redis redlock node %s", addr)
		}
		seen[key] = struct{}{}
		n.Addr = addr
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

	token, err := newRedlockToken()
	if err != nil {
		return nil, false, err
	}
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

	acquiredCount := 0
	var nodeErrs []error
	for _, out := range outcomes {
		if out.err != nil {
			nodeErrs = append(nodeErrs, out.err)
		} else if out.ok {
			acquiredCount++
		}
	}

	elapsed := time.Since(start)
	drift := time.Duration(float64(ttl)*0.01) + 2*time.Millisecond
	validity := ttl - elapsed - drift

	if acquiredCount >= quorum && validity > 0 {
		nodesCopy := append([]RedisNodeConfig(nil), r.nodes...)
		return &redlockLease{
			redlock:   r,
			key:       key,
			token:     token,
			nodes:     nodesCopy,
			released:  make([]bool, len(nodesCopy)),
			expiresAt: time.Now().UTC().Add(validity),
		}, true, nil
	}

	// 未达成多数派或有效时间不足：向全部节点并行回滚释放（防止 SET 响应超时但服务端已落锁）
	rbCtx, rbCancel := context.WithTimeout(context.Background(), r.dialTimeout)
	defer rbCancel()
	var rbWG sync.WaitGroup
	for _, node := range r.nodes {
		rbWG.Add(1)
		go func(n RedisNodeConfig) {
			defer rbWG.Done()
			_ = r.unlockNode(rbCtx, n, key, token)
		}(node)
	}
	rbWG.Wait()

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

	resp, err := c.do(ctx, "EVAL", redlockUnlockScript, "1", key, token)
	if err != nil {
		return err
	}
	if resp.kind != ':' {
		return fmt.Errorf("unexpected redis unlock response kind %q", resp.kind)
	}
	return nil
}

func (r *RedisRedlock) dialNode(ctx context.Context, node RedisNodeConfig) (*respConn, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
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

	mu       sync.Mutex
	closing  bool
	released []bool
}

func (r *RedisRedlock) renewNode(ctx context.Context, node RedisNodeConfig, key, token string, ttlMS int64) (bool, error) {
	c, err := r.dialNode(ctx, node)
	if err != nil {
		return false, err
	}
	defer c.Close()

	resp, err := c.do(ctx, "EVAL", redlockRenewScript, "1", key, token, strconv.FormatInt(ttlMS, 10))
	if err != nil {
		return false, err
	}
	if resp.kind != ':' {
		return false, fmt.Errorf("unexpected redis renew response kind %q", resp.kind)
	}
	return resp.num == 1, nil
}

func (l *redlockLease) Key() string { return l.key }

func (l *redlockLease) ExpiresAt() time.Time {
	l.mu.Lock()
	exp := l.expiresAt
	l.mu.Unlock()
	return exp
}

func (l *redlockLease) Renew(ctx context.Context, ttl time.Duration) error {
	if ttl <= 0 {
		ttl = defaultLockTTL
	}
	if ctx == nil {
		ctx = context.Background()
	}
	l.mu.Lock()
	if l.closing {
		l.mu.Unlock()
		return ErrLeaseLost
	}
	l.mu.Unlock()

	ttlMS := ttl.Milliseconds()
	if ttlMS <= 0 {
		ttlMS = 1
	}
	start := time.Now()
	quorum := len(l.nodes)/2 + 1
	results := make([]bool, len(l.nodes))
	var wg sync.WaitGroup
	for i, node := range l.nodes {
		wg.Add(1)
		go func(idx int, n RedisNodeConfig) {
			defer wg.Done()
			ok, err := l.redlock.renewNode(ctx, n, l.key, l.token, ttlMS)
			if err == nil && ok {
				results[idx] = true
			}
		}(i, node)
	}
	wg.Wait()

	renewed := 0
	for _, ok := range results {
		if ok {
			renewed++
		}
	}
	elapsed := time.Since(start)
	drift := time.Duration(float64(ttl)*0.01) + 2*time.Millisecond
	validity := ttl - elapsed - drift
	if renewed < quorum || validity <= 0 {
		// 部分节点续租成功但未达成多数派/有效时间耗尽：并行回滚解锁全部节点避免泄漏 TTL
		rbCtx, rbCancel := context.WithTimeout(context.WithoutCancel(ctx), l.redlock.dialTimeout)
		var rbWG sync.WaitGroup
		for _, node := range l.nodes {
			rbWG.Add(1)
			go func(n RedisNodeConfig) {
				defer rbWG.Done()
				_ = l.redlock.unlockNode(rbCtx, n, l.key, l.token)
			}(node)
		}
		rbWG.Wait()
		rbCancel()
		return ErrLeaseLost
	}
	l.mu.Lock()
	if l.closing {
		l.mu.Unlock()
		return ErrLeaseLost
	}
	l.expiresAt = time.Now().UTC().Add(validity)
	l.mu.Unlock()
	return nil
}

func (l *redlockLease) Release(ctx context.Context) error {
	if ctx == nil {
		ctx = context.Background()
	}
	unlockCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
	defer cancel()

	l.mu.Lock()
	l.closing = true
	var pending []int
	for i := range l.nodes {
		if !l.released[i] {
			pending = append(pending, i)
		}
	}
	l.mu.Unlock()
	if len(pending) == 0 {
		return nil
	}

	errs := make([]error, len(pending))
	var wg sync.WaitGroup
	for pos, idx := range pending {
		wg.Add(1)
		go func(p, nodeIdx int) {
			defer wg.Done()
			errs[p] = l.redlock.unlockNode(unlockCtx, l.nodes[nodeIdx], l.key, l.token)
		}(pos, idx)
	}
	wg.Wait()

	var joined []error
	l.mu.Lock()
	for pos, idx := range pending {
		if errs[pos] == nil {
			l.released[idx] = true
		} else {
			joined = append(joined, errs[pos])
		}
	}
	l.mu.Unlock()
	return errors.Join(joined...)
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
	if err := ctx.Err(); err != nil {
		return respValue{}, err
	}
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

func readRESPLineBounded(r *bufio.Reader, maxBytes int) (string, error) {
	var out []byte
	for {
		frag, err := r.ReadSlice('\n')
		if len(frag) > 0 {
			if len(frag) > maxBytes-len(out) {
				return "", fmt.Errorf("resp protocol line exceeds maximum allowed size (%d bytes)", maxBytes)
			}
			out = append(out, frag...)
		}
		if err == nil {
			return string(out), nil
		}
		if errors.Is(err, bufio.ErrBufferFull) {
			continue
		}
		return "", err
	}
}

func readRESPValue(r *bufio.Reader) (respValue, error) {
	line, err := readRESPLineBounded(r, maxRESPLineBytes)
	if err != nil {
		return respValue{}, err
	}
	if len(line) < 3 || !strings.HasSuffix(line, "\r\n") {
		return respValue{}, fmt.Errorf("malformed resp line %q", line)
	}
	kind := line[0]
	body := line[1 : len(line)-2]
	switch kind {
	case '+':
		return respValue{kind: '+', str: body}, nil
	case '-':
		return respValue{}, fmt.Errorf("redis error: %s", body)
	case ':':
		n, err := parseStrictRESPInt64(body)
		if err != nil {
			return respValue{}, err
		}
		return respValue{kind: ':', num: n}, nil
	case '$':
		n, err := parseStrictRESPBulkLen(body)
		if err != nil {
			return respValue{}, err
		}
		if n == -1 {
			return respValue{kind: '$', isNull: true}, nil
		}
		if n > maxRESPBulkBytes {
			return respValue{}, fmt.Errorf("resp bulk string length %d exceeds limit %d", n, maxRESPBulkBytes)
		}
		buf, err := readRESPExactChunked(r, n+2)
		if err != nil {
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

func parseStrictRESPInt64(s string) (int64, error) {
	if s == "" || s[0] == '+' || s == "-0" {
		return 0, fmt.Errorf("invalid resp integer %q", s)
	}
	digits := s
	if s[0] == '-' {
		digits = s[1:]
		if digits == "" {
			return 0, fmt.Errorf("invalid resp integer %q", s)
		}
	}
	for i := 0; i < len(digits); i++ {
		if digits[i] < '0' || digits[i] > '9' {
			return 0, fmt.Errorf("invalid resp integer %q", s)
		}
	}
	return strconv.ParseInt(s, 10, 64)
}

func parseStrictRESPBulkLen(s string) (int, error) {
	if s == "-1" {
		return -1, nil
	}
	if s == "" {
		return 0, fmt.Errorf("invalid resp bulk string length %q", s)
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return 0, fmt.Errorf("invalid resp bulk string length %q", s)
		}
	}
	n, err := strconv.Atoi(s)
	if err != nil || n < 0 {
		return 0, fmt.Errorf("invalid resp bulk string length %q", s)
	}
	return n, nil
}

const respReadChunkBytes = 32 * 1024

func readRESPExactChunked(r io.Reader, n int) ([]byte, error) {
	if n <= respReadChunkBytes {
		buf := make([]byte, n)
		if _, err := io.ReadFull(r, buf); err != nil {
			return nil, err
		}
		return buf, nil
	}
	out := make([]byte, 0, respReadChunkBytes)
	var scratch [respReadChunkBytes]byte
	remaining := n
	for remaining > 0 {
		want := remaining
		if want > len(scratch) {
			want = len(scratch)
		}
		got, err := io.ReadFull(r, scratch[:want])
		if err != nil {
			return nil, err
		}
		out = append(out, scratch[:got]...)
		remaining -= got
	}
	return out, nil
}

func newRedlockToken() (string, error) {
	var raw [16]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", fmt.Errorf("generate redlock token: %w", err)
	}
	return hex.EncodeToString(raw[:]), nil
}
