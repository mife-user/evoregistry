package pgwire

import (
	"bufio"
	"bytes"
	"context"
	"crypto/md5"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"database/sql/driver"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// DriverName 是注册到 database/sql 的纯 Go MIT PostgreSQL v3 驱动名称。
const DriverName = "evoregistry-pg"

const (
	pgProtoV3       uint32 = 196608 // (3 << 16) | 0
	pgSSLRequest    uint32 = 80877103
	pgCancelRequest uint32 = 80877102
	maxFrameBytes   int    = 64 << 20 // 64 MiB 单帧上限防 OOM
	maxAuthFrameBytes int  = 64 << 10 // 握手期单帧上限 64 KiB 防未认证预分配 OOM
	maxAuthAuxFrames  int  = 256
	maxColumns      int    = 1664     // PostgreSQL 最大列数硬限
	maxResultRows   int    = 100000
	maxResultBytes  int64  = 64 << 20
)

func init() {
	sql.Register(DriverName, &Driver{})
}

// OpenDB 解析 DSN 并打开基于纯 Go PostgreSQL v3 线协议的 *sql.DB 连接池。
func OpenDB(dsn string) (*sql.DB, error) {
	return OpenDBWithDialer(dsn, nil)
}

// OpenDBWithDialer 允许自定义底层 DialContext（例如注入内存 net.Pipe 或自定义代理隧道）。
func OpenDBWithDialer(dsn string, dialFn func(ctx context.Context, network, addr string) (net.Conn, error)) (*sql.DB, error) {
	cfg, err := ParseDSN(dsn)
	if err != nil {
		return nil, err
	}
	return sql.OpenDB(&Connector{cfg: cfg, DialContext: dialFn}), nil
}

// PGError 表示 PostgreSQL 服务端返回的 ErrorResponse ('E') 结构化错误。
type PGError struct {
	Severity   string
	Code       string
	Message    string
	Detail     string
	Constraint string
}

func (e *PGError) Error() string {
	if e.Code != "" {
		return fmt.Sprintf("postgres (%s): %s", e.Code, e.Message)
	}
	return "postgres: " + e.Message
}

// Driver 实现 database/sql/driver.Driver 与 DriverContext。
type Driver struct{}

func (d *Driver) Open(dsn string) (driver.Conn, error) {
	cfg, err := ParseDSN(dsn)
	if err != nil {
		return nil, err
	}
	return dialAndHandshake(context.Background(), cfg, nil)
}

func (d *Driver) OpenConnector(dsn string) (driver.Connector, error) {
	cfg, err := ParseDSN(dsn)
	if err != nil {
		return nil, err
	}
	return &Connector{cfg: cfg}, nil
}

// Connector 实现 database/sql/driver.Connector。
type Connector struct {
	cfg         Config
	DialContext func(ctx context.Context, network, addr string) (net.Conn, error)
}

func (c *Connector) Connect(ctx context.Context) (driver.Conn, error) {
	return dialAndHandshake(ctx, c.cfg, c.DialContext)
}

func (c *Connector) Driver() driver.Driver {
	return &Driver{}
}

type columnMeta struct {
	name string
	oid  uint32
}

// Conn 实现 PostgreSQL v3 线协议单连接。
type Conn struct {
	mu            sync.Mutex
	cfg           Config
	dialFn        func(ctx context.Context, network, addr string) (net.Conn, error)
	nc            net.Conn
	r             *bufio.Reader
	w             *bufio.Writer
	backendPID    uint32
	backendSecret uint32
	cancelActive  atomic.Bool
	txStatus      byte
	closed        bool
	bad           bool
	inTx          bool
}

func dialAndHandshake(ctx context.Context, cfg Config, dialFn func(ctx context.Context, network, addr string) (net.Conn, error)) (*Conn, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if dialFn == nil {
		dialer := &net.Dialer{Timeout: cfg.ConnectTimeout}
		dialFn = dialer.DialContext
	}
	nc, err := dialFn(ctx, "tcp", cfg.Address())
	if err != nil {
		return nil, fmt.Errorf("dial postgres %s: %w", cfg.Address(), err)
	}

	c := &Conn{
		cfg:      cfg,
		dialFn:   dialFn,
		nc:       nc,
		r:        bufio.NewReaderSize(nc, 16*1024),
		w:        bufio.NewWriterSize(nc, 16*1024),
		txStatus: 'I',
	}

	cleanup := func() {
		_ = nc.Close()
	}

	stop := c.armDeadline(ctx, cfg.ConnectTimeout)
	defer stop()

	if cfg.SSLMode != "disable" {
		upgraded, err := c.negotiateTLS()
		if err != nil {
			cleanup()
			return nil, err
		}
		c.nc = upgraded
		c.r = bufio.NewReaderSize(upgraded, 16*1024)
		c.w = bufio.NewWriterSize(upgraded, 16*1024)
	}

	if err := c.sendStartup(); err != nil {
		cleanup()
		return nil, err
	}
	if err := c.authenticate(); err != nil {
		cleanup()
		return nil, err
	}
	return c, nil
}

func (c *Conn) armDeadline(ctx context.Context, fallbackTimeout time.Duration) func() {
	// 提前快照底层 net.Conn，防止 negotiateTLS() 覆写 c.nc 与 AfterFunc 回调产生数据竞态
	nc := c.nc
	var dlMu sync.Mutex
	stopped := false
	var deadline time.Time
	if dl, ok := ctx.Deadline(); ok {
		deadline = dl
	} else if fallbackTimeout > 0 {
		deadline = time.Now().Add(fallbackTimeout)
	}
	if !deadline.IsZero() {
		_ = nc.SetDeadline(deadline)
	}
	cancelStop := context.AfterFunc(ctx, func() {
		dlMu.Lock()
		defer dlMu.Unlock()
		if stopped {
			return
		}
		_ = nc.SetDeadline(time.Now())
	})
	return func() {
		dlMu.Lock()
		stopped = true
		cancelStop()
		_ = nc.SetDeadline(time.Time{})
		dlMu.Unlock()
	}
}

func (c *Conn) negotiateTLS() (net.Conn, error) {
	var req [8]byte
	binary.BigEndian.PutUint32(req[0:4], 8)
	binary.BigEndian.PutUint32(req[4:8], pgSSLRequest)
	if _, err := c.nc.Write(req[:]); err != nil {
		return nil, fmt.Errorf("send postgres SSLRequest: %w", err)
	}
	var resp [1]byte
	if _, err := io.ReadFull(c.nc, resp[:]); err != nil {
		return nil, fmt.Errorf("read postgres SSLRequest response: %w", err)
	}
	if resp[0] == 'N' {
		return nil, fmt.Errorf("postgres server does not support TLS (sslmode=%s)", c.cfg.SSLMode)
	}
	if resp[0] != 'S' {
		return nil, fmt.Errorf("unexpected postgres SSLRequest response %q", resp[0])
	}

	tlsCfg := &tls.Config{
		MinVersion: tls.VersionTLS12,
	}
	if net.ParseIP(c.cfg.Host) == nil {
		tlsCfg.ServerName = c.cfg.Host
	}
	var preloadedRoots *x509.CertPool
	if c.cfg.SSLRootCert != "" {
		pool, err := loadRootCAPool(c.cfg.SSLRootCert)
		if err != nil {
			return nil, err
		}
		preloadedRoots = pool
	}
	switch c.cfg.SSLMode {
	case "require":
		tlsCfg.InsecureSkipVerify = true
		if preloadedRoots != nil {
			roots := preloadedRoots
			tlsCfg.VerifyPeerCertificate = func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
				return verifyCertChainOnly(rawCerts, roots)
			}
		}
	case "verify-ca":
		tlsCfg.InsecureSkipVerify = true
		roots := preloadedRoots
		tlsCfg.VerifyPeerCertificate = func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
			return verifyCertChainOnly(rawCerts, roots)
		}
	case "verify-full":
		tlsCfg.ServerName = c.cfg.Host
		if preloadedRoots != nil {
			tlsCfg.RootCAs = preloadedRoots
		}
	default:
		return nil, fmt.Errorf("unsupported postgres sslmode %q", c.cfg.SSLMode)
	}

	tconn := tls.Client(c.nc, tlsCfg)
	if err := tconn.Handshake(); err != nil {
		return nil, fmt.Errorf("postgres TLS handshake: %w", err)
	}
	return tconn, nil
}

func loadRootCAPool(path string) (*x509.CertPool, error) {
	pemBytes, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read sslrootcert %q: %w", path, err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pemBytes) {
		return nil, fmt.Errorf("sslrootcert %q contains no valid PEM certificates", path)
	}
	return pool, nil
}

func verifyCertChainOnly(rawCerts [][]byte, roots *x509.CertPool) error {
	if len(rawCerts) == 0 {
		return errors.New("postgres tls: server presented no certificates")
	}
	certs := make([]*x509.Certificate, 0, len(rawCerts))
	for _, raw := range rawCerts {
		cert, err := x509.ParseCertificate(raw)
		if err != nil {
			return fmt.Errorf("postgres tls parse cert: %w", err)
		}
		certs = append(certs, cert)
	}
	intermediates := x509.NewCertPool()
	for _, ic := range certs[1:] {
		intermediates.AddCert(ic)
	}
	_, err := certs[0].Verify(x509.VerifyOptions{
		Roots:         roots,
		Intermediates: intermediates,
	})
	return err
}

func (c *Conn) sendStartup() error {
	var body bytes.Buffer
	_ = binary.Write(&body, binary.BigEndian, pgProtoV3)
	kv := []struct{ k, v string }{
		{"user", c.cfg.User},
		{"database", c.cfg.Database},
		{"client_encoding", "UTF8"},
		{"TimeZone", "UTC"},
	}
	if c.cfg.ApplicationName != "" {
		kv = append(kv, struct{ k, v string }{"application_name", c.cfg.ApplicationName})
	}
	if c.cfg.SearchPath != "" {
		normalized, err := validateSearchPath(c.cfg.SearchPath)
		if err != nil {
			return err
		}
		kv = append(kv, struct{ k, v string }{"options", "-c search_path=" + normalized})
	}
	for _, pair := range kv {
		if err := writeCString(&body, pair.k); err != nil {
			return err
		}
		if err := writeCString(&body, pair.v); err != nil {
			return err
		}
	}
	body.WriteByte(0)

	var hdr [4]byte
	binary.BigEndian.PutUint32(hdr[:], uint32(4+body.Len()))
	if _, err := c.w.Write(hdr[:]); err != nil {
		return err
	}
	if _, err := c.w.Write(body.Bytes()); err != nil {
		return err
	}
	return c.w.Flush()
}

type authState int

const (
	authInitial authState = iota
	authSentPassword
	authSASLInitialSent
	authSASLFinalSent
	authSASLVerified
	authCompleted
)

func (c *Conn) authenticate() error {
	var scram *scramClient
	state := authInitial
	seenKeyData := false
	auxFrames := 0
	for {
		msgType, payload, err := c.readFrameWithLimit(maxAuthFrameBytes)
		if err != nil {
			return err
		}
		switch msgType {
		case 'R': // Authentication*
			if len(payload) < 4 {
				return errors.New("postgres: truncated auth frame")
			}
			authType := binary.BigEndian.Uint32(payload[0:4])
			switch authType {
			case 0: // AuthenticationOk
				if len(payload) != 4 {
					return errors.New("postgres: invalid AuthenticationOk frame length")
				}
				if state == authSASLInitialSent || state == authSASLFinalSent {
					return errors.New("postgres: scram server skipped AuthenticationSASLFinal")
				}
				if state != authInitial && state != authSentPassword && state != authSASLVerified {
					return fmt.Errorf("postgres: unexpected AuthenticationOk in state %d", state)
				}
				state = authCompleted
			case 3: // AuthenticationCleartextPassword (仅允许 authInitial；sslmode=disable 仅供本地开发显式启用)
				if len(payload) != 4 {
					return errors.New("postgres: invalid AuthenticationCleartextPassword frame length")
				}
				if state != authInitial {
					return fmt.Errorf("postgres: rejected cleartext password downgrade in state %d", state)
				}
				if err := c.sendPasswordMessage(c.cfg.Password); err != nil {
					return err
				}
				state = authSentPassword
			case 5: // AuthenticationMD5Password
				if state != authInitial {
					return fmt.Errorf("postgres: rejected md5 password downgrade in state %d", state)
				}
				if len(payload) != 8 {
					return errors.New("postgres: invalid md5 auth frame length")
				}
				salt := payload[4:8]
				inner := md5Hex([]byte(c.cfg.Password + c.cfg.User))
				outer := md5Hex(append([]byte(inner), salt...))
				if err := c.sendPasswordMessage("md5" + outer); err != nil {
					return err
				}
				state = authSentPassword
			case 10: // AuthenticationSASL
				if state != authInitial {
					return fmt.Errorf("postgres: unexpected AuthenticationSASL in state %d", state)
				}
				mechs := parseCStrings(payload[4:])
				hasSCRAM := false
				for _, m := range mechs {
					if m == "SCRAM-SHA-256" {
						hasSCRAM = true
						break
					}
				}
				if !hasSCRAM {
					return fmt.Errorf("postgres: unsupported SASL mechanisms %v", mechs)
				}
				scram, err = newSCRAMClient(c.cfg.Password)
				if err != nil {
					return err
				}
				if err := c.sendSASLInitial("SCRAM-SHA-256", []byte(scram.clientFirstMessage())); err != nil {
					return err
				}
				state = authSASLInitialSent
			case 11: // AuthenticationSASLContinue
				if state != authSASLInitialSent || scram == nil {
					return errors.New("postgres: unexpected SASLContinue")
				}
				clientFinal, err := scram.processServerFirst(string(payload[4:]))
				if err != nil {
					return err
				}
				if err := c.sendSASLResponse([]byte(clientFinal)); err != nil {
					return err
				}
				state = authSASLFinalSent
			case 12: // AuthenticationSASLFinal
				if state != authSASLFinalSent || scram == nil {
					return errors.New("postgres: unexpected SASLFinal")
				}
				if err := scram.verifyServerFinal(string(payload[4:])); err != nil {
					return err
				}
				state = authSASLVerified
			default:
				return fmt.Errorf("postgres: unsupported auth type %d", authType)
			}
		case 'K': // BackendKeyData
			if state != authCompleted {
				return errors.New("postgres: unexpected BackendKeyData before AuthenticationOk")
			}
			if seenKeyData {
				return errors.New("postgres: duplicate BackendKeyData frame")
			}
			if len(payload) != 8 {
				return errors.New("postgres: invalid BackendKeyData frame length")
			}
			c.backendPID = binary.BigEndian.Uint32(payload[0:4])
			c.backendSecret = binary.BigEndian.Uint32(payload[4:8])
			seenKeyData = true
		case 'S', 'N':
			auxFrames++
			if auxFrames > maxAuthAuxFrames {
				return errors.New("postgres: too many auxiliary frames during startup")
			}
		case 'Z': // ReadyForQuery
			if state != authCompleted {
				return errors.New("postgres: server sent ReadyForQuery before authentication completed")
			}
			if len(payload) != 1 || (payload[0] != 'I' && payload[0] != 'T' && payload[0] != 'E') {
				return errors.New("postgres: invalid ReadyForQuery status byte")
			}
			c.txStatus = payload[0]
			c.inTx = c.txStatus == 'T' || c.txStatus == 'E'
			return nil
		case 'E':
			return parsePGError(payload)
		default:
			return fmt.Errorf("postgres: unexpected startup message %q", msgType)
		}
	}
}

func md5Hex(b []byte) string {
	sum := md5.Sum(b)
	return hex.EncodeToString(sum[:])
}

func (c *Conn) sendPasswordMessage(pw string) error {
	var body bytes.Buffer
	if err := writeCString(&body, pw); err != nil {
		return err
	}
	return c.writeAndFlush('p', body.Bytes())
}

func (c *Conn) sendSASLInitial(mech string, data []byte) error {
	var body bytes.Buffer
	if err := writeCString(&body, mech); err != nil {
		return err
	}
	_ = binary.Write(&body, binary.BigEndian, int32(len(data)))
	body.Write(data)
	return c.writeAndFlush('p', body.Bytes())
}

func (c *Conn) sendSASLResponse(data []byte) error {
	return c.writeAndFlush('p', data)
}

func (c *Conn) writeAndFlush(msgType byte, body []byte) error {
	if err := c.writeMessage(msgType, body); err != nil {
		return err
	}
	return c.w.Flush()
}

func (c *Conn) writeMessage(msgType byte, body []byte) error {
	var hdr [5]byte
	hdr[0] = msgType
	binary.BigEndian.PutUint32(hdr[1:5], uint32(4+len(body)))
	if _, err := c.w.Write(hdr[:]); err != nil {
		return err
	}
	if len(body) > 0 {
		if _, err := c.w.Write(body); err != nil {
			return err
		}
	}
	return nil
}

func (c *Conn) readFrame() (byte, []byte, error) {
	return c.readFrameWithLimit(maxFrameBytes)
}

func (c *Conn) readFrameWithLimit(limit int) (byte, []byte, error) {
	var hdr [5]byte
	if _, err := io.ReadFull(c.r, hdr[:]); err != nil {
		return 0, nil, err
	}
	msgType := hdr[0]
	rawLen := binary.BigEndian.Uint32(hdr[1:5])
	if rawLen < 4 || uint64(rawLen) > uint64(limit) {
		return 0, nil, fmt.Errorf("postgres: invalid frame length %d", rawLen)
	}
	bodyLen := int(rawLen - 4)
	if bodyLen == 0 {
		return msgType, nil, nil
	}
	payload, err := readExactChunked(c.r, bodyLen)
	if err != nil {
		return 0, nil, err
	}
	return msgType, payload, nil
}

const pgReadChunkBytes = 32 * 1024

func readExactChunked(r io.Reader, n int) ([]byte, error) {
	if n <= pgReadChunkBytes {
		buf := make([]byte, n)
		if _, err := io.ReadFull(r, buf); err != nil {
			return nil, err
		}
		return buf, nil
	}
	out := make([]byte, 0, pgReadChunkBytes)
	var scratch [pgReadChunkBytes]byte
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

func writeCString(b *bytes.Buffer, s string) error {
	if strings.ContainsRune(s, 0) {
		return errors.New("postgres: cstring value must not contain NUL byte")
	}
	b.WriteString(s)
	b.WriteByte(0)
	return nil
}

func parseCStrings(b []byte) []string {
	var out []string
	for len(b) > 0 {
		idx := bytes.IndexByte(b, 0)
		if idx < 0 {
			break
		}
		if idx > 0 {
			out = append(out, string(b[:idx]))
		}
		b = b[idx+1:]
	}
	return out
}

func parsePGError(payload []byte) *PGError {
	pgErr := &PGError{}
	i := 0
	for i < len(payload) {
		fieldType := payload[i]
		i++
		if fieldType == 0 {
			break
		}
		end := bytes.IndexByte(payload[i:], 0)
		if end < 0 {
			break
		}
		val := string(payload[i : i+end])
		i += end + 1
		switch fieldType {
		case 'S':
			pgErr.Severity = val
		case 'C':
			pgErr.Code = val
		case 'M':
			pgErr.Message = val
		case 'D':
			pgErr.Detail = val
		case 'n':
			pgErr.Constraint = val
		}
	}
	if pgErr.Message == "" {
		pgErr.Message = "unknown server error"
	}
	return pgErr
}

// Close 关闭连接，发送 Terminate ('X')。
func (c *Conn) Close() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return nil
	}
	c.closed = true
	if !c.bad && c.nc != nil {
		_ = c.nc.SetWriteDeadline(time.Now().Add(500 * time.Millisecond))
		_ = c.writeAndFlush('X', nil)
	}
	if c.nc != nil {
		return c.nc.Close()
	}
	return nil
}

// IsValid 实现 driver.Validator，供 database/sql 池复用检查。
func (c *Conn) IsValid() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return !c.closed && !c.bad
}

// ResetSession 实现 driver.SessionResetter：若连接残留脏事务（'T'/'E'）则自动执行 ROLLBACK，失败则标坏连接。
func (c *Conn) ResetSession(ctx context.Context) error {
	c.mu.Lock()
	bad := c.closed || c.bad
	dirtyTx := c.inTx || c.txStatus == 'T' || c.txStatus == 'E'
	c.mu.Unlock()
	if bad {
		return driver.ErrBadConn
	}
	if dirtyTx {
		rbCtx := ctx
		if rbCtx == nil {
			rbCtx = context.Background()
		}
		var cancel context.CancelFunc
		rbCtx, cancel = context.WithTimeout(rbCtx, 5*time.Second)
		defer cancel()
		if _, err := c.ExecContext(rbCtx, "ROLLBACK", nil); err != nil {
			c.mu.Lock()
			c.bad = true
			c.mu.Unlock()
			return driver.ErrBadConn
		}
		c.mu.Lock()
		stillDirty := c.bad || c.closed || c.txStatus != 'I'
		if stillDirty {
			c.bad = true
		} else {
			c.inTx = false
		}
		c.mu.Unlock()
		if stillDirty {
			return driver.ErrBadConn
		}
	}
	return nil
}

func (c *Conn) spawnCancelRequest() {
	if c.dialFn == nil || c.backendPID == 0 {
		return
	}
	if !c.cancelActive.CompareAndSwap(false, true) {
		return
	}
	dialFn := c.dialFn
	addr := c.cfg.Address()
	pid := c.backendPID
	secret := c.backendSecret
	go func() {
		defer c.cancelActive.Store(false)
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		nc, err := dialFn(ctx, "tcp", addr)
		if err != nil {
			return
		}
		defer nc.Close()
		_ = nc.SetDeadline(time.Now().Add(2 * time.Second))
		var pkt [16]byte
		binary.BigEndian.PutUint32(pkt[0:4], 16)
		binary.BigEndian.PutUint32(pkt[4:8], pgCancelRequest)
		binary.BigEndian.PutUint32(pkt[8:12], pid)
		binary.BigEndian.PutUint32(pkt[12:16], secret)
		_, _ = nc.Write(pkt[:])
	}()
}

// Ping 实现 driver.Pinger。
func (c *Conn) Ping(ctx context.Context) error {
	_, err := c.ExecContext(ctx, "SELECT 1", nil)
	return err
}

// CheckNamedValue 实现 driver.NamedValueChecker，允许常见 Go 类型与 time.Time / []byte。
func (c *Conn) CheckNamedValue(nv *driver.NamedValue) error {
	if nv.Name != "" {
		return fmt.Errorf("postgres: named parameters (%q) are not supported; use $1, $2, ...", nv.Name)
	}
	switch v := nv.Value.(type) {
	case nil, int64, float64, bool, []byte, string, time.Time:
		return nil
	case int:
		nv.Value = int64(v)
		return nil
	case int32:
		nv.Value = int64(v)
		return nil
	case float32:
		nv.Value = float64(v)
		return nil
	default:
		return driver.ErrSkip
	}
}

// Prepare 实现 driver.Conn。
func (c *Conn) Prepare(query string) (driver.Stmt, error) {
	return c.PrepareContext(context.Background(), query)
}

// PrepareContext 实现 driver.ConnPrepareContext。
func (c *Conn) PrepareContext(_ context.Context, query string) (driver.Stmt, error) {
	c.mu.Lock()
	bad := c.closed || c.bad
	c.mu.Unlock()
	if bad {
		return nil, driver.ErrBadConn
	}
	return &pgStmt{conn: c, query: query}, nil
}

// Begin 实现 driver.Conn。
func (c *Conn) Begin() (driver.Tx, error) {
	return c.BeginTx(context.Background(), driver.TxOptions{})
}

// BeginTx 实现 driver.ConnBeginTx。
func (c *Conn) BeginTx(ctx context.Context, opts driver.TxOptions) (driver.Tx, error) {
	stmt := "BEGIN"
	var parts []string
	switch sql.IsolationLevel(opts.Isolation) {
	case sql.LevelDefault:
	case sql.LevelReadUncommitted:
		parts = append(parts, "ISOLATION LEVEL READ UNCOMMITTED")
	case sql.LevelReadCommitted:
		parts = append(parts, "ISOLATION LEVEL READ COMMITTED")
	case sql.LevelRepeatableRead, sql.LevelSnapshot:
		parts = append(parts, "ISOLATION LEVEL REPEATABLE READ")
	case sql.LevelSerializable:
		parts = append(parts, "ISOLATION LEVEL SERIALIZABLE")
	default:
		return nil, fmt.Errorf("postgres: unsupported isolation level %d", opts.Isolation)
	}
	if opts.ReadOnly {
		parts = append(parts, "READ ONLY")
	}
	if len(parts) > 0 {
		stmt = "BEGIN " + strings.Join(parts, " ")
	}
	if _, err := c.ExecContext(ctx, stmt, nil); err != nil {
		return nil, err
	}
	c.mu.Lock()
	c.inTx = true
	c.mu.Unlock()
	return &pgTx{conn: c}, nil
}

type pgTx struct {
	conn *Conn
}

func (t *pgTx) Commit() error {
	_, err := t.conn.ExecContext(context.Background(), "COMMIT", nil)
	t.conn.mu.Lock()
	t.conn.inTx = false
	t.conn.mu.Unlock()
	return err
}

func (t *pgTx) Rollback() error {
	_, err := t.conn.ExecContext(context.Background(), "ROLLBACK", nil)
	t.conn.mu.Lock()
	t.conn.inTx = false
	t.conn.mu.Unlock()
	return err
}

// ExecContext 实现 driver.ExecerContext。
func (c *Conn) ExecContext(ctx context.Context, query string, args []driver.NamedValue) (driver.Result, error) {
	_, _, affected, err := c.runQuery(ctx, query, args, false)
	if err != nil {
		return nil, err
	}
	return driver.RowsAffected(affected), nil
}

// QueryContext 实现 driver.QueryerContext。
func (c *Conn) QueryContext(ctx context.Context, query string, args []driver.NamedValue) (driver.Rows, error) {
	cols, rows, _, err := c.runQuery(ctx, query, args, true)
	if err != nil {
		return nil, err
	}
	return &pgRows{cols: cols, rows: rows}, nil
}

func (c *Conn) runQuery(ctx context.Context, query string, args []driver.NamedValue, wantRows bool) ([]columnMeta, [][]driver.Value, int64, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return nil, nil, 0, err
	}

	c.mu.Lock()
	defer c.mu.Unlock()

	if c.closed || c.bad {
		return nil, nil, 0, driver.ErrBadConn
	}

	stop := c.armDeadline(ctx, 0)
	defer stop()

	if len(args) == 0 && !wantRows {
		if err := c.sendSimpleQuery(query); err != nil {
			if errors.Is(err, driver.ErrBadConn) {
				c.bad = true
				return nil, nil, 0, driver.ErrBadConn
			}
			return nil, nil, 0, err
		}
	} else {
		if err := c.sendExtendedQuery(query, args); err != nil {
			if errors.Is(err, driver.ErrBadConn) {
				c.bad = true
				return nil, nil, 0, driver.ErrBadConn
			}
			return nil, nil, 0, err
		}
	}

	var cols []columnMeta
	var resultRows [][]driver.Value
	var resultBytes int64
	var affected int64
	var queryErr error

	for {
		msgType, payload, err := c.readFrame()
		if err != nil {
			c.bad = true
			if ctx.Err() != nil {
				c.spawnCancelRequest()
				return nil, nil, 0, ctx.Err()
			}
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				c.spawnCancelRequest()
				if _, hasCtxDL := ctx.Deadline(); hasCtxDL {
					return nil, nil, 0, context.DeadlineExceeded
				}
			}
			return nil, nil, 0, driver.ErrBadConn
		}
		switch msgType {
		case '1', '2', '3', 'n', 'S', 'N':
			// ParseComplete, BindComplete, CloseComplete, NoData, ParameterStatus, NoticeResponse
		case 't':
			// ParameterDescription
		case 'T': // RowDescription
			cols, err = parseRowDescription(payload)
			if err != nil {
				c.bad = true
				return nil, nil, 0, driver.ErrBadConn
			}
		case 'D': // DataRow
			if len(resultRows) >= maxResultRows || resultBytes+int64(len(payload)) > maxResultBytes {
				c.bad = true
				return nil, nil, 0, fmt.Errorf("postgres: result set exceeded safety limit (rows=%d bytes=%d)", len(resultRows), resultBytes)
			}
			resultBytes += int64(len(payload))
			row, err := parseDataRow(payload, cols)
			if err != nil {
				c.bad = true
				return nil, nil, 0, driver.ErrBadConn
			}
			resultRows = append(resultRows, row)
		case 'C': // CommandComplete
			tag := strings.TrimRight(string(payload), "\x00")
			affected = parseAffectedRows(tag)
		case 'I': // EmptyQueryResponse
		case 'E': // ErrorResponse — 必须继续读到 ReadyForQuery ('Z') 保持协议流同步
			if queryErr == nil {
				queryErr = parsePGError(payload)
			}
		case 'Z': // ReadyForQuery
			if len(payload) != 1 || (payload[0] != 'I' && payload[0] != 'T' && payload[0] != 'E') {
				c.bad = true
				return nil, nil, 0, driver.ErrBadConn
			}
			c.txStatus = payload[0]
			c.inTx = c.txStatus == 'T' || c.txStatus == 'E'
			if queryErr != nil {
				return nil, nil, 0, queryErr
			}
			return cols, resultRows, affected, nil
		default:
			c.bad = true
			return nil, nil, 0, driver.ErrBadConn
		}
	}
}

func (c *Conn) sendSimpleQuery(query string) error {
	var body bytes.Buffer
	if err := writeCString(&body, query); err != nil {
		return err
	}
	if err := c.writeAndFlush('Q', body.Bytes()); err != nil {
		return driver.ErrBadConn
	}
	return nil
}

func (c *Conn) sendExtendedQuery(query string, args []driver.NamedValue) error {
	if len(args) > 32767 {
		return fmt.Errorf("postgres: parameter count %d exceeds int16 limit 32767", len(args))
	}
	encodedArgs := make([][]byte, len(args))
	for i, nv := range args {
		if nv.Value == nil {
			continue
		}
		encoded, err := encodeParamText(nv.Value)
		if err != nil {
			return err
		}
		encodedArgs[i] = encoded
	}

	// Parse ('P')
	var parseBuf bytes.Buffer
	parseBuf.WriteByte(0) // unnamed statement
	if err := writeCString(&parseBuf, query); err != nil {
		return err
	}
	_ = binary.Write(&parseBuf, binary.BigEndian, int16(0)) // 0 parameter OIDs (let backend infer)
	if err := c.writeMessage('P', parseBuf.Bytes()); err != nil {
		return driver.ErrBadConn
	}

	// Bind ('B')
	var bindBuf bytes.Buffer
	bindBuf.WriteByte(0)                                             // unnamed portal
	bindBuf.WriteByte(0)                                             // unnamed statement
	_ = binary.Write(&bindBuf, binary.BigEndian, int16(0))           // all params text format
	_ = binary.Write(&bindBuf, binary.BigEndian, int16(len(args)))   // param count
	for i, nv := range args {
		if nv.Value == nil {
			_ = binary.Write(&bindBuf, binary.BigEndian, int32(-1))
			continue
		}
		encoded := encodedArgs[i]
		_ = binary.Write(&bindBuf, binary.BigEndian, int32(len(encoded)))
		bindBuf.Write(encoded)
	}
	_ = binary.Write(&bindBuf, binary.BigEndian, int16(0)) // all result columns text format
	if err := c.writeMessage('B', bindBuf.Bytes()); err != nil {
		return driver.ErrBadConn
	}

	// Describe ('D', 'P', "")
	if err := c.writeMessage('D', []byte{'P', 0}); err != nil {
		return driver.ErrBadConn
	}
	// Execute ('E', "", 0)
	if err := c.writeMessage('E', []byte{0, 0, 0, 0, 0}); err != nil {
		return driver.ErrBadConn
	}
	// Sync ('S')
	if err := c.writeAndFlush('S', nil); err != nil {
		return driver.ErrBadConn
	}
	return nil
}

func encodeParamText(v any) ([]byte, error) {
	switch tv := v.(type) {
	case string:
		return []byte(tv), nil
	case []byte:
		return []byte(`\x` + hex.EncodeToString(tv)), nil
	case bool:
		if tv {
			return []byte("true"), nil
		}
		return []byte("false"), nil
	case int64:
		return []byte(strconv.FormatInt(tv, 10)), nil
	case int:
		return []byte(strconv.Itoa(tv)), nil
	case int32:
		return []byte(strconv.FormatInt(int64(tv), 10)), nil
	case float64:
		return []byte(strconv.FormatFloat(tv, 'g', -1, 64)), nil
	case float32:
		return []byte(strconv.FormatFloat(float64(tv), 'g', -1, 32)), nil
	case time.Time:
		return []byte(tv.UTC().Format(time.RFC3339Nano)), nil
	default:
		return nil, fmt.Errorf("postgres: unsupported parameter type %T", v)
	}
}

func parseRowDescription(payload []byte) ([]columnMeta, error) {
	if len(payload) < 2 {
		return nil, errors.New("truncated RowDescription")
	}
	numCols := int(binary.BigEndian.Uint16(payload[0:2]))
	if numCols > maxColumns {
		return nil, fmt.Errorf("RowDescription column count %d exceeds limit %d", numCols, maxColumns)
	}
	// 每列至少包含 1 字节 NUL 结尾名称 + 18 字节元数据
	if len(payload)-2 < numCols*19 {
		return nil, errors.New("truncated RowDescription payload")
	}
	pos := 2
	cols := make([]columnMeta, 0, numCols)
	for i := 0; i < numCols; i++ {
		end := bytes.IndexByte(payload[pos:], 0)
		if end < 0 {
			return nil, errors.New("truncated column name in RowDescription")
		}
		name := string(payload[pos : pos+end])
		pos += end + 1
		if len(payload)-pos < 18 {
			return nil, errors.New("truncated column metadata in RowDescription")
		}
		oid := binary.BigEndian.Uint32(payload[pos+6 : pos+10])
		pos += 18
		cols = append(cols, columnMeta{name: name, oid: oid})
	}
	return cols, nil
}

func parseDataRow(payload []byte, cols []columnMeta) ([]driver.Value, error) {
	if len(payload) < 2 {
		return nil, errors.New("truncated DataRow")
	}
	numCols := int(binary.BigEndian.Uint16(payload[0:2]))
	if numCols != len(cols) {
		return nil, fmt.Errorf("DataRow column count %d != RowDescription %d", numCols, len(cols))
	}
	pos := 2
	row := make([]driver.Value, numCols)
	for i := 0; i < numCols; i++ {
		if len(payload)-pos < 4 {
			return nil, errors.New("truncated DataRow field length")
		}
		fieldLen := int(int32(binary.BigEndian.Uint32(payload[pos : pos+4])))
		pos += 4
		if fieldLen == -1 {
			row[i] = nil
			continue
		}
		if fieldLen < -1 || fieldLen > len(payload)-pos {
			return nil, errors.New("invalid DataRow field length")
		}
		raw := string(payload[pos : pos+fieldLen])
		pos += fieldLen
		val, err := decodeTextValue(raw, cols[i].oid)
		if err != nil {
			return nil, err
		}
		row[i] = val
	}
	return row, nil
}

func decodeTextValue(raw string, oid uint32) (driver.Value, error) {
	switch oid {
	case 16: // bool
		switch raw {
		case "t", "true", "TRUE", "1":
			return true, nil
		case "f", "false", "FALSE", "0":
			return false, nil
		default:
			return nil, fmt.Errorf("postgres: invalid bool %q", raw)
		}
	case 20, 21, 23: // int8, int2, int4
		v, err := strconv.ParseInt(raw, 10, 64)
		if err != nil {
			return nil, fmt.Errorf("postgres: invalid int %q: %w", raw, err)
		}
		return v, nil
	case 700, 701: // float4, float8
		v, err := strconv.ParseFloat(raw, 64)
		if err != nil {
			return nil, fmt.Errorf("postgres: invalid float %q: %w", raw, err)
		}
		return v, nil
	case 17: // bytea
		if strings.HasPrefix(raw, `\x`) || strings.HasPrefix(raw, `\X`) {
			b, err := hex.DecodeString(raw[2:])
			if err != nil {
				return nil, fmt.Errorf("postgres: invalid bytea hex: %w", err)
			}
			return b, nil
		}
		return []byte(raw), nil
	case 1114, 1184: // timestamp, timestamptz
		t, err := parsePGTimestamp(raw)
		if err != nil {
			return raw, nil
		}
		return t, nil
	default:
		return raw, nil
	}
}

var pgTimestampLayouts = []string{
	time.RFC3339Nano,
	time.RFC3339,
	"2006-01-02 15:04:05.999999999-07:00",
	"2006-01-02 15:04:05.999999999-07",
	"2006-01-02 15:04:05.999999999Z",
	"2006-01-02 15:04:05-07:00",
	"2006-01-02 15:04:05-07",
	"2006-01-02 15:04:05.999999999",
	"2006-01-02 15:04:05",
}

func parsePGTimestamp(raw string) (time.Time, error) {
	for _, layout := range pgTimestampLayouts {
		if t, err := time.Parse(layout, raw); err == nil {
			return t.UTC(), nil
		}
	}
	return time.Time{}, fmt.Errorf("unrecognized postgres timestamp %q", raw)
}

func parseAffectedRows(tag string) int64 {
	fields := strings.Fields(tag)
	if len(fields) == 0 {
		return 0
	}
	last := fields[len(fields)-1]
	n, err := strconv.ParseInt(last, 10, 64)
	if err != nil {
		return 0
	}
	return n
}

type pgStmt struct {
	conn  *Conn
	query string
}

func (s *pgStmt) Close() error  { return nil }
func (s *pgStmt) NumInput() int { return -1 }

func (s *pgStmt) Exec(args []driver.Value) (driver.Result, error) {
	return s.ExecContext(context.Background(), valuesToNamed(args))
}

func (s *pgStmt) Query(args []driver.Value) (driver.Rows, error) {
	return s.QueryContext(context.Background(), valuesToNamed(args))
}

func (s *pgStmt) ExecContext(ctx context.Context, args []driver.NamedValue) (driver.Result, error) {
	return s.conn.ExecContext(ctx, s.query, args)
}

func (s *pgStmt) QueryContext(ctx context.Context, args []driver.NamedValue) (driver.Rows, error) {
	return s.conn.QueryContext(ctx, s.query, args)
}

func valuesToNamed(args []driver.Value) []driver.NamedValue {
	out := make([]driver.NamedValue, len(args))
	for i, a := range args {
		out[i] = driver.NamedValue{Ordinal: i + 1, Value: a}
	}
	return out
}

type pgRows struct {
	cols []columnMeta
	rows [][]driver.Value
	idx  int
}

func (r *pgRows) Columns() []string {
	out := make([]string, len(r.cols))
	for i, c := range r.cols {
		out[i] = c.name
	}
	return out
}

func (r *pgRows) Close() error { return nil }

func (r *pgRows) Next(dest []driver.Value) error {
	if r.idx >= len(r.rows) {
		return io.EOF
	}
	copy(dest, r.rows[r.idx])
	r.idx++
	return nil
}
