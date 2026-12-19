package pgwire

import (
	"bufio"
	"bytes"
	"context"
	"crypto/md5"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"database/sql"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestParseDSN(t *testing.T) {
	cfg, err := ParseDSN("postgres://evo_user:s3cr3t@db.internal:5433/evoregistry?sslmode=verify-full&connect_timeout=7&application_name=evo-core")
	if err != nil {
		t.Fatalf("ParseDSN URI failed: %v", err)
	}
	if cfg.Host != "db.internal" || cfg.Port != "5433" || cfg.User != "evo_user" || cfg.Password != "s3cr3t" || cfg.Database != "evoregistry" || cfg.SSLMode != "verify-full" || cfg.ConnectTimeout != 7*time.Second || cfg.ApplicationName != "evo-core" {
		t.Fatalf("unexpected URI config: %+v", cfg)
	}

	kvCfg, err := ParseDSN("host=127.0.0.1 port=5432 user=postgres password='pa ss\\'word' dbname=evo sslmode=disable connect_timeout=3")
	if err != nil {
		t.Fatalf("ParseDSN libpq failed: %v", err)
	}
	if kvCfg.Password != "pa ss'word" || kvCfg.Database != "evo" || kvCfg.SSLMode != "disable" || kvCfg.ConnectTimeout != 3*time.Second {
		t.Fatalf("unexpected libpq config: %+v", kvCfg)
	}

	if _, err := ParseDSN("postgres://u:super_secret_pw@127.0.0.1/db?sslmode=bogus"); err == nil || strings.Contains(err.Error(), "super_secret_pw") {
		t.Fatalf("expected error without password leak, got: %v", err)
	}
}

func TestPGWireAuthAndQueries(t *testing.T) {
	for _, authMode := range []string{"ok", "cleartext", "md5", "scram"} {
		t.Run("auth_"+authMode, func(t *testing.T) {
			srv := startMockPGServer(t, mockPGOptions{
				authMode: authMode,
				user:     "evo",
				password: "secret-password",
			})
			defer srv.close()

			dsn := fmt.Sprintf("postgres://evo:secret-password@%s/evoregistry?sslmode=disable", srv.addr())
			db, err := OpenDBWithDialer(dsn, srv.dialContext)
			if err != nil {
				t.Fatalf("OpenDB: %v", err)
			}
			defer db.Close()

			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()

			if err := db.PingContext(ctx); err != nil {
				t.Fatalf("PingContext: %v", err)
			}

			res, err := db.ExecContext(ctx, "INSERT INTO items (id, name, active, payload, created_at) VALUES ($1, $2, $3, $4, $5)",
				int64(42), "tool-a", true, []byte{0xde, 0xad, 0xbe, 0xef}, time.Date(2026, 12, 9, 10, 0, 0, 0, time.UTC))
			if err != nil {
				t.Fatalf("ExecContext: %v", err)
			}
			aff, _ := res.RowsAffected()
			if aff != 1 {
				t.Fatalf("expected RowsAffected=1, got %d", aff)
			}

			var (
				id      int64
				name    string
				active  bool
				score   float64
				payload []byte
				ts      time.Time
				opt     sql.NullString
			)
			err = db.QueryRowContext(ctx, "SELECT id, name, active, score, payload, created_at, opt FROM items WHERE id = $1", int64(42)).
				Scan(&id, &name, &active, &score, &payload, &ts, &opt)
			if err != nil {
				t.Fatalf("QueryRowContext: %v", err)
			}
			if id != 42 || name != "tool-a" || !active || score != 3.5 || !bytes.Equal(payload, []byte{0xde, 0xad, 0xbe, 0xef}) || opt.Valid || ts.IsZero() {
				t.Fatalf("unexpected row values: id=%d name=%q active=%v score=%v payload=%x ts=%v opt=%+v",
					id, name, active, score, payload, ts, opt)
			}

			// 错误后流同步恢复测试：触发 ErrorResponse 后，后续查询必须继续成功
			if _, err := db.ExecContext(ctx, "TRIGGER_ERROR"); err == nil {
				t.Fatal("expected PGError on TRIGGER_ERROR")
			} else {
				var pgErr *PGError
				if !errors.As(err, &pgErr) || pgErr.Code != "23505" {
					t.Fatalf("expected PGError code 23505, got %v", err)
				}
			}

			var one int64
			if err := db.QueryRowContext(ctx, "SELECT 1").Scan(&one); err != nil || one != 1 {
				t.Fatalf("expected connection stream recovered after ErrorResponse, got one=%d err=%v", one, err)
			}

			// 事务测试
			tx, err := db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelSerializable})
			if err != nil {
				t.Fatalf("BeginTx: %v", err)
			}
			if _, err := tx.ExecContext(ctx, "UPDATE items SET name = $1", "tool-b"); err != nil {
				t.Fatalf("tx ExecContext: %v", err)
			}
			if err := tx.Commit(); err != nil {
				t.Fatalf("tx Commit: %v", err)
			}
		})
	}
}

func TestPGWireSCRAMRejectsForgedServerSig(t *testing.T) {
	srv := startMockPGServer(t, mockPGOptions{
		authMode:       "scram",
		user:           "evo",
		password:       "secret-password",
		forgeServerSig: true,
	})
	defer srv.close()

	db, err := OpenDBWithDialer(fmt.Sprintf("postgres://evo:secret-password@%s/evoregistry?sslmode=disable", srv.addr()), srv.dialContext)
	if err != nil {
		t.Fatalf("OpenDB: %v", err)
	}
	defer db.Close()

	if err := db.PingContext(context.Background()); err == nil || !strings.Contains(err.Error(), "server signature") {
		t.Fatalf("expected forged server signature error, got %v", err)
	}
}

func TestPGWireRejectsSkippedSASLFinalAndParamBounds(t *testing.T) {
	srv := startMockPGServer(t, mockPGOptions{
		authMode:      "scram",
		user:          "evo",
		password:      "secret-password",
		skipSASLFinal: true,
	})
	defer srv.close()

	db, err := OpenDBWithDialer(fmt.Sprintf("postgres://evo:secret-password@%s/evoregistry?sslmode=disable", srv.addr()), srv.dialContext)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	if err := db.PingContext(context.Background()); err == nil || !strings.Contains(err.Error(), "AuthenticationSASLFinal") {
		t.Fatalf("expected error when server skips SASLFinal, got %v", err)
	}

	// 正常连接：验证不支持的参数类型失败后不会破坏后续协议流
	srv2 := startMockPGServer(t, mockPGOptions{authMode: "ok", user: "evo", password: "pw"})
	defer srv2.close()
	db2, err := OpenDBWithDialer(fmt.Sprintf("postgres://evo:pw@%s/evoregistry?sslmode=disable", srv2.addr()), srv2.dialContext)
	if err != nil {
		t.Fatal(err)
	}
	defer db2.Close()

	if _, err := db2.ExecContext(context.Background(), "INSERT INTO t VALUES ($1)", struct{}{}); err == nil {
		t.Fatal("expected unsupported param type error")
	}
	var one int64
	if err := db2.QueryRowContext(context.Background(), "SELECT 1").Scan(&one); err != nil || one != 1 {
		t.Fatalf("expected connection stream intact after param encode error, got one=%d err=%v", one, err)
	}
}

func TestPGWireTLSAndContextCancel(t *testing.T) {
	certPEM, keyPEM := generateSelfSignedCert(t)
	certPath := filepath.Join(t.TempDir(), "root.pem")
	if err := os.WriteFile(certPath, certPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	tlsCert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatal(err)
	}

	srv := startMockPGServer(t, mockPGOptions{
		authMode:  "ok",
		user:      "evo",
		password:  "pw",
		tlsConfig: &tls.Config{Certificates: []tls.Certificate{tlsCert}},
		slowDelay: 400 * time.Millisecond,
	})
	defer srv.close()

	dsn := fmt.Sprintf("postgres://evo:pw@%s/evoregistry?sslmode=verify-full&sslrootcert=%s", srv.addr(), certPath)
	db, err := OpenDBWithDialer(dsn, srv.dialContext)
	if err != nil {
		t.Fatalf("OpenDB TLS: %v", err)
	}
	defer db.Close()

	if err := db.PingContext(context.Background()); err != nil {
		t.Fatalf("TLS PingContext: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 40*time.Millisecond)
	defer cancel()
	if _, err := db.ExecContext(ctx, "SLOW_QUERY"); err == nil {
		t.Fatal("expected context deadline error on SLOW_QUERY")
	}
}

type mockPGOptions struct {
	authMode       string
	user           string
	password       string
	forgeServerSig bool
	skipSASLFinal  bool
	tlsConfig      *tls.Config
	slowDelay      time.Duration
}

type pipeListener struct {
	addr   net.Addr
	conns  chan net.Conn
	closed chan struct{}
	once   sync.Once
}

func newPipeListener(addrStr string) *pipeListener {
	tcpAddr, _ := net.ResolveTCPAddr("tcp", addrStr)
	if tcpAddr == nil {
		tcpAddr = &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 5432}
	}
	return &pipeListener{
		addr:   tcpAddr,
		conns:  make(chan net.Conn, 32),
		closed: make(chan struct{}),
	}
}

func (l *pipeListener) DialContext(ctx context.Context, _, _ string) (net.Conn, error) {
	c1, c2 := net.Pipe()
	select {
	case <-ctx.Done():
		_ = c1.Close()
		_ = c2.Close()
		return nil, ctx.Err()
	case <-l.closed:
		_ = c1.Close()
		_ = c2.Close()
		return nil, net.ErrClosed
	case l.conns <- c2:
		return c1, nil
	}
}

func (l *pipeListener) Accept() (net.Conn, error) {
	select {
	case <-l.closed:
		return nil, net.ErrClosed
	case c := <-l.conns:
		return c, nil
	}
}

func (l *pipeListener) Close() error {
	l.once.Do(func() { close(l.closed) })
	return nil
}

func (l *pipeListener) Addr() net.Addr { return l.addr }

type mockPGServer struct {
	ln   *pipeListener
	opts mockPGOptions
	wg   sync.WaitGroup
}

func startMockPGServer(t *testing.T, opts mockPGOptions) *mockPGServer {
	t.Helper()
	ln := newPipeListener("127.0.0.1:5432")
	s := &mockPGServer{ln: ln, opts: opts}
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		for {
			nc, err := ln.Accept()
			if err != nil {
				return
			}
			s.wg.Add(1)
			go func(c net.Conn) {
				defer s.wg.Done()
				s.serveConn(c)
			}(nc)
		}
	}()
	return s
}

func (s *mockPGServer) dialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	return s.ln.DialContext(ctx, network, addr)
}

func (s *mockPGServer) addr() string { return s.ln.Addr().String() }
func (s *mockPGServer) close() {
	_ = s.ln.Close()
	s.wg.Wait()
}

func (s *mockPGServer) serveConn(nc net.Conn) {
	defer nc.Close()

	var lenBuf [4]byte
	if _, err := io.ReadFull(nc, lenBuf[:]); err != nil {
		return
	}
	msgLen := int(binary.BigEndian.Uint32(lenBuf[:]))
	if msgLen < 8 {
		return
	}
	startup := make([]byte, msgLen-4)
	if _, err := io.ReadFull(nc, startup); err != nil {
		return
	}
	code := binary.BigEndian.Uint32(startup[0:4])
	if code == pgSSLRequest {
		if s.opts.tlsConfig != nil {
			_, _ = nc.Write([]byte{'S'})
			tconn := tls.Server(nc, s.opts.tlsConfig)
			if err := tconn.Handshake(); err != nil {
				return
			}
			nc = tconn
		} else {
			_, _ = nc.Write([]byte{'N'})
		}
		if _, err := io.ReadFull(nc, lenBuf[:]); err != nil {
			return
		}
		msgLen = int(binary.BigEndian.Uint32(lenBuf[:]))
		startup = make([]byte, msgLen-4)
		if _, err := io.ReadFull(nc, startup); err != nil {
			return
		}
	}

	r := bufio.NewReader(nc)
	w := bufio.NewWriter(nc)

	if !s.handleAuth(r, w) {
		return
	}
	_ = writePGFrame(w, 'S', append(append([]byte("server_version\x00"), []byte("16.0")...), 0))
	_ = writePGFrame(w, 'Z', []byte{'I'})
	_ = w.Flush()

	var lastQuery string
	var lastParams [][]byte
	for {
		var hdr [5]byte
		if _, err := io.ReadFull(r, hdr[:]); err != nil {
			return
		}
		msgType := hdr[0]
		flen := int(binary.BigEndian.Uint32(hdr[1:5])) - 4
		var payload []byte
		if flen > 0 {
			payload = make([]byte, flen)
			if _, err := io.ReadFull(r, payload); err != nil {
				return
			}
		}
		switch msgType {
		case 'X':
			return
		case 'Q':
			q := strings.TrimRight(string(payload), "\x00")
			s.handleMockQuery(w, q, nil)
			_ = writePGFrame(w, 'Z', []byte{'I'})
			_ = w.Flush()
		case 'P':
			lastParams = nil
			// Parse payload: stmtName\0 + query\0 + ...
			if idx := bytes.IndexByte(payload, 0); idx >= 0 && idx+1 < len(payload) {
				if qEnd := bytes.IndexByte(payload[idx+1:], 0); qEnd >= 0 {
					lastQuery = string(payload[idx+1 : idx+1+qEnd])
				}
			}
			_ = writePGFrame(w, '1', nil)
		case 'B':
			lastParams = extractBindParams(payload)
			_ = writePGFrame(w, '2', nil)
		case 'D':
			// RowDescription deferred to Execute or sent directly for SELECT
		case 'E':
			switch {
			case lastQuery == "SELECT 1":
				sendCols(w, []columnMeta{{name: "?column?", oid: 23}})
				sendRow(w, []string{"1"})
				_ = writePGFrame(w, 'C', []byte("SELECT 1\x00"))
			case len(lastParams) == 1 && string(lastParams[0]) == "42":
				s.sendSampleRow(w)
			case len(lastParams) == 5:
				_ = writePGFrame(w, 'C', []byte("INSERT 0 1\x00"))
			default:
				_ = writePGFrame(w, 'C', []byte("UPDATE 1\x00"))
			}
		case 'S':
			_ = writePGFrame(w, 'Z', []byte{'I'})
			_ = w.Flush()
		}
	}
}

func (s *mockPGServer) handleMockQuery(w *bufio.Writer, q string, _ [][]byte) {
	switch {
	case strings.Contains(q, "TRIGGER_ERROR"):
		var errBuf bytes.Buffer
		errBuf.WriteByte('S')
		writeCString(&errBuf, "ERROR")
		errBuf.WriteByte('C')
		writeCString(&errBuf, "23505")
		errBuf.WriteByte('M')
		writeCString(&errBuf, "duplicate key value")
		errBuf.WriteByte(0)
		_ = writePGFrame(w, 'E', errBuf.Bytes())
	case strings.Contains(q, "SLOW_QUERY"):
		time.Sleep(s.opts.slowDelay)
		_ = writePGFrame(w, 'C', []byte("SELECT 1\x00"))
	case strings.HasPrefix(strings.ToUpper(strings.TrimSpace(q)), "SELECT 1"):
		if strings.Contains(q, "SELECT 1") {
			sendCols(w, []columnMeta{{name: "?column?", oid: 23}})
			sendRow(w, []string{"1"})
			_ = writePGFrame(w, 'C', []byte("SELECT 1\x00"))
		}
	case strings.HasPrefix(strings.ToUpper(strings.TrimSpace(q)), "BEGIN"):
		_ = writePGFrame(w, 'C', []byte("BEGIN\x00"))
	case strings.HasPrefix(strings.ToUpper(strings.TrimSpace(q)), "COMMIT"):
		_ = writePGFrame(w, 'C', []byte("COMMIT\x00"))
	case strings.HasPrefix(strings.ToUpper(strings.TrimSpace(q)), "ROLLBACK"):
		_ = writePGFrame(w, 'C', []byte("ROLLBACK\x00"))
	default:
		_ = writePGFrame(w, 'C', []byte("OK\x00"))
	}
}

func (s *mockPGServer) sendSampleRow(w *bufio.Writer) {
	sendCols(w, []columnMeta{
		{name: "id", oid: 20},
		{name: "name", oid: 25},
		{name: "active", oid: 16},
		{name: "score", oid: 701},
		{name: "payload", oid: 17},
		{name: "created_at", oid: 1184},
		{name: "opt", oid: 25},
	})
	sendRowWithNulls(w, []*string{
		strPtr("42"),
		strPtr("tool-a"),
		strPtr("t"),
		strPtr("3.5"),
		strPtr(`\xdeadbeef`),
		strPtr("2026-12-09 10:00:00+00"),
		nil,
	})
	_ = writePGFrame(w, 'C', []byte("SELECT 1\x00"))
}

func strPtr(s string) *string { return &s }

func (s *mockPGServer) handleAuth(r *bufio.Reader, w *bufio.Writer) bool {
	switch s.opts.authMode {
	case "ok":
		_ = writePGFrame(w, 'R', []byte{0, 0, 0, 0})
		_ = w.Flush()
		return true
	case "cleartext":
		_ = writePGFrame(w, 'R', []byte{0, 0, 0, 3})
		_ = w.Flush()
		_, payload, err := readServerFrame(r)
		if err != nil {
			return false
		}
		if strings.TrimRight(string(payload), "\x00") != s.opts.password {
			return false
		}
		_ = writePGFrame(w, 'R', []byte{0, 0, 0, 0})
		_ = w.Flush()
		return true
	case "md5":
		salt := []byte{1, 2, 3, 4}
		_ = writePGFrame(w, 'R', append([]byte{0, 0, 0, 5}, salt...))
		_ = w.Flush()
		_, payload, err := readServerFrame(r)
		if err != nil {
			return false
		}
		inner := md5.Sum([]byte(s.opts.password + s.opts.user))
		outer := md5.Sum(append([]byte(hex.EncodeToString(inner[:])), salt...))
		expected := "md5" + hex.EncodeToString(outer[:])
		if strings.TrimRight(string(payload), "\x00") != expected {
			return false
		}
		_ = writePGFrame(w, 'R', []byte{0, 0, 0, 0})
		_ = w.Flush()
		return true
	case "scram":
		var buf bytes.Buffer
		_ = binary.Write(&buf, binary.BigEndian, uint32(10))
		writeCString(&buf, "SCRAM-SHA-256")
		buf.WriteByte(0)
		_ = writePGFrame(w, 'R', buf.Bytes())
		_ = w.Flush()

		_, initPayload, err := readServerFrame(r)
		if err != nil {
			return false
		}
		idx := bytes.IndexByte(initPayload, 0)
		if idx < 0 || len(initPayload) < idx+5 {
			return false
		}
		clientFirst := string(initPayload[idx+5:])
		clientFirstBare := strings.TrimPrefix(clientFirst, "n,,")
		var clientNonce string
		for _, part := range strings.Split(clientFirstBare, ",") {
			if strings.HasPrefix(part, "r=") {
				clientNonce = part[2:]
			}
		}
		serverNonce := clientNonce + "srvnonce123"
		salt := []byte("randomsalt123456")
		iter := 4096
		serverFirst := fmt.Sprintf("r=%s,s=%s,i=%d", serverNonce, base64.StdEncoding.EncodeToString(salt), iter)

		var contBuf bytes.Buffer
		_ = binary.Write(&contBuf, binary.BigEndian, uint32(11))
		contBuf.WriteString(serverFirst)
		_ = writePGFrame(w, 'R', contBuf.Bytes())
		_ = w.Flush()

		_, finalPayload, err := readServerFrame(r)
		if err != nil {
			return false
		}
		clientFinal := string(finalPayload)
		pIdx := strings.Index(clientFinal, ",p=")
		if pIdx < 0 {
			return false
		}
		clientFinalNoProof := clientFinal[:pIdx]
		authMsg := clientFirstBare + "," + serverFirst + "," + clientFinalNoProof

		salted := pbkdf2SHA256([]byte(s.opts.password), salt, iter, sha256.Size)
		clientKey := hmacSHA256(salted, []byte("Client Key"))
		storedKey := sha256.Sum256(clientKey)
		clientSig := hmacSHA256(storedKey[:], []byte(authMsg))
		expectedProof := make([]byte, len(clientKey))
		for i := range clientKey {
			expectedProof[i] = clientKey[i] ^ clientSig[i]
		}
		if clientFinal[pIdx+3:] != base64.StdEncoding.EncodeToString(expectedProof) {
			return false
		}

		if !s.opts.skipSASLFinal {
			serverKey := hmacSHA256(salted, []byte("Server Key"))
			serverSig := hmacSHA256(serverKey, []byte(authMsg))
			if s.opts.forgeServerSig {
				serverSig[0] ^= 0xff
			}
			var finBuf bytes.Buffer
			_ = binary.Write(&finBuf, binary.BigEndian, uint32(12))
			finBuf.WriteString("v=" + base64.StdEncoding.EncodeToString(serverSig))
			_ = writePGFrame(w, 'R', finBuf.Bytes())
		}
		_ = writePGFrame(w, 'R', []byte{0, 0, 0, 0})
		_ = w.Flush()
		return true
	}
	return false
}

func readServerFrame(r *bufio.Reader) (byte, []byte, error) {
	var hdr [5]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return 0, nil, err
	}
	flen := int(binary.BigEndian.Uint32(hdr[1:5])) - 4
	payload := make([]byte, flen)
	if flen > 0 {
		if _, err := io.ReadFull(r, payload); err != nil {
			return 0, nil, err
		}
	}
	return hdr[0], payload, nil
}

func writePGFrame(w *bufio.Writer, msgType byte, body []byte) error {
	var hdr [5]byte
	hdr[0] = msgType
	binary.BigEndian.PutUint32(hdr[1:5], uint32(4+len(body)))
	if _, err := w.Write(hdr[:]); err != nil {
		return err
	}
	if len(body) > 0 {
		_, err := w.Write(body)
		return err
	}
	return nil
}

func sendCols(w *bufio.Writer, cols []columnMeta) {
	var buf bytes.Buffer
	_ = binary.Write(&buf, binary.BigEndian, uint16(len(cols)))
	for _, c := range cols {
		writeCString(&buf, c.name)
		_ = binary.Write(&buf, binary.BigEndian, uint32(0))
		_ = binary.Write(&buf, binary.BigEndian, uint16(0))
		_ = binary.Write(&buf, binary.BigEndian, c.oid)
		_ = binary.Write(&buf, binary.BigEndian, int16(-1))
		_ = binary.Write(&buf, binary.BigEndian, int32(-1))
		_ = binary.Write(&buf, binary.BigEndian, int16(0))
	}
	_ = writePGFrame(w, 'T', buf.Bytes())
}

func sendRow(w *bufio.Writer, vals []string) {
	ptrs := make([]*string, len(vals))
	for i := range vals {
		v := vals[i]
		ptrs[i] = &v
	}
	sendRowWithNulls(w, ptrs)
}

func sendRowWithNulls(w *bufio.Writer, vals []*string) {
	var buf bytes.Buffer
	_ = binary.Write(&buf, binary.BigEndian, uint16(len(vals)))
	for _, v := range vals {
		if v == nil {
			_ = binary.Write(&buf, binary.BigEndian, int32(-1))
			continue
		}
		_ = binary.Write(&buf, binary.BigEndian, int32(len(*v)))
		buf.WriteString(*v)
	}
	_ = writePGFrame(w, 'D', buf.Bytes())
}

func extractBindParams(payload []byte) [][]byte {
	i := bytes.IndexByte(payload, 0) + 1
	i += bytes.IndexByte(payload[i:], 0) + 1
	fmtCount := int(binary.BigEndian.Uint16(payload[i : i+2]))
	i += 2 + fmtCount*2
	paramCount := int(binary.BigEndian.Uint16(payload[i : i+2]))
	i += 2
	out := make([][]byte, paramCount)
	for p := 0; p < paramCount; p++ {
		l := int(int32(binary.BigEndian.Uint32(payload[i : i+4])))
		i += 4
		if l >= 0 {
			out[p] = payload[i : i+l]
			i += l
		}
	}
	return out
}

func generateSelfSignedCert(t *testing.T) ([]byte, []byte) {
	t.Helper()
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "127.0.0.1"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		IsCA:         true,
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(priv)})
	_ = strconv.Itoa(0)
	return certPEM, keyPEM
}

func TestH201SCRAMStateMachineAndRFC5802Hardening(t *testing.T) {
	// 1. scramClient 直接校验：m= 扩展、超上限迭代、短 salt、短 nonce、跳步 verifyServerFinal、重复 processServerFirst
	sc, err := newSCRAMClient("pw")
	if err != nil {
		t.Fatal(err)
	}
	if err := sc.verifyServerFinal("v=AAAA"); err == nil {
		t.Fatal("expected verifyServerFinal before processServerFirst rejected")
	}
	_ = sc.clientFirstMessage()
	goodSalt := base64.StdEncoding.EncodeToString([]byte("0123456789abcdef"))
	for _, bad := range []string{
		fmt.Sprintf("m=ext,r=%s12345678,s=%s,i=4096", sc.clientNonce, goodSalt),
		fmt.Sprintf("r=%s12345678,s=%s,i=200001", sc.clientNonce, goodSalt),
		fmt.Sprintf("r=%s12345678,s=%s,i=04096", sc.clientNonce, goodSalt),
		fmt.Sprintf("r=%s12345678,s=%s,i=4096", sc.clientNonce, base64.StdEncoding.EncodeToString([]byte("short"))),
		fmt.Sprintf("r=%s123,s=%s,i=4096", sc.clientNonce, goodSalt),
		fmt.Sprintf("r=%s12345678,s=%s,i=4096,r=%s99999999", sc.clientNonce, goodSalt, sc.clientNonce),
	} {
		scBad, _ := newSCRAMClient("pw")
		_ = scBad.clientFirstMessage()
		if _, err := scBad.processServerFirst(bad); err == nil {
			t.Fatalf("expected processServerFirst to reject %q", bad)
		}
	}

	// 正常处理一次后重复调用 processServerFirst 必须被拒
	if _, err := sc.processServerFirst(fmt.Sprintf("r=%s12345678,s=%s,i=10", sc.clientNonce, goodSalt)); err != nil {
		t.Fatalf("expected valid server-first accepted, got %v", err)
	}
	if _, err := sc.processServerFirst(fmt.Sprintf("r=%s12345678,s=%s,i=10", sc.clientNonce, goodSalt)); err == nil {
		t.Fatal("expected repeated processServerFirst rejected")
	}
	// verifyServerFinal 错误路径必须立即清空 saltedPassword 并进入终态
	if err := sc.verifyServerFinal("v=AAAA"); err == nil {
		t.Fatal("expected forged server-final rejected")
	}
	if sc.saltedPassword != nil || sc.password != "" || sc.state != scramStateFailed {
		t.Fatalf("expected secrets wiped and failed state after verifyServerFinal error, got state=%d", sc.state)
	}

	// RFC 7677 §3 已知答案向量校验（验证 pbkdf2SHA256 HMAC 复用无误）
	rfcSalt, _ := base64.StdEncoding.DecodeString("W22ZaJ0SNY7soEsUEjb6gQ==")
	rfcSalted := pbkdf2SHA256([]byte("pencil"), rfcSalt, 4096, sha256.Size)
	rfcClientKey := hmacSHA256(rfcSalted, []byte("Client Key"))
	rfcStoredKey := sha256.Sum256(rfcClientKey)
	rfcAuthMsg := "n=user,r=rOprNGfwEbeRWgbNEkqO,r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0,s=W22ZaJ0SNY7soEsUEjb6gQ==,i=4096,c=biws,r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0"
	rfcClientSig := hmacSHA256(rfcStoredKey[:], []byte(rfcAuthMsg))
	rfcProof := make([]byte, len(rfcClientKey))
	for i := range rfcClientKey {
		rfcProof[i] = rfcClientKey[i] ^ rfcClientSig[i]
	}
	const wantProof = "dHzbZapWIk4jUhN+Ute9ytag9zjfMHgsqmmiz7AndVQ="
	if got := base64.StdEncoding.EncodeToString(rfcProof); got != wantProof {
		t.Fatalf("RFC 7677 client proof mismatch: got %s want %s", got, wantProof)
	}
	rfcServerKey := hmacSHA256(rfcSalted, []byte("Server Key"))
	rfcServerSig := hmacSHA256(rfcServerKey, []byte(rfcAuthMsg))
	const wantServerSig = "6rriTRBi23WpRR/wtup+mMhUZUn/dB5nLTJRsjl95G4="
	if got := base64.StdEncoding.EncodeToString(rfcServerSig); got != wantServerSig {
		t.Fatalf("RFC 7677 server signature mismatch: got %s want %s", got, wantServerSig)
	}

	// 2. authenticate() 状态机攻击模拟
	runAttack := func(name string, attack func(r *bufio.Reader, w *bufio.Writer)) {
		t.Run(name, func(t *testing.T) {
			c1, c2 := net.Pipe()
			defer c1.Close()
			defer c2.Close()
			done := make(chan struct{})
			go func() {
				defer close(done)
				var lenBuf [4]byte
				if _, err := io.ReadFull(c2, lenBuf[:]); err != nil {
					return
				}
				startup := make([]byte, int(binary.BigEndian.Uint32(lenBuf[:]))-4)
				if _, err := io.ReadFull(c2, startup); err != nil {
					return
				}
				attack(bufio.NewReader(c2), bufio.NewWriter(c2))
			}()
			cfg, err := ParseDSN("postgres://evo:pw@127.0.0.1:5432/evo?sslmode=disable")
			if err != nil {
				t.Fatal(err)
			}
			_, err = dialAndHandshake(context.Background(), cfg, func(_ context.Context, _, _ string) (net.Conn, error) {
				return c1, nil
			})
			_ = c1.Close()
			<-done
			if err == nil {
				t.Fatalf("expected attack %q to be rejected", name)
			}
		})
	}

	runAttack("skip_sasl_continue_empty_hmac", func(r *bufio.Reader, w *bufio.Writer) {
		var buf bytes.Buffer
		_ = binary.Write(&buf, binary.BigEndian, uint32(10))
		_ = writeCString(&buf, "SCRAM-SHA-256")
		buf.WriteByte(0)
		_ = writePGFrame(w, 'R', buf.Bytes())
		_ = w.Flush()
		_, _, _ = readServerFrame(r)
		// 直接发送 SASLFinal(12) 跳过 SASLContinue(11)
		emptySig := hmacSHA256(hmacSHA256(nil, []byte("Server Key")), nil)
		var fin bytes.Buffer
		_ = binary.Write(&fin, binary.BigEndian, uint32(12))
		fin.WriteString("v=" + base64.StdEncoding.EncodeToString(emptySig))
		_ = writePGFrame(w, 'R', fin.Bytes())
		_ = w.Flush()
	})
	runAttack("downgrade_to_cleartext_after_sasl", func(r *bufio.Reader, w *bufio.Writer) {
		var buf bytes.Buffer
		_ = binary.Write(&buf, binary.BigEndian, uint32(10))
		_ = writeCString(&buf, "SCRAM-SHA-256")
		buf.WriteByte(0)
		_ = writePGFrame(w, 'R', buf.Bytes())
		_ = w.Flush()
		_, _, _ = readServerFrame(r)
		_ = writePGFrame(w, 'R', []byte{0, 0, 0, 3})
		_ = w.Flush()
	})
	runAttack("ready_without_auth", func(_ *bufio.Reader, w *bufio.Writer) {
		_ = writePGFrame(w, 'Z', []byte{'I'})
		_ = w.Flush()
	})
	runAttack("sasl_final_without_auth_ok", func(r *bufio.Reader, w *bufio.Writer) {
		var buf bytes.Buffer
		_ = binary.Write(&buf, binary.BigEndian, uint32(10))
		_ = writeCString(&buf, "SCRAM-SHA-256")
		buf.WriteByte(0)
		_ = writePGFrame(w, 'R', buf.Bytes())
		_ = w.Flush()
		_, initPayload, err := readServerFrame(r)
		if err != nil {
			return
		}
		idx := bytes.IndexByte(initPayload, 0)
		clientFirstBare := strings.TrimPrefix(string(initPayload[idx+5:]), "n,,")
		var clientNonce string
		for _, part := range strings.Split(clientFirstBare, ",") {
			if strings.HasPrefix(part, "r=") {
				clientNonce = part[2:]
			}
		}
		salt := []byte("0123456789abcdef")
		serverFirst := fmt.Sprintf("r=%ssrvnonce123,s=%s,i=10", clientNonce, base64.StdEncoding.EncodeToString(salt))
		var cont bytes.Buffer
		_ = binary.Write(&cont, binary.BigEndian, uint32(11))
		cont.WriteString(serverFirst)
		_ = writePGFrame(w, 'R', cont.Bytes())
		_ = w.Flush()
		_, finReq, err := readServerFrame(r)
		if err != nil {
			return
		}
		pIdx := strings.Index(string(finReq), ",p=")
		authMsg := clientFirstBare + "," + serverFirst + "," + string(finReq[:pIdx])
		salted := pbkdf2SHA256([]byte("pw"), salt, 10, sha256.Size)
		serverSig := hmacSHA256(hmacSHA256(salted, []byte("Server Key")), []byte(authMsg))
		var fin bytes.Buffer
		_ = binary.Write(&fin, binary.BigEndian, uint32(12))
		fin.WriteString("v=" + base64.StdEncoding.EncodeToString(serverSig))
		_ = writePGFrame(w, 'R', fin.Bytes())
		// 违规跳过 AuthenticationOk(0) 直接发送 ReadyForQuery('Z')
		_ = writePGFrame(w, 'Z', []byte{'I'})
		_ = w.Flush()
	})
}

func TestH202DSNTLSTxRollbackCancelAndFrameBounds(t *testing.T) {
	// 1. ParseDSN 默认 verify-full，拒绝 prefer/channel_binding=require/溢出 timeout/引号缺分隔符/SearchPath 注入/NUL
	defCfg, err := ParseDSN("postgres://evo:pw@db.internal/evo")
	if err != nil || defCfg.SSLMode != "verify-full" {
		t.Fatalf("expected default SSLMode verify-full, got cfg=%+v err=%v", defCfg, err)
	}
	for _, badDSN := range []string{
		"postgres://evo:pw@db.internal/evo?sslmode=prefer",
		"postgres://evo:pw@db.internal/evo?channel_binding=require",
		"postgres://evo:pw@db.internal/evo?connect_timeout=99999999999999",
		"postgres://evo:pw@db.internal/evo?search_path=public%20-c%20log_statement=all",
		"postgres://evo:pw@db.internal/evo?application_name=bad%00app",
		"postgres://evo:pw@db.internal/evo?ssl_mode=disable",
		"host=127.0.0.1 bogus sslmode=disable",
		"user='evo'dbname=test sslmode=disable",
	} {
		if _, err := ParseDSN(badDSN); err == nil {
			t.Fatalf("expected ParseDSN to reject %q", badDSN)
		}
	}
	okSP, err := ParseDSN("postgres://evo:pw@db.internal/evo?search_path=$user,%20app_schema")
	if err != nil || okSP.SearchPath != "$user,app_schema" {
		t.Fatalf("expected normalized search_path $user,app_schema, got %+v err=%v", okSP, err)
	}
	haCfg, err := ParseDSN("host=db.internal hostaddr=10.0.0.9 user=evo")
	if err != nil || haCfg.Host != "db.internal" || haCfg.Address() != "10.0.0.9:5432" {
		t.Fatalf("expected Host and HostAddr preserved separately, got %+v addr=%s err=%v", haCfg, haCfg.Address(), err)
	}

	// 2. verify-ca 复用预加载 CA 校验链（即使主机名不匹配也通过，但拒绝未知 CA）
	certPEM, keyPEM := generateSelfSignedCert(t)
	certPath := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(certPath, certPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	tlsCert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	var gotSNI string
	srv := startMockPGServer(t, mockPGOptions{
		authMode: "ok",
		user:     "evo",
		password: "pw",
		tlsConfig: &tls.Config{
			Certificates: []tls.Certificate{tlsCert},
			GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
				gotSNI = hello.ServerName
				return nil, nil
			},
		},
	})
	defer srv.close()

	vcaDSN := fmt.Sprintf("postgres://evo:pw@other-host.internal:5432/evo?sslmode=verify-ca&sslrootcert=%s", certPath)
	vcaDB, err := OpenDBWithDialer(vcaDSN, srv.dialContext)
	if err != nil {
		t.Fatal(err)
	}
	defer vcaDB.Close()
	if err := vcaDB.PingContext(context.Background()); err != nil {
		t.Fatalf("expected verify-ca with matching CA to pass despite hostname mismatch, got %v", err)
	}
	if gotSNI != "other-host.internal" {
		t.Fatalf("expected SNI other-host.internal in verify-ca, got %q", gotSNI)
	}

	// 3. 'Z' 追踪脏事务状态并在 ResetSession 自动发送 ROLLBACK；'K' 保存 BackendKeyData 并支持 CancelRequest
	var sawRollback atomic.Bool
	cancelCh := make(chan struct{}, 1)
	releaseHang := make(chan struct{})
	var wg sync.WaitGroup
	ln := newPipeListener("127.0.0.1:5432")
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			nc, err := ln.Accept()
			if err != nil {
				return
			}
			wg.Add(1)
			go func(c net.Conn) {
				defer wg.Done()
				defer c.Close()
				var lenBuf [4]byte
				if _, err := io.ReadFull(c, lenBuf[:]); err != nil {
					return
				}
				startup := make([]byte, int(binary.BigEndian.Uint32(lenBuf[:]))-4)
				if _, err := io.ReadFull(c, startup); err != nil {
					return
				}
				code := binary.BigEndian.Uint32(startup[0:4])
				if code == pgCancelRequest {
					pid := binary.BigEndian.Uint32(startup[4:8])
					sec := binary.BigEndian.Uint32(startup[8:12])
					if pid == 1234 && sec == 5678 {
						select {
						case cancelCh <- struct{}{}:
						default:
						}
					}
					return
				}
				r := bufio.NewReader(c)
				w := bufio.NewWriter(c)
				_ = writePGFrame(w, 'R', []byte{0, 0, 0, 0})
				var kbuf [8]byte
				binary.BigEndian.PutUint32(kbuf[0:4], 1234)
				binary.BigEndian.PutUint32(kbuf[4:8], 5678)
				_ = writePGFrame(w, 'K', kbuf[:])
				_ = writePGFrame(w, 'Z', []byte{'I'})
				_ = w.Flush()
				for {
					msgType, payload, err := readServerFrame(r)
					if err != nil {
						return
					}
					if msgType == 'X' {
						return
					}
					q := strings.TrimRight(string(payload), "\x00")
					switch {
					case strings.HasPrefix(q, "BEGIN"):
						_ = writePGFrame(w, 'C', []byte("BEGIN\x00"))
						_ = writePGFrame(w, 'Z', []byte{'T'})
					case strings.HasPrefix(q, "ROLLBACK"):
						sawRollback.Store(true)
						_ = writePGFrame(w, 'C', []byte("ROLLBACK\x00"))
						_ = writePGFrame(w, 'Z', []byte{'I'})
					case strings.HasPrefix(q, "HANG"):
						<-releaseHang
						_ = writePGFrame(w, 'C', []byte("SELECT 1\x00"))
						_ = writePGFrame(w, 'Z', []byte{'I'})
					default:
						_ = writePGFrame(w, 'C', []byte("OK\x00"))
						_ = writePGFrame(w, 'Z', []byte{'I'})
					}
					_ = w.Flush()
				}
			}(nc)
		}
	}()
	defer func() {
		close(releaseHang)
		_ = ln.Close()
		wg.Wait()
	}()

	cfg, _ := ParseDSN("postgres://evo:pw@127.0.0.1:5432/evo?sslmode=disable")
	conn, err := dialAndHandshake(context.Background(), cfg, ln.DialContext)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if _, err := conn.ExecContext(context.Background(), "BEGIN", nil); err != nil {
		t.Fatal(err)
	}
	if err := conn.ResetSession(context.Background()); err != nil {
		t.Fatalf("ResetSession rollback failed: %v", err)
	}
	if !sawRollback.Load() {
		t.Fatal("expected ResetSession to send ROLLBACK for dirty transaction")
	}

	hangCtx, cancel := context.WithTimeout(context.Background(), 40*time.Millisecond)
	defer cancel()
	if _, err := conn.ExecContext(hangCtx, "HANG", nil); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected context.DeadlineExceeded on HANG, got %v", err)
	}
	select {
	case <-cancelCh:
	case <-time.After(2 * time.Second):
		t.Fatal("expected CancelRequest with BackendKeyData on query cancellation")
	}

	// 4. parseRowDescription / parseDataRow 边界保护
	var hugeCols [2]byte
	binary.BigEndian.PutUint16(hugeCols[:], 50000)
	if _, err := parseRowDescription(hugeCols[:]); err == nil {
		t.Fatal("expected parseRowDescription to reject excessive numCols")
	}
	var overflowRow [6]byte
	binary.BigEndian.PutUint16(overflowRow[0:2], 1)
	binary.BigEndian.PutUint32(overflowRow[2:6], 0x7fffffff)
	if _, err := parseDataRow(overflowRow[:], []columnMeta{{name: "x", oid: 25}}); err == nil {
		t.Fatal("expected parseDataRow to reject overflowing fieldLen")
	}
	var negTwoRow [6]byte
	binary.BigEndian.PutUint16(negTwoRow[0:2], 1)
	binary.BigEndian.PutUint32(negTwoRow[2:6], 0xfffffffe)
	if _, err := parseDataRow(negTwoRow[:], []columnMeta{{name: "x", oid: 25}}); err == nil {
		t.Fatal("expected parseDataRow to reject negative fieldLen -2")
	}
}
