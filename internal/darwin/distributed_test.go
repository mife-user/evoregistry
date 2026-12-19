package darwin

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/evoregistry/evoregistry/internal/events"
	"github.com/evoregistry/evoregistry/internal/ledger"
	"github.com/evoregistry/evoregistry/internal/model"
	"github.com/evoregistry/evoregistry/internal/store"
	"github.com/evoregistry/evoregistry/internal/store/pgwire"
	v1 "github.com/evoregistry/evoregistry/pkg/api/v1"
	"github.com/evoregistry/evoregistry/pkg/cloudevents"
)

type darwinPipeListener struct {
	addr   net.Addr
	conns  chan net.Conn
	closed chan struct{}
	once   sync.Once
}

func newDarwinPipeListener(addrStr string) *darwinPipeListener {
	tcpAddr, _ := net.ResolveTCPAddr("tcp", addrStr)
	if tcpAddr == nil {
		tcpAddr = &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 6379}
	}
	return &darwinPipeListener{
		addr:   tcpAddr,
		conns:  make(chan net.Conn, 64),
		closed: make(chan struct{}),
	}
}

func (l *darwinPipeListener) DialContext(ctx context.Context, _, _ string) (net.Conn, error) {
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

func (l *darwinPipeListener) Accept() (net.Conn, error) {
	select {
	case <-l.closed:
		return nil, net.ErrClosed
	case c := <-l.conns:
		return c, nil
	}
}

func (l *darwinPipeListener) Close() error {
	l.once.Do(func() { close(l.closed) })
	return nil
}

func (l *darwinPipeListener) Addr() net.Addr { return l.addr }

type mockRedisNode struct {
	ln       *darwinPipeListener
	password string
	down     atomic.Bool
	mu       sync.Mutex
	kv       map[string]mockRedisVal
	wg       sync.WaitGroup
}

type mockRedisVal struct {
	val       string
	expiresAt time.Time
}

func startMockRedisNode(t *testing.T, addr, password string) *mockRedisNode {
	t.Helper()
	ln := newDarwinPipeListener(addr)
	n := &mockRedisNode{
		ln:       ln,
		password: password,
		kv:       make(map[string]mockRedisVal),
	}
	n.wg.Add(1)
	go func() {
		defer n.wg.Done()
		for {
			nc, err := ln.Accept()
			if err != nil {
				return
			}
			n.wg.Add(1)
			go func(c net.Conn) {
				defer n.wg.Done()
				n.serveConn(c)
			}(nc)
		}
	}()
	return n
}

func (n *mockRedisNode) dialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	if n.down.Load() {
		return nil, errors.New("connection refused")
	}
	return n.ln.DialContext(ctx, network, addr)
}

func (n *mockRedisNode) close() {
	_ = n.ln.Close()
	n.wg.Wait()
}

func (n *mockRedisNode) serveConn(nc net.Conn) {
	defer nc.Close()
	r := bufio.NewReader(nc)
	w := bufio.NewWriter(nc)
	authed := n.password == ""

	for {
		args, err := readRESPArray(r)
		if err != nil {
			return
		}
		if len(args) == 0 {
			continue
		}
		cmd := strings.ToUpper(args[0])
		switch cmd {
		case "AUTH":
			if len(args) >= 2 && args[1] == n.password {
				authed = true
				_, _ = w.WriteString("+OK\r\n")
			} else {
				_, _ = w.WriteString("-ERR invalid password\r\n")
			}
		case "SET":
			if !authed || len(args) < 6 {
				_, _ = w.WriteString("-ERR syntax or auth\r\n")
				break
			}
			key, val := args[1], args[2]
			ttlMS, _ := strconv.ParseInt(args[5], 10, 64)
			now := time.Now()
			n.mu.Lock()
			cur, exists := n.kv[key]
			if exists && !cur.expiresAt.After(now) {
				delete(n.kv, key)
				exists = false
			}
			if exists {
				_, _ = w.WriteString("$-1\r\n")
			} else {
				n.kv[key] = mockRedisVal{val: val, expiresAt: now.Add(time.Duration(ttlMS) * time.Millisecond)}
				_, _ = w.WriteString("+OK\r\n")
			}
			n.mu.Unlock()
		case "EVAL":
			if !authed || len(args) < 5 {
				_, _ = w.WriteString("-ERR syntax or auth\r\n")
				break
			}
			key, token := args[3], args[4]
			n.mu.Lock()
			cur, exists := n.kv[key]
			deleted := 0
			if exists && cur.val == token {
				delete(n.kv, key)
				deleted = 1
			}
			n.mu.Unlock()
			_, _ = fmt.Fprintf(w, ":%d\r\n", deleted)
		default:
			_, _ = w.WriteString("-ERR unknown command\r\n")
		}
		_ = w.Flush()
	}
}

func readRESPArray(r *bufio.Reader) ([]string, error) {
	line, err := r.ReadString('\n')
	if err != nil {
		return nil, err
	}
	if !strings.HasPrefix(line, "*") {
		return nil, fmt.Errorf("expected *, got %q", line)
	}
	count, err := strconv.Atoi(strings.TrimRight(line[1:], "\r\n"))
	if err != nil || count < 0 {
		return nil, errors.New("invalid resp array count")
	}
	args := make([]string, 0, count)
	for i := 0; i < count; i++ {
		lenLine, err := r.ReadString('\n')
		if err != nil {
			return nil, err
		}
		sz, err := strconv.Atoi(strings.TrimRight(lenLine[1:], "\r\n"))
		if err != nil || sz < 0 {
			return nil, errors.New("invalid bulk len")
		}
		buf := make([]byte, sz+2)
		if _, err := io.ReadFull(r, buf); err != nil {
			return nil, err
		}
		args = append(args, string(buf[:sz]))
	}
	return args, nil
}

func TestRedisRedlockQuorumAndRollback(t *testing.T) {
	n1 := startMockRedisNode(t, "127.0.0.1:6379", "sec")
	n2 := startMockRedisNode(t, "127.0.0.1:6380", "sec")
	n3 := startMockRedisNode(t, "127.0.0.1:6381", "sec")
	defer n1.close()
	defer n2.close()
	defer n3.close()

	rl, err := NewRedisRedlock([]RedisNodeConfig{
		{Addr: "127.0.0.1:6379", Password: "sec", DialContext: n1.dialContext},
		{Addr: "127.0.0.1:6380", Password: "sec", DialContext: n2.dialContext},
		{Addr: "127.0.0.1:6381", Password: "sec", DialContext: n3.dialContext},
	})
	if err != nil {
		t.Fatal(err)
	}

	// 1. 3 节点存活 -> 成功抢占互斥锁，第二次抢占被拒绝，释放后可再次获取
	lease, ok, err := rl.TryAcquire(context.Background(), "lock-a", 500*time.Millisecond)
	if err != nil || !ok {
		t.Fatalf("expected redlock acquire success, ok=%v err=%v", ok, err)
	}
	_, ok2, err := rl.TryAcquire(context.Background(), "lock-a", 500*time.Millisecond)
	if err != nil || ok2 {
		t.Fatalf("expected concurrent acquire rejected, ok=%v err=%v", ok2, err)
	}
	if err := lease.Release(context.Background()); err != nil {
		t.Fatalf("lease Release failed: %v", err)
	}

	// 2. 2 个节点宕机 -> 未达多数派 -> 返回明确错误且自动回滚释放第 1 个节点
	n2.down.Store(true)
	n3.down.Store(true)
	_, ok3, err := rl.TryAcquire(context.Background(), "lock-b", 500*time.Millisecond)
	if err == nil || ok3 {
		t.Fatalf("expected quorum unreachable error when 2/3 nodes down, ok=%v err=%v", ok3, err)
	}
	n1.mu.Lock()
	_, stillLockedOnN1 := n1.kv["lock-b"]
	n1.mu.Unlock()
	if stillLockedOnN1 {
		t.Fatal("expected lock-b rolled back on surviving node n1 when quorum failed")
	}

	// 恢复节点后应能正常获取 lock-b
	n2.down.Store(false)
	n3.down.Store(false)
	leaseB, ok4, err := rl.TryAcquire(context.Background(), "lock-b", 500*time.Millisecond)
	if err != nil || !ok4 {
		t.Fatalf("expected acquire after recovery, ok=%v err=%v", ok4, err)
	}
	_ = leaseB.Release(context.Background())
}

func TestPostgresAdvisoryLocker(t *testing.T) {
	ln := newDarwinPipeListener("127.0.0.1:5432")
	defer ln.Close()

	var lockMu sync.Mutex
	heldLocks := make(map[int64]bool)

	var wg sync.WaitGroup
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
				ml := int(binary.BigEndian.Uint32(lenBuf[:]))
				buf := make([]byte, ml-4)
				if _, err := io.ReadFull(c, buf); err != nil {
					return
				}
				r := bufio.NewReader(c)
				w := bufio.NewWriter(c)
				// AuthenticationOk + ReadyForQuery
				_, _ = w.Write([]byte{'R', 0, 0, 0, 8, 0, 0, 0, 0, 'Z', 0, 0, 0, 5, 'I'})
				_ = w.Flush()

				var lastQ string
				var lastParam string
				for {
					var hdr [5]byte
					if _, err := io.ReadFull(r, hdr[:]); err != nil {
						return
					}
					flen := int(binary.BigEndian.Uint32(hdr[1:5])) - 4
					var payload []byte
					if flen > 0 {
						payload = make([]byte, flen)
						if _, err := io.ReadFull(r, payload); err != nil {
							return
						}
					}
					switch hdr[0] {
					case 'X':
						return
					case 'P':
						i := strings.IndexByte(string(payload), 0) + 1
						j := strings.IndexByte(string(payload[i:]), 0)
						lastQ = string(payload[i : i+j])
						_, _ = w.Write([]byte{'1', 0, 0, 0, 4})
					case 'B':
						// extract single int64 text param
						parts := strings.Split(string(payload), "\x00")
						_ = parts
						// last 4+bytes in Bind
						idx := len(payload) - 2
						for k := idx; k >= 0; k-- {
							if payload[k] == 0 {
								_ = k
								break
							}
						}
						// parse using standard offset: 2 null strings, int16(0), int16(1), int32(len), bytes
						p := 2
						p += 4 // fmt=0, count=1
						if p+4 <= len(payload) {
							l := int(binary.BigEndian.Uint32(payload[p : p+4]))
							p += 4
							if l > 0 && p+l <= len(payload) {
								lastParam = string(payload[p : p+l])
							}
						}
						_, _ = w.Write([]byte{'2', 0, 0, 0, 4})
					case 'E':
						id, _ := strconv.ParseInt(lastParam, 10, 64)
						lockMu.Lock()
						res := "f"
						if strings.Contains(lastQ, "pg_try_advisory_lock") {
							if !heldLocks[id] {
								heldLocks[id] = true
								res = "t"
							}
						} else if strings.Contains(lastQ, "pg_advisory_unlock") {
							if heldLocks[id] {
								delete(heldLocks, id)
								res = "t"
							}
						}
						lockMu.Unlock()
						// RowDescription (1 bool col) + DataRow + CommandComplete
						var tdBody []byte
						tdBody = append(tdBody, 0, 1) // 1 col
						tdBody = append(tdBody, 'o', 'k', 0)
						tdBody = append(tdBody, 0, 0, 0, 0, 0, 0, 0, 0, 0, 16, 255, 255, 255, 255, 255, 255, 0, 0)
						var tdHdr [5]byte
						tdHdr[0] = 'T'
						binary.BigEndian.PutUint32(tdHdr[1:5], uint32(4+len(tdBody)))
						_, _ = w.Write(tdHdr[:])
						_, _ = w.Write(tdBody)

						dr := []byte{'D', 0, 0, 0, 11, 0, 1, 0, 0, 0, 1, res[0]}
						_, _ = w.Write(dr)
						_, _ = w.Write([]byte{'C', 0, 0, 0, 13})
						_, _ = w.WriteString("SELECT 1\x00")
					case 'S':
						_, _ = w.Write([]byte{'Z', 0, 0, 0, 5, 'I'})
						_ = w.Flush()
					}
				}
			}(nc)
		}
	}()
	defer func() {
		_ = ln.Close()
		wg.Wait()
	}()

	db, err := pgwire.OpenDBWithDialer("postgres://evo:pw@127.0.0.1:5432/evo?sslmode=disable", ln.DialContext)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	locker, err := NewPostgresAdvisoryLocker(db)
	if err != nil {
		t.Fatal(err)
	}

	lease1, ok, err := locker.TryAcquire(context.Background(), "tool:fin|v1|err", 2*time.Second)
	if err != nil || !ok {
		t.Fatalf("expected pg advisory lock acquired, ok=%v err=%v", ok, err)
	}
	_, ok2, err := locker.TryAcquire(context.Background(), "tool:fin|v1|err", 2*time.Second)
	if err != nil || ok2 {
		t.Fatalf("expected second acquire rejected while locked, ok=%v err=%v", ok2, err)
	}
	if err := lease1.Release(context.Background()); err != nil {
		t.Fatalf("Release failed: %v", err)
	}
	lease2, ok3, err := locker.TryAcquire(context.Background(), "tool:fin|v1|err", 2*time.Second)
	if err != nil || !ok3 {
		t.Fatalf("expected acquire succeeded after release, ok=%v err=%v", ok3, err)
	}
	// 已取消的 ctx 传给 Release 也必须使用 WithoutCancel 解锁，不得泄漏会话锁
	canceledCtx, cancelFn := context.WithCancel(context.Background())
	cancelFn()
	if err := lease2.Release(canceledCtx); err != nil {
		t.Fatalf("Release with canceled ctx failed: %v", err)
	}
	lease3, ok4, err := locker.TryAcquire(context.Background(), "tool:fin|v1|err", 2*time.Second)
	if err != nil || !ok4 {
		t.Fatalf("expected acquire succeeded after canceled-ctx release, ok=%v err=%v", ok4, err)
	}
	_ = lease3.Release(context.Background())
}

func TestBudgetGuardAndWorkerEnforcement(t *testing.T) {
	now := time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC)
	bg := NewBudgetGuard(BudgetConfig{
		MaxTokensPerHour:        100,
		MaxTokensPerToolPerHour: 60,
		MaxCostUSDPerDay:        1.0,
		CostPer1KPromptUSD:      0.5,
		CostPer1KCompletionUSD:  1.0,
		Now:                     func() time.Time { return now },
	})

	if err := bg.CheckAllowed("tool:a"); err != nil {
		t.Fatal(err)
	}
	bg.RecordUsage("tool:a", TokenUsage{PromptTokens: 40, CompletionTokens: 20, TotalTokens: 60})

	// 单工具每小时 60 上限触发
	if err := bg.CheckAllowed("tool:a"); !errors.Is(err, ErrBudgetExceeded) {
		t.Fatalf("expected ErrBudgetExceeded for tool:a, got %v", err)
	}
	// tool:b 仍允许，但再消耗 40 后触发全局 100 上限
	if err := bg.CheckAllowed("tool:b"); err != nil {
		t.Fatal(err)
	}
	bg.RecordUsage("tool:b", TokenUsage{PromptTokens: 20, CompletionTokens: 20, TotalTokens: 40})
	if err := bg.CheckAllowed("tool:b"); !errors.Is(err, ErrBudgetExceeded) {
		t.Fatalf("expected global hourly ErrBudgetExceeded, got %v", err)
	}

	// 验证 Worker 遇到超预算时直接熔断工单而不调用 LLM
	st, _ := store.NewMemoryWALStore("")
	bus := events.NewMemoryBus(50)
	led := ledger.NewService(st, bus)
	prov := NewDeterministicRepairProvider()
	w := NewWorker(prov, st, led, nil, bus)
	w.SetBudgetGuard(bg)

	art := v1.ToolArtifact{
		Name:            "tool:b",
		ContentHash:     "sha256:parent1",
		ActorRole:       v1.ActorHuman,
		CreatedBy:       "human:test",
		SideEffectLevel: v1.SideEffectReadOnly,
		Payload:         v1.ToolPayload{Entrypoint: "main:execute", SourceCode: "def execute(p): return {}"},
	}
	_ = st.PutArtifact(store.ArtifactRecord{Artifact: art, State: model.ArtifactActive}, nil)

	err := w.HandleSLABreached(context.Background(), cloudevents.NewEvent(
		cloudevents.EventTelemetrySLABreached, "tel", "sha256:parent1",
		map[string]any{"tool_name": "tool:b", "failed_hash": "sha256:parent1", "error_signature": "e1"},
	))
	if !errors.Is(err, ErrBudgetExceeded) {
		t.Fatalf("expected Worker HandleSLABreached blocked by ErrBudgetExceeded, got %v", err)
	}
	runs := st.ListEvolutionRuns()
	if len(runs) != 1 || runs[0].State != string(model.RunQuarantined) {
		t.Fatalf("expected evolution run quarantined on budget exceeded, got %+v", runs)
	}

	// 验证 Reserve/Settle 防止并发 TOCTOU 超额
	bg2 := NewBudgetGuard(BudgetConfig{
		MaxTokensPerHour: 100,
		Now:              func() time.Time { return now },
	})
	res1, err := bg2.Reserve("tool:c", 80)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := bg2.Reserve("tool:c", 50); !errors.Is(err, ErrBudgetExceeded) {
		t.Fatalf("expected second concurrent Reserve blocked after first reserved 80/100, got %v", err)
	}
	// 失败回滚：Settle(0) 释放预占后可再次 Reserve
	bg2.Settle(&res1, TokenUsage{})
	if _, err := bg2.Reserve("tool:c", 50); err != nil {
		t.Fatalf("expected Reserve allowed after zero settle rollback, got %v", err)
	}
}

func TestRedisRedlockHardeningH302(t *testing.T) {
	// 1. 拒绝重复节点配置（含负数 DB、等价 localhost/127.0.0.1、IPv4-mapped IPv6）
	for _, pair := range [][]RedisNodeConfig{
		{{Addr: "127.0.0.1:6379", DB: 0}, {Addr: " 127.0.0.1:6379 ", DB: 0}},
		{{Addr: "127.0.0.1:6379", DB: -1}},
		{{Addr: "127.0.0.1:6379", DB: 0}, {Addr: "localhost:6379", DB: 0}},
		{{Addr: "127.0.0.1:6379", DB: 0}, {Addr: "[::ffff:127.0.0.1]:6379", DB: 0}},
		{{Addr: "127.0.0.1:6379", DB: 0}, {Addr: "127.0.0.1:6379", DB: 1}},
	} {
		if _, err := NewRedisRedlock(pair); err == nil {
			t.Fatalf("expected invalid/duplicate redis redlock config rejected: %+v", pair)
		}
	}
	if _, err := readRESPValue(bufio.NewReader(strings.NewReader("$-2\r\n"))); err == nil {
		t.Fatal("expected invalid bulk string length $-2 rejected")
	}

	// 2. readRESPLineBounded 限制行长与严格 CRLF
	if _, err := readRESPLineBounded(bufio.NewReader(strings.NewReader("+"+strings.Repeat("X", maxRESPLineBytes+10)+"\r\n")), maxRESPLineBytes); err == nil {
		t.Fatal("expected oversized RESP line rejected")
	}
	if _, err := readRESPValue(bufio.NewReader(strings.NewReader("+OK\n"))); err == nil {
		t.Fatal("expected RESP line without CRLF rejected")
	}

	// 3. Release 失败后可重试（不再受 sync.Once 阻断）且向全部节点释放
	n1 := startMockRedisNode(t, "127.0.0.1:6391", "")
	n2 := startMockRedisNode(t, "127.0.0.1:6392", "")
	n3 := startMockRedisNode(t, "127.0.0.1:6393", "")
	defer n1.close()
	defer n2.close()
	defer n3.close()
	rl, err := NewRedisRedlock([]RedisNodeConfig{
		{Addr: "127.0.0.1:6391", DialContext: n1.dialContext},
		{Addr: "127.0.0.1:6392", DialContext: n2.dialContext},
		{Addr: "127.0.0.1:6393", DialContext: n3.dialContext},
	})
	if err != nil {
		t.Fatal(err)
	}
	lease, ok, err := rl.TryAcquire(context.Background(), "retry-key", 2*time.Second)
	if err != nil || !ok {
		t.Fatalf("acquire failed: ok=%v err=%v", ok, err)
	}
	n3.down.Store(true)
	if err := lease.Release(context.Background()); err == nil {
		t.Fatal("expected Release error while n3 is down")
	}
	// n3 恢复后重试 Release 应成功解锁 n3
	n3.down.Store(false)
	if err := lease.Release(context.Background()); err != nil {
		t.Fatalf("expected retry Release to succeed after n3 recovery, got %v", err)
	}
	n3.mu.Lock()
	_, stillHeld := n3.kv["retry-key"]
	n3.mu.Unlock()
	if stillHeld {
		t.Fatal("expected retry-key released on recovered node n3")
	}
}

func TestH306PostgresAdvisoryLockerRenewAndBadConnDiscard(t *testing.T) {
	ln := newDarwinPipeListener("127.0.0.1:5432")
	defer ln.Close()

	var mu sync.Mutex
	heldLocks := make(map[int64]bool)
	var connCount atomic.Int32
	var failUnlock atomic.Bool
	var failPing atomic.Bool

	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			nc, err := ln.Accept()
			if err != nil {
				return
			}
			connCount.Add(1)
			wg.Add(1)
			go func(c net.Conn) {
				defer wg.Done()
				defer c.Close()
				var lenBuf [4]byte
				if _, err := io.ReadFull(c, lenBuf[:]); err != nil {
					return
				}
				ml := int(binary.BigEndian.Uint32(lenBuf[:]))
				buf := make([]byte, ml-4)
				if _, err := io.ReadFull(c, buf); err != nil {
					return
				}
				r := bufio.NewReader(c)
				w := bufio.NewWriter(c)
				_, _ = w.Write([]byte{'R', 0, 0, 0, 8, 0, 0, 0, 0, 'Z', 0, 0, 0, 5, 'I'})
				_ = w.Flush()

				var lastQ, lastParam string
				for {
					var hdr [5]byte
					if _, err := io.ReadFull(r, hdr[:]); err != nil {
						return
					}
					flen := int(binary.BigEndian.Uint32(hdr[1:5])) - 4
					var payload []byte
					if flen > 0 {
						payload = make([]byte, flen)
						if _, err := io.ReadFull(r, payload); err != nil {
							return
						}
					}
					switch hdr[0] {
					case 'X':
						return
					case 'P':
						i := strings.IndexByte(string(payload), 0) + 1
						j := strings.IndexByte(string(payload[i:]), 0)
						lastQ = string(payload[i : i+j])
						_, _ = w.Write([]byte{'1', 0, 0, 0, 4})
					case 'B':
						p := 6
						if p+4 <= len(payload) {
							l := int(binary.BigEndian.Uint32(payload[p : p+4]))
							p += 4
							if l > 0 && p+l <= len(payload) {
								lastParam = string(payload[p : p+l])
							}
						}
						_, _ = w.Write([]byte{'2', 0, 0, 0, 4})
					case 'E':
						if strings.Contains(lastQ, "SELECT 1") {
							if failPing.Load() {
								return
							}
							var tdBody []byte
							tdBody = append(tdBody, 0, 1)
							tdBody = append(tdBody, 'n', 0)
							tdBody = append(tdBody, 0, 0, 0, 0, 0, 0, 0, 0, 0, 23, 255, 255, 255, 255, 255, 255, 0, 0)
							var tdHdr [5]byte
							tdHdr[0] = 'T'
							binary.BigEndian.PutUint32(tdHdr[1:5], uint32(4+len(tdBody)))
							_, _ = w.Write(tdHdr[:])
							_, _ = w.Write(tdBody)
							_, _ = w.Write([]byte{'D', 0, 0, 0, 11, 0, 1, 0, 0, 0, 1, '1'})
							_, _ = w.Write([]byte{'C', 0, 0, 0, 13})
							_, _ = w.WriteString("SELECT 1\x00")
							continue
						}
						id, _ := strconv.ParseInt(lastParam, 10, 64)
						mu.Lock()
						res := "f"
						if strings.Contains(lastQ, "pg_try_advisory_lock") {
							if !heldLocks[id] {
								heldLocks[id] = true
								res = "t"
							}
						} else if strings.Contains(lastQ, "pg_advisory_unlock") {
							if failUnlock.Load() {
								mu.Unlock()
								return // 模拟断连导致解锁失败
							}
							if heldLocks[id] {
								delete(heldLocks, id)
								res = "t"
							}
						}
						mu.Unlock()
						var tdBody []byte
						tdBody = append(tdBody, 0, 1)
						tdBody = append(tdBody, 'o', 'k', 0)
						tdBody = append(tdBody, 0, 0, 0, 0, 0, 0, 0, 0, 0, 16, 255, 255, 255, 255, 255, 255, 0, 0)
						var tdHdr [5]byte
						tdHdr[0] = 'T'
						binary.BigEndian.PutUint32(tdHdr[1:5], uint32(4+len(tdBody)))
						_, _ = w.Write(tdHdr[:])
						_, _ = w.Write(tdBody)
						_, _ = w.Write([]byte{'D', 0, 0, 0, 11, 0, 1, 0, 0, 0, 1, res[0]})
						_, _ = w.Write([]byte{'C', 0, 0, 0, 13})
						_, _ = w.WriteString("SELECT 1\x00")
					case 'S':
						_, _ = w.Write([]byte{'Z', 0, 0, 0, 5, 'I'})
						_ = w.Flush()
					}
				}
			}(nc)
		}
	}()
	defer func() {
		_ = ln.Close()
		wg.Wait()
	}()

	db, err := pgwire.OpenDBWithDialer("postgres://evo:pw@127.0.0.1:5432/evo?sslmode=disable", ln.DialContext)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	locker, err := NewPostgresAdvisoryLocker(db)
	if err != nil {
		t.Fatal(err)
	}

	// 1. Renew 成功延长有效期
	lease1, ok, err := locker.TryAcquire(context.Background(), "pg-renew-key", 150*time.Millisecond)
	if err != nil || !ok {
		t.Fatalf("TryAcquire failed: ok=%v err=%v", ok, err)
	}
	rl, ok := lease1.(RenewableLease)
	if !ok {
		t.Fatal("expected pgAdvisoryLease to implement RenewableLease")
	}
	exp1 := rl.ExpiresAt()
	time.Sleep(30 * time.Millisecond)
	if err := rl.Renew(context.Background(), 500*time.Millisecond); err != nil {
		t.Fatalf("Renew failed: %v", err)
	}
	if !rl.ExpiresAt().After(exp1) {
		t.Fatalf("expected ExpiresAt extended after Renew: before=%v after=%v", exp1, rl.ExpiresAt())
	}

	// 2. 解锁断连时必须标记 ErrBadConn 丢弃旧连接，后续 TryAcquire 打开新连接
	beforeConns := connCount.Load()
	failUnlock.Store(true)
	if err := lease1.Release(context.Background()); err == nil {
		t.Fatal("expected Release error when server drops connection during unlock")
	}
	failUnlock.Store(false)
	lease2, ok, err := locker.TryAcquire(context.Background(), "pg-other-key", 2*time.Second)
	if err != nil || !ok {
		t.Fatalf("expected new acquire on fresh conn after bad conn discard, ok=%v err=%v", ok, err)
	}
	if connCount.Load() <= beforeConns {
		t.Fatalf("expected bad connection discarded and new connection opened (before=%d after=%d)", beforeConns, connCount.Load())
	}
	// 3. Renew 断连返回 ErrLeaseLost 并销毁连接
	failPing.Store(true)
	if err := lease2.(RenewableLease).Renew(context.Background(), time.Second); !errors.Is(err, ErrLeaseLost) {
		t.Fatalf("expected ErrLeaseLost on Renew disconnect, got %v", err)
	}
	failPing.Store(false)

	// 4. MemoryLocker 续租与过期校验
	ml := NewMemoryLocker()
	mLease, ok, err := ml.TryAcquire(context.Background(), "mem-k", 50*time.Millisecond)
	if err != nil || !ok {
		t.Fatalf("memory TryAcquire failed: %v", err)
	}
	if err := mLease.(RenewableLease).Renew(context.Background(), 500*time.Millisecond); err != nil {
		t.Fatalf("memory Renew failed: %v", err)
	}
	_ = mLease.Release(context.Background())
	if err := mLease.(RenewableLease).Renew(context.Background(), 500*time.Millisecond); !errors.Is(err, ErrLeaseLost) {
		t.Fatalf("expected ErrLeaseLost after memory lease release, got %v", err)
	}

	// 5. 审查回归：stale timer generation 回调不得释放已续租的 pgAdvisoryLease
	pgStaleLease := &pgAdvisoryLease{
		key:       "gen-test",
		timerGen:  2,
		expiresAt: time.Now().UTC().Add(time.Second),
	}
	if err := pgStaleLease.releaseIfGen(context.Background(), 1); err != nil {
		t.Fatalf("stale releaseIfGen returned error: %v", err)
	}
	if pgStaleLease.released {
		t.Fatal("expected stale timer generation NOT to release renewed lease")
	}

	// 6. 审查回归：redlockLease.Release 在已取消 ctx 下仍须解锁节点，且释放后 Renew 返回 ErrLeaseLost
	n1 := startMockRedisNode(t, "127.0.0.1:6394", "")
	defer n1.close()
	redlock, err := NewRedisRedlock([]RedisNodeConfig{{Addr: "127.0.0.1:6394", DialContext: n1.dialContext}})
	if err != nil {
		t.Fatal(err)
	}
	rLease, ok, err := redlock.TryAcquire(context.Background(), "rl-cancel-rel", 2*time.Second)
	if err != nil || !ok {
		t.Fatalf("redlock acquire failed: ok=%v err=%v", ok, err)
	}
	canceledCtx, cancelFn := context.WithCancel(context.Background())
	cancelFn()
	if err := rLease.Release(canceledCtx); err != nil {
		t.Fatalf("expected redlock Release to succeed even with canceled ctx, got %v", err)
	}
	if err := rLease.(RenewableLease).Renew(context.Background(), time.Second); !errors.Is(err, ErrLeaseLost) {
		t.Fatalf("expected ErrLeaseLost after redlock Release, got %v", err)
	}
}
