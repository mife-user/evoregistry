package darwin

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"testing"
	"time"
)

func startFakeRedis(t *testing.T, failAcquire bool, rejectUnlock bool) func(context.Context, string, string) (net.Conn, error) {
	t.Helper()
	var mu sync.Mutex
	kv := make(map[string]string)
	return func(_ context.Context, _, _ string) (net.Conn, error) {
		c, s := net.Pipe()
		go func() {
			defer func() { _ = s.Close() }()
			br := bufio.NewReader(s)
			for {
				args, err := readFakeRESPArray(br)
				if err != nil || len(args) == 0 {
					return
				}
				cmd := strings.ToUpper(args[0])
				switch cmd {
				case "AUTH":
					_, _ = fmt.Fprint(s, "+OK\r\n")
				case "SELECT":
					_, _ = fmt.Fprint(s, "+OK\r\n")
				case "SET":
					if failAcquire {
						_, _ = fmt.Fprint(s, "$-1\r\n")
						continue
					}
					mu.Lock()
					_, exists := kv[args[1]]
					if !exists {
						kv[args[1]] = args[2]
					}
					mu.Unlock()
					if !exists {
						_, _ = fmt.Fprint(s, "+OK\r\n")
					} else {
						_, _ = fmt.Fprint(s, "$-1\r\n")
					}
				case "EVAL":
					if rejectUnlock {
						_, _ = fmt.Fprint(s, ":0\r\n")
						continue
					}
					if strings.Contains(args[1], "pexpire") {
						_, _ = fmt.Fprint(s, ":1\r\n")
					} else {
						mu.Lock()
						delete(kv, args[3])
						mu.Unlock()
						_, _ = fmt.Fprint(s, ":1\r\n")
					}
				default:
					_, _ = fmt.Fprint(s, "+OK\r\n")
				}
			}
		}()
		return c, nil
	}
}

func readFakeRESPArray(br *bufio.Reader) ([]string, error) {
	line, err := br.ReadString('\n')
	if err != nil {
		return nil, err
	}
	line = strings.TrimRight(line, "\r\n")
	if !strings.HasPrefix(line, "*") {
		return nil, errors.New("expected array")
	}
	var count int
	_, err = fmt.Sscanf(line[1:], "%d", &count)
	if err != nil {
		return nil, err
	}
	args := make([]string, count)
	for i := 0; i < count; i++ {
		hdr, err := br.ReadString('\n')
		if err != nil {
			return nil, err
		}
		var n int
		_, err = fmt.Sscanf(strings.TrimRight(hdr, "\r\n")[1:], "%d", &n)
		if err != nil {
			return nil, err
		}
		buf := make([]byte, n+2)
		if _, err := io.ReadFull(br, buf); err != nil {
			return nil, err
		}
		args[i] = string(buf[:n])
	}
	return args, nil
}

func TestRedisRedlockValidationQuorumRenewAndReleaseCoverage(t *testing.T) {
	// Config validation errors
	if _, err := NewRedisRedlock(nil); err == nil {
		t.Error("expected error for empty nodes")
	}
	if _, err := NewRedisRedlock([]RedisNodeConfig{{Addr: ""}}); err == nil {
		t.Error("expected error for empty addr")
	}
	if _, err := NewRedisRedlock([]RedisNodeConfig{{Addr: "127.0.0.1:6379", DB: -1}}); err == nil {
		t.Error("expected error for negative db")
	}
	if _, err := NewRedisRedlock([]RedisNodeConfig{{Addr: "bad-addr"}}); err == nil {
		t.Error("expected error for malformed addr")
	}
	if _, err := NewRedisRedlock([]RedisNodeConfig{{Addr: "127.0.0.1:99999"}}); err == nil {
		t.Error("expected error for out-of-range port")
	}
	if _, err := NewRedisRedlock([]RedisNodeConfig{{Addr: "localhost:6379"}, {Addr: "127.0.0.1:6379"}}); err == nil {
		t.Error("expected error for duplicate canonical node")
	}

	// Happy path: 3-node quorum acquire, renew, release
	d1 := startFakeRedis(t, false, false)
	d2 := startFakeRedis(t, false, false)
	d3 := startFakeRedis(t, true, false) // minority failure still achieves 2/3 quorum
	rl, err := NewRedisRedlock([]RedisNodeConfig{
		{Addr: "10.0.0.1:6379", Password: "pw", DB: 1, DialContext: d1},
		{Addr: "10.0.0.2:6379", DialContext: d2},
		{Addr: "10.0.0.3:6379", DialContext: d3},
	})
	if err != nil {
		t.Fatalf("NewRedisRedlock failed: %v", err)
	}
	ctx := context.Background()
	if _, _, err := rl.TryAcquire(ctx, "", time.Second); err == nil {
		t.Error("expected error on empty lock key")
	}
	lease, ok, err := rl.TryAcquire(ctx, "evo:lock:test", 2*time.Second)
	if err != nil || !ok || lease == nil {
		t.Fatalf("expected quorum acquire success, got ok=%v err=%v", ok, err)
	}
	if lease.Key() != "evo:lock:test" || lease.ExpiresAt().IsZero() {
		t.Fatalf("unexpected lease metadata: %v %v", lease.Key(), lease.ExpiresAt())
	}
	ren, isRen := lease.(RenewableLease)
	if !isRen {
		t.Fatal("expected Redlock lease to implement RenewableLease")
	}
	if err := ren.Renew(ctx, 2*time.Second); err != nil {
		t.Fatalf("Renew failed: %v", err)
	}
	if err := lease.Release(ctx); err != nil {
		t.Fatalf("Release failed: %v", err)
	}

	// Lost quorum on acquire
	fDial := startFakeRedis(t, true, true)
	rlFail, err := NewRedisRedlock([]RedisNodeConfig{
		{Addr: "10.0.0.4:6379", DialContext: fDial},
		{Addr: "10.0.0.5:6379", DialContext: fDial},
	})
	if err != nil {
		t.Fatalf("NewRedisRedlock fail setup failed: %v", err)
	}
	if _, ok, _ := rlFail.TryAcquire(ctx, "evo:lock:fail", time.Second); ok {
		t.Fatal("expected acquire failure when nodes reject")
	}

	// Renew rejected -> ErrLeaseLost
	rDial := startFakeRedis(t, false, true)
	rlRej, err := NewRedisRedlock([]RedisNodeConfig{
		{Addr: "10.0.0.6:6379", DialContext: rDial},
	})
	if err != nil {
		t.Fatalf("NewRedisRedlock rej setup failed: %v", err)
	}
	lRej, ok, err := rlRej.TryAcquire(ctx, "evo:lock:rej", time.Second)
	if err != nil || !ok {
		t.Fatalf("expected acquire ok for rej test, got ok=%v err=%v", ok, err)
	}
	rejRen, ok := lRej.(RenewableLease)
	if !ok {
		t.Fatal("expected RenewableLease")
	}
	if err := rejRen.Renew(ctx, time.Second); !errors.Is(err, ErrLeaseLost) {
		t.Fatalf("expected ErrLeaseLost on rejected renew, got %v", err)
	}
	_ = lRej.Release(ctx)
}
