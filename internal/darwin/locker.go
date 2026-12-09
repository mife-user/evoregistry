package darwin

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// LockLease 表示已持有的演化互斥锁租约。
type LockLease interface {
	Key() string
	ExpiresAt() time.Time
	Release(ctx context.Context) error
}

// Locker 抽象本地与分布式演化互斥锁（Memory / PostgreSQL Advisory Lock / Redis Redlock）。
type Locker interface {
	TryAcquire(ctx context.Context, key string, ttl time.Duration) (LockLease, bool, error)
}

// MemoryLocker 提供零依赖单进程内演化互斥锁（--dev 默认模式）。
type MemoryLocker struct {
	mu    sync.Mutex
	locks map[string]*memoryLease
}

type memoryLease struct {
	locker    *MemoryLocker
	key       string
	token     uint64
	expiresAt time.Time
	once      sync.Once
}

var memLeaseSeq uint64
var memLeaseSeqMu sync.Mutex

func NewMemoryLocker() *MemoryLocker {
	return &MemoryLocker{
		locks: make(map[string]*memoryLease),
	}
}

func (l *MemoryLocker) TryAcquire(_ context.Context, key string, ttl time.Duration) (LockLease, bool, error) {
	if strings.TrimSpace(key) == "" {
		return nil, false, errors.New("lock key is required")
	}
	if ttl <= 0 {
		ttl = 5 * time.Second
	}
	now := time.Now().UTC()

	l.mu.Lock()
	defer l.mu.Unlock()
	for k, existing := range l.locks {
		if !existing.expiresAt.After(now) {
			delete(l.locks, k)
		}
	}
	if existing, ok := l.locks[key]; ok && existing.expiresAt.After(now) {
		return nil, false, nil
	}

	memLeaseSeqMu.Lock()
	memLeaseSeq++
	tok := memLeaseSeq
	memLeaseSeqMu.Unlock()

	lease := &memoryLease{
		locker:    l,
		key:       key,
		token:     tok,
		expiresAt: now.Add(ttl),
	}
	l.locks[key] = lease
	return lease, true, nil
}

func (m *memoryLease) Key() string          { return m.key }
func (m *memoryLease) ExpiresAt() time.Time { return m.expiresAt }

func (m *memoryLease) Release(_ context.Context) error {
	m.once.Do(func() {
		m.locker.mu.Lock()
		if cur, ok := m.locker.locks[m.key]; ok && cur.token == m.token {
			delete(m.locker.locks, m.key)
		}
		m.locker.mu.Unlock()
	})
	return nil
}

// PostgresAdvisoryLocker 基于 PostgreSQL 会话级 pg_try_advisory_lock($1) 实现分布式演化互斥锁。
type PostgresAdvisoryLocker struct {
	db *sql.DB
}

func NewPostgresAdvisoryLocker(db *sql.DB) (*PostgresAdvisoryLocker, error) {
	if db == nil {
		return nil, errors.New("postgres advisory locker requires non-nil *sql.DB")
	}
	return &PostgresAdvisoryLocker{db: db}, nil
}

// AdvisoryLockID 将任意字符串锁键确定性折叠为 PostgreSQL bigint (int64) 锁 ID。
func AdvisoryLockID(key string) int64 {
	sum := sha256.Sum256([]byte("evoregistry:darwin:lock:" + key))
	return int64(binary.BigEndian.Uint64(sum[:8]))
}

func (p *PostgresAdvisoryLocker) TryAcquire(ctx context.Context, key string, ttl time.Duration) (LockLease, bool, error) {
	if strings.TrimSpace(key) == "" {
		return nil, false, errors.New("lock key is required")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if ttl <= 0 {
		ttl = 30 * time.Second
	}

	conn, err := p.db.Conn(ctx)
	if err != nil {
		return nil, false, fmt.Errorf("acquire pg conn for advisory lock: %w", err)
	}

	lockID := AdvisoryLockID(key)
	var acquired bool
	if err := conn.QueryRowContext(ctx, `SELECT pg_try_advisory_lock($1)`, lockID).Scan(&acquired); err != nil {
		if ctx.Err() != nil {
			uCtx, uCancel := context.WithTimeout(context.Background(), 2*time.Second)
			var unused bool
			_ = conn.QueryRowContext(uCtx, `SELECT pg_advisory_unlock($1)`, lockID).Scan(&unused)
			uCancel()
		}
		_ = conn.Close()
		return nil, false, fmt.Errorf("pg_try_advisory_lock: %w", err)
	}
	if !acquired {
		_ = conn.Close()
		return nil, false, nil
	}

	lease := &pgAdvisoryLease{
		key:       key,
		lockID:    lockID,
		conn:      conn,
		expiresAt: time.Now().UTC().Add(ttl),
	}
	t := time.AfterFunc(ttl, func() {
		_ = lease.Release(context.Background())
	})
	lease.timer.Store(t)
	return lease, true, nil
}

type pgAdvisoryLease struct {
	key       string
	lockID    int64
	conn      *sql.Conn
	expiresAt time.Time
	timer     atomic.Pointer[time.Timer]
	once      sync.Once
}

func (l *pgAdvisoryLease) Key() string          { return l.key }
func (l *pgAdvisoryLease) ExpiresAt() time.Time { return l.expiresAt }

func (l *pgAdvisoryLease) Release(ctx context.Context) error {
	var releaseErr error
	l.once.Do(func() {
		if t := l.timer.Load(); t != nil {
			t.Stop()
		}
		if ctx == nil {
			ctx = context.Background()
		}
		unlockCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
		defer cancel()
		var unlocked bool
		err := l.conn.QueryRowContext(unlockCtx, `SELECT pg_advisory_unlock($1)`, l.lockID).Scan(&unlocked)
		if err != nil || !unlocked {
			// 解锁失败或锁状态未知：强制关闭底层物理连接，防止带锁连接归还至连接池
			_ = l.conn.Raw(func(driverConn any) error {
				if c, ok := driverConn.(io.Closer); ok {
					return c.Close()
				}
				return nil
			})
		}
		closeErr := l.conn.Close()
		if err != nil {
			releaseErr = err
		} else if !unlocked {
			releaseErr = fmt.Errorf("pg_advisory_unlock(%d) returned false", l.lockID)
		} else if closeErr != nil {
			releaseErr = closeErr
		}
	})
	return releaseErr
}
