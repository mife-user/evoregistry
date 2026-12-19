package darwin

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"database/sql/driver"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"
	"time"

	"github.com/evoregistry/evoregistry/internal/store/pgwire"
)

// ErrLeaseLost 表示锁租约已过期、被释放或底层物理会话已断开。
var ErrLeaseLost = errors.New("lock lease lost or already released")

const defaultLockTTL = 60 * time.Second

// RenewableLease 表示支持续租的演化互斥锁租约（保持 LockLease 向后兼容）。
type RenewableLease interface {
	LockLease
	Renew(ctx context.Context, ttl time.Duration) error
}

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

func (m *memoryLease) Key() string { return m.key }

func (m *memoryLease) ExpiresAt() time.Time {
	m.locker.mu.Lock()
	exp := m.expiresAt
	m.locker.mu.Unlock()
	return exp
}

func (m *memoryLease) Renew(_ context.Context, ttl time.Duration) error {
	if ttl <= 0 {
		ttl = defaultLockTTL
	}
	now := time.Now().UTC()
	m.locker.mu.Lock()
	defer m.locker.mu.Unlock()
	cur, ok := m.locker.locks[m.key]
	if !ok || cur.token != m.token || !m.expiresAt.After(now) {
		return ErrLeaseLost
	}
	m.expiresAt = now.Add(ttl)
	return nil
}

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
	db     *sql.DB
	ownsDB bool
}

func NewPostgresAdvisoryLocker(db *sql.DB) (*PostgresAdvisoryLocker, error) {
	if db == nil {
		return nil, errors.New("postgres advisory locker requires non-nil *sql.DB")
	}
	return &PostgresAdvisoryLocker{db: db}, nil
}

// NewPostgresAdvisoryLockerFromDSN 为分布式顾问锁创建独立小型连接池（MaxOpen=4, MaxIdle=2），
// 与主业务 SQLStore 连接池完全隔离以防会话锁耗尽主池触发死锁。
func NewPostgresAdvisoryLockerFromDSN(ctx context.Context, dsn string) (*PostgresAdvisoryLocker, error) {
	if strings.TrimSpace(dsn) == "" {
		return nil, errors.New("postgres advisory locker dsn is required")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	db, err := pgwire.OpenDB(dsn)
	if err != nil {
		return nil, fmt.Errorf("open postgres advisory lock pool: %w", err)
	}
	db.SetMaxOpenConns(4)
	db.SetMaxIdleConns(2)
	db.SetConnMaxLifetime(30 * time.Minute)
	pingCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	if err := db.PingContext(pingCtx); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("ping postgres advisory lock pool: %w", err)
	}
	return &PostgresAdvisoryLocker{db: db, ownsDB: true}, nil
}

// Close 当锁持有独立连接池（通过 DSN 创建）时释放连接池资源。
func (p *PostgresAdvisoryLocker) Close() error {
	if p == nil || !p.ownsDB || p.db == nil {
		return nil
	}
	return p.db.Close()
}

func discardBadPGConn(conn *sql.Conn) {
	if conn == nil {
		return
	}
	_ = conn.Raw(func(driverConn any) error {
		if c, ok := driverConn.(io.Closer); ok {
			_ = c.Close()
		}
		return driver.ErrBadConn
	})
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
		ttl = defaultLockTTL
	}

	connTimeout := 5 * time.Second
	if ttl < connTimeout {
		connTimeout = ttl
	}
	connCtx, connCancel := context.WithTimeout(ctx, connTimeout)
	conn, err := p.db.Conn(connCtx)
	connCancel()
	if err != nil {
		return nil, false, fmt.Errorf("acquire pg conn for advisory lock: %w", err)
	}

	lockID := AdvisoryLockID(key)
	var acquired bool
	if err := conn.QueryRowContext(ctx, `SELECT pg_try_advisory_lock($1)`, lockID).Scan(&acquired); err != nil {
		unlockOK := false
		if ctx.Err() != nil {
			uCtx, uCancel := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Second)
			var unlocked bool
			if uErr := conn.QueryRowContext(uCtx, `SELECT pg_advisory_unlock($1)`, lockID).Scan(&unlocked); uErr == nil && unlocked {
				unlockOK = true
			}
			uCancel()
		}
		if !unlockOK {
			// 未确认解锁或异常错误：强制标记 ErrBadConn 并销毁底层连接，防止带锁脏连接回池
			discardBadPGConn(conn)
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
		timerGen:  1,
	}
	gen := lease.timerGen
	lease.timer = time.AfterFunc(ttl, func() {
		_ = lease.releaseIfGen(context.Background(), gen)
	})
	return lease, true, nil
}

type pgAdvisoryLease struct {
	mu        sync.Mutex
	released  bool
	key       string
	lockID    int64
	conn      *sql.Conn
	expiresAt time.Time
	timer     *time.Timer
	timerGen  uint64
}

func (l *pgAdvisoryLease) Key() string { return l.key }

func (l *pgAdvisoryLease) ExpiresAt() time.Time {
	l.mu.Lock()
	exp := l.expiresAt
	l.mu.Unlock()
	return exp
}

func (l *pgAdvisoryLease) Renew(ctx context.Context, ttl time.Duration) error {
	if ttl <= 0 {
		ttl = defaultLockTTL
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.released || l.conn == nil {
		return ErrLeaseLost
	}
	pingCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	var alive int
	if err := l.conn.QueryRowContext(pingCtx, `SELECT 1`).Scan(&alive); err != nil {
		// 若调用方主动取消续租（如 releaseRunLease），不销毁健康物理连接
		if ctx.Err() != nil {
			return ctx.Err()
		}
		l.released = true
		if l.timer != nil {
			l.timer.Stop()
			l.timer = nil
		}
		discardBadPGConn(l.conn)
		_ = l.conn.Close()
		l.conn = nil
		return fmt.Errorf("%w: %v", ErrLeaseLost, err)
	}
	l.expiresAt = time.Now().UTC().Add(ttl)
	l.timerGen++
	gen := l.timerGen
	if l.timer != nil {
		l.timer.Stop()
	}
	l.timer = time.AfterFunc(ttl, func() {
		_ = l.releaseIfGen(context.Background(), gen)
	})
	return nil
}

func (l *pgAdvisoryLease) releaseIfGen(ctx context.Context, gen uint64) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.released || l.timerGen != gen {
		return nil
	}
	return l.releaseLocked(ctx)
}

func (l *pgAdvisoryLease) Release(ctx context.Context) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.released {
		return nil
	}
	return l.releaseLocked(ctx)
}

func (l *pgAdvisoryLease) releaseLocked(ctx context.Context) error {
	l.released = true
	l.timerGen++
	if l.timer != nil {
		l.timer.Stop()
		l.timer = nil
	}
	if l.conn == nil {
		return nil
	}
	if ctx == nil {
		ctx = context.Background()
	}
	unlockCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
	defer cancel()
	var unlocked bool
	err := l.conn.QueryRowContext(unlockCtx, `SELECT pg_advisory_unlock($1)`, l.lockID).Scan(&unlocked)
	if err != nil || !unlocked {
		// 解锁失败或锁状态未知：强制关闭底层物理连接并返回 driver.ErrBadConn，防止带锁连接归还至连接池
		discardBadPGConn(l.conn)
	}
	closeErr := l.conn.Close()
	l.conn = nil
	if err != nil {
		return err
	}
	if !unlocked {
		return fmt.Errorf("pg_advisory_unlock(%d) returned false", l.lockID)
	}
	return closeErr
}
