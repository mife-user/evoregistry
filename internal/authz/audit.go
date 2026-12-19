package authz

import (
	"bufio"
	"crypto/sha256"
	"encoding/csv"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"
)

const (
	genesisAuditHash    = "sha256:0000000000000000000000000000000000000000000000000000000000000000"
	defaultMaxAuditMem  = 10000
	defaultAuditExpLim  = 10000
	maxAuditLineBytes   = 32 << 20 // 32 MiB 单行上限（解除 4 MiB Scanner 死锁）
)

// AuditEntry 表示防篡改哈希链审计日志单条记录。
type AuditEntry struct {
	Seq        uint64         `json:"seq"`
	Timestamp  time.Time      `json:"timestamp"`
	Namespace  string         `json:"namespace"`
	ActorID    string         `json:"actor_id"`
	ActorRoles []Role         `json:"actor_roles,omitempty"`
	Action     string         `json:"action"`
	Resource   string         `json:"resource"`
	Outcome    string         `json:"outcome"` // allowed | denied | error
	Details    map[string]any `json:"details,omitempty"`
	PrevHash   string         `json:"prev_hash"`
	EntryHash  string         `json:"entry_hash"`
}

// AuditFilter 定义审计日志查询与导出过滤条件。
type AuditFilter struct {
	Namespace         string
	AllowedNamespaces []string // 若非空，仅匹配允许列表内（或 "*"）的命名空间，防止跨租户导出泄漏
	ActorID           string
	Action            string
	Since             time.Time
	Until             time.Time
	Limit             int
}

// ExportReceipt 汇总一次审计日志导出的完整性摘要凭据。
type ExportReceipt struct {
	Format        string    `json:"format"`
	Count         int       `json:"count"`
	FirstSeq      uint64    `json:"first_seq,omitempty"`
	LastSeq       uint64    `json:"last_seq,omitempty"`
	ChainHeadHash string    `json:"chain_head_hash"`
	ExportSHA256  string    `json:"export_sha256"`
	Verified      bool      `json:"verified"`
	ExportedAt    time.Time `json:"exported_at"`
}

// AuditLog 实现基于 SHA-256 哈希链的不可篡改审计日志，支持 fsync 回滚持久化与全盘流式验链/导出。
type AuditLog struct {
	mu           sync.RWMutex
	logPath      string
	maxInMem     int
	disableFsync bool
	tainted      bool
	entries      []AuditEntry
	lastSeq      uint64
	headHash     string
	file         *os.File
}

// NewAuditLog 创建审计日志实例（默认开启 fsync）；若 logPath 非空则流式加载并校验全量 JSONL 历史链。
func NewAuditLog(logPath string, maxInMem int) (*AuditLog, error) {
	return NewAuditLogWithOptions(logPath, maxInMem, false)
}

// NewAuditLogWithOptions 创建可显式配置 disableFsync 的审计日志实例。
func NewAuditLogWithOptions(logPath string, maxInMem int, disableFsync bool) (*AuditLog, error) {
	if maxInMem <= 0 {
		maxInMem = defaultMaxAuditMem
	}
	al := &AuditLog{
		logPath:      strings.TrimSpace(logPath),
		maxInMem:     maxInMem,
		disableFsync: disableFsync,
		headHash:     genesisAuditHash,
	}
	if al.logPath != "" {
		if err := os.MkdirAll(filepath.Dir(al.logPath), 0o700); err != nil {
			return nil, fmt.Errorf("create audit log dir: %w", err)
		}
		var rfInfo os.FileInfo
		rf, err := os.Open(al.logPath)
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("open audit log file: %w", err)
		}
		if err == nil {
			fi, sErr := rf.Stat()
			if sErr != nil || !fi.Mode().IsRegular() {
				_ = rf.Close()
				if sErr != nil {
					return nil, fmt.Errorf("stat audit log file: %w", sErr)
				}
				return nil, fmt.Errorf("audit log path is not a regular file: %s", al.logPath)
			}
			rfInfo = fi
			br := bufio.NewReaderSize(rf, 64*1024)
			prevHash := genesisAuditHash
			var prevSeq uint64
			for {
				rawLine, isEOF, readErr := readAuditLineBounded(br, maxAuditLineBytes)
				if readErr != nil {
					_ = rf.Close()
					return nil, fmt.Errorf("scan audit log file: %w", readErr)
				}
				line := strings.TrimSpace(string(rawLine))
				if line != "" {
					var e AuditEntry
					if uErr := json.Unmarshal([]byte(line), &e); uErr != nil {
						_ = rf.Close()
						return nil, fmt.Errorf("parse audit log entry: %w", uErr)
					}
					if prevSeq == 0 && e.Seq != 1 {
						_ = rf.Close()
						return nil, fmt.Errorf("audit log truncated: first entry seq is %d (expected 1)", e.Seq)
					}
					if prevSeq > 0 && e.Seq != prevSeq+1 {
						_ = rf.Close()
						return nil, fmt.Errorf("audit log chain integrity check failed at seq %d: non-contiguous sequence", e.Seq)
					}
					if e.PrevHash != prevHash {
						_ = rf.Close()
						return nil, fmt.Errorf("audit log chain integrity check failed at seq %d: prev_hash mismatch", e.Seq)
					}
					want, hErr := computeAuditHashErr(e)
					if hErr != nil {
						_ = rf.Close()
						return nil, fmt.Errorf("audit log hash compute failed at seq %d: %w", e.Seq, hErr)
					}
					if e.EntryHash != want {
						_ = rf.Close()
						return nil, fmt.Errorf("audit log chain integrity check failed at seq %d: entry_hash mismatch", e.Seq)
					}
					prevSeq = e.Seq
					prevHash = e.EntryHash
					al.lastSeq = e.Seq
					al.headHash = e.EntryHash
					al.entries = append(al.entries, e)
					if len(al.entries) > al.maxInMem {
						trimmed := make([]AuditEntry, al.maxInMem)
						copy(trimmed, al.entries[len(al.entries)-al.maxInMem:])
						al.entries = trimmed
					}
				}
				if isEOF {
					break
				}
			}
			if cErr := rf.Close(); cErr != nil {
				return nil, fmt.Errorf("close audit log file after load: %w", cErr)
			}
		}
		f, err := os.OpenFile(al.logPath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
		if err != nil {
			return nil, fmt.Errorf("open audit log file: %w", err)
		}
		fi, sErr := f.Stat()
		if sErr != nil || !fi.Mode().IsRegular() {
			_ = f.Close()
			if sErr != nil {
				return nil, fmt.Errorf("stat audit log file: %w", sErr)
			}
			return nil, fmt.Errorf("audit log path is not a regular file: %s", al.logPath)
		}
		if rfInfo != nil && !os.SameFile(rfInfo, fi) {
			_ = f.Close()
			return nil, fmt.Errorf("audit log file changed during startup verification: %s", al.logPath)
		}
		al.file = f
	}
	return al, nil
}

func readAuditLineBounded(r *bufio.Reader, maxBytes int) ([]byte, bool, error) {
	var out []byte
	for {
		frag, err := r.ReadSlice('\n')
		if len(frag) > 0 {
			if len(frag) > maxBytes-len(out) {
				return nil, false, fmt.Errorf("audit log line exceeds maximum allowed size (%d bytes)", maxBytes)
			}
			out = append(out, frag...)
		}
		if err == nil {
			return out, false, nil
		}
		if errors.Is(err, bufio.ErrBufferFull) {
			continue
		}
		if errors.Is(err, io.EOF) {
			return out, true, nil
		}
		return nil, false, err
	}
}

// CheckWritable 检查审计日志当前是否可安全追加写入（供强审计端点在状态变更前 fail-closed 预检）。
func (a *AuditLog) CheckWritable() error {
	if a == nil {
		return nil
	}
	a.mu.RLock()
	defer a.mu.RUnlock()
	if a.tainted {
		return errors.New("audit log is tainted after durability failure; restart required")
	}
	if a.logPath != "" && a.file == nil {
		return errors.New("audit log file is closed")
	}
	return nil
}

// Close 关闭底层持久化审计日志文件句柄。
func (a *AuditLog) Close() error {
	if a == nil {
		return nil
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.file != nil {
		err := a.file.Close()
		a.file = nil
		return err
	}
	return nil
}

// Record 追加一条不可篡改的哈希链审计日志（若持久化失败则不推进内存状态）。
func (a *AuditLog) Record(entry AuditEntry) AuditEntry {
	rec, _ := a.RecordErr(entry)
	return rec
}

// RecordErr 追加一条不可篡改的哈希链审计日志，并在序列化、写入或 fsync 失败时回滚文件偏移且返回错误。
func (a *AuditLog) RecordErr(entry AuditEntry) (AuditEntry, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.tainted {
		return AuditEntry{}, errors.New("audit log is tainted after durability failure; restart required")
	}

	if entry.Timestamp.IsZero() {
		entry.Timestamp = time.Now().UTC()
	} else {
		entry.Timestamp = entry.Timestamp.UTC()
	}
	if strings.TrimSpace(entry.Namespace) == "" {
		entry.Namespace = DefaultNamespace
	}
	// 先执行 JSON 往返规范化再计算哈希，确保内存中摘要与落盘重载后完全一致
	cp, err := cloneAuditEntryErr(entry)
	if err != nil {
		return AuditEntry{}, fmt.Errorf("normalize audit entry: %w", err)
	}
	nextSeq := a.lastSeq + 1
	cp.Seq = nextSeq
	cp.PrevHash = a.headHash
	entryHash, err := computeAuditHashErr(cp)
	if err != nil {
		return AuditEntry{}, fmt.Errorf("compute audit entry hash: %w", err)
	}
	cp.EntryHash = entryHash

	if a.file != nil {
		b, err := json.Marshal(cp)
		if err != nil {
			return AuditEntry{}, fmt.Errorf("marshal audit entry: %w", err)
		}
		line := append(b, '\n')
		if len(line) > maxAuditLineBytes {
			return AuditEntry{}, fmt.Errorf("audit entry exceeds maximum allowed size (%d bytes)", maxAuditLineBytes)
		}
		info, sErr := a.file.Stat()
		if sErr != nil {
			return AuditEntry{}, fmt.Errorf("stat audit log file: %w", sErr)
		}
		origSize := info.Size()
		rollback := func(cause error) (AuditEntry, error) {
			tErr := a.file.Truncate(origSize)
			var syncErr error
			if tErr == nil && !a.disableFsync {
				syncErr = a.file.Sync()
			}
			if tErr != nil || syncErr != nil {
				a.tainted = true
			}
			return AuditEntry{}, errors.Join(cause, tErr, syncErr)
		}
		if _, err := a.file.Write(line); err != nil {
			return rollback(fmt.Errorf("write audit entry: %w", err))
		}
		if !a.disableFsync {
			if err := a.file.Sync(); err != nil {
				return rollback(fmt.Errorf("sync audit entry: %w", err))
			}
		}
	}

	a.lastSeq = nextSeq
	a.headHash = cp.EntryHash
	a.entries = append(a.entries, cp)
	if len(a.entries) > a.maxInMem {
		trimmed := make([]AuditEntry, a.maxInMem)
		copy(trimmed, a.entries[len(a.entries)-a.maxInMem:])
		a.entries = trimmed
	}
	ret, err := cloneAuditEntryErr(cp)
	if err != nil {
		return AuditEntry{}, fmt.Errorf("clone audit entry result: %w", err)
	}
	return ret, nil
}

// VerifyChain 校验完整审计哈希链：持久化模式下流式扫描全盘历史（不持有 RLock 阻塞写入）。
func (a *AuditLog) VerifyChain() (ok bool, brokenAt uint64, err error) {
	a.mu.RLock()
	tainted := a.tainted
	logPath := a.logPath
	snapSeq := a.lastSeq
	snapHead := a.headHash
	var memCopy []AuditEntry
	if logPath == "" {
		memCopy = make([]AuditEntry, len(a.entries))
		copy(memCopy, a.entries)
	}
	a.mu.RUnlock()

	if tainted {
		return false, snapSeq, errors.New("audit log is tainted after durability failure; restart required")
	}
	if logPath == "" {
		return verifyEntriesSlice(memCopy)
	}
	return verifyAuditFile(logPath, snapSeq, snapHead)
}

func verifyAuditFile(path string, snapSeq uint64, snapHead string) (bool, uint64, error) {
	if snapSeq == 0 {
		return true, 0, nil
	}
	f, err := os.Open(path)
	if err != nil {
		return false, 0, err
	}
	defer f.Close()
	if fi, sErr := f.Stat(); sErr != nil || !fi.Mode().IsRegular() {
		if sErr != nil {
			return false, 0, sErr
		}
		return false, 0, fmt.Errorf("audit log path is not a regular file: %s", path)
	}
	br := bufio.NewReaderSize(f, 64*1024)
	prevHash := genesisAuditHash
	var prevSeq uint64
	for {
		rawLine, isEOF, readErr := readAuditLineBounded(br, maxAuditLineBytes)
		if readErr != nil {
			return false, prevSeq + 1, readErr
		}
		line := strings.TrimSpace(string(rawLine))
		if line != "" {
			var e AuditEntry
			if err := json.Unmarshal([]byte(line), &e); err != nil {
				return false, prevSeq + 1, err
			}
			if e.Seq > snapSeq {
				break
			}
			if prevSeq == 0 && e.Seq != 1 {
				return false, e.Seq, fmt.Errorf("audit log truncated: first entry seq is %d", e.Seq)
			}
			if prevSeq > 0 && e.Seq != prevSeq+1 {
				return false, e.Seq, fmt.Errorf("non-contiguous sequence at seq %d", e.Seq)
			}
			if e.PrevHash != prevHash {
				return false, e.Seq, fmt.Errorf("prev_hash mismatch at seq %d", e.Seq)
			}
			want, err := computeAuditHashErr(e)
			if err != nil {
				return false, e.Seq, err
			}
			if e.EntryHash != want {
				return false, e.Seq, fmt.Errorf("entry_hash mismatch at seq %d", e.Seq)
			}
			prevSeq = e.Seq
			prevHash = e.EntryHash
			if prevSeq == snapSeq {
				break
			}
		}
		if isEOF {
			break
		}
	}
	if prevSeq != snapSeq || prevHash != snapHead {
		return false, prevSeq, fmt.Errorf("audit log head mismatch: disk seq=%d hash=%s != expected seq=%d hash=%s", prevSeq, prevHash, snapSeq, snapHead)
	}
	return true, 0, nil
}

func verifyEntriesSlice(entries []AuditEntry) (bool, uint64, error) {
	if len(entries) == 0 {
		return true, 0, nil
	}
	prev := entries[0].PrevHash
	if entries[0].Seq == 1 && prev != genesisAuditHash {
		return false, entries[0].Seq, fmt.Errorf("genesis prev_hash mismatch")
	}
	for i, e := range entries {
		if e.PrevHash != prev {
			return false, e.Seq, fmt.Errorf("prev_hash mismatch at seq %d", e.Seq)
		}
		if i > 0 && e.Seq != entries[i-1].Seq+1 {
			return false, e.Seq, fmt.Errorf("non-contiguous sequence at seq %d", e.Seq)
		}
		want, err := computeAuditHashErr(e)
		if err != nil {
			return false, e.Seq, err
		}
		if e.EntryHash != want {
			return false, e.Seq, fmt.Errorf("entry_hash mismatch at seq %d", e.Seq)
		}
		prev = e.EntryHash
	}
	return true, 0, nil
}

// Query 返回满足过滤条件的内存审计日志深拷贝副本。
func (a *AuditLog) Query(filter AuditFilter) []AuditEntry {
	a.mu.RLock()
	defer a.mu.RUnlock()
	return a.queryLocked(filter)
}

func matchesAuditFilter(e AuditEntry, filter AuditFilter, ns, actor, action string) bool {
	if ns != "" && e.Namespace != ns {
		return false
	}
	if len(filter.AllowedNamespaces) > 0 && !namespaceAllowed(e.Namespace, filter.AllowedNamespaces) {
		return false
	}
	if actor != "" && e.ActorID != actor {
		return false
	}
	if action != "" && e.Action != action {
		return false
	}
	if !filter.Since.IsZero() && e.Timestamp.Before(filter.Since) {
		return false
	}
	if !filter.Until.IsZero() && e.Timestamp.After(filter.Until) {
		return false
	}
	return true
}

func (a *AuditLog) queryLocked(filter AuditFilter) []AuditEntry {
	limit := filter.Limit
	if limit <= 0 || limit > defaultAuditExpLim {
		limit = defaultAuditExpLim
	}
	ns := strings.ToLower(strings.TrimSpace(filter.Namespace))
	actor := strings.TrimSpace(filter.ActorID)
	action := strings.TrimSpace(filter.Action)

	out := make([]AuditEntry, 0, len(a.entries))
	for _, e := range a.entries {
		if !matchesAuditFilter(e, filter, ns, actor, action) {
			continue
		}
		out = append(out, cloneAuditEntry(e))
		if len(out) >= limit {
			break
		}
	}
	return out
}

func (a *AuditLog) streamEntries(filter AuditFilter, emit func(AuditEntry) error) (head string, count int, firstSeq, lastSeq uint64, verified bool, err error) {
	a.mu.RLock()
	tainted := a.tainted
	logPath := a.logPath
	snapSeq := a.lastSeq
	head = a.headHash
	var memCopy []AuditEntry
	if logPath == "" {
		memCopy = make([]AuditEntry, len(a.entries))
		copy(memCopy, a.entries)
	}
	a.mu.RUnlock()

	if tainted {
		return head, 0, 0, 0, false, errors.New("audit log is tainted after durability failure; restart required")
	}
	limit := filter.Limit
	if limit <= 0 || limit > defaultAuditExpLim {
		limit = defaultAuditExpLim
	}
	ns := strings.ToLower(strings.TrimSpace(filter.Namespace))
	actor := strings.TrimSpace(filter.ActorID)
	action := strings.TrimSpace(filter.Action)

	if logPath == "" {
		verified, _, _ = verifyEntriesSlice(memCopy)
		for _, e := range memCopy {
			if !matchesAuditFilter(e, filter, ns, actor, action) {
				continue
			}
			if err := emit(e); err != nil {
				return head, count, firstSeq, lastSeq, verified, err
			}
			if count == 0 {
				firstSeq = e.Seq
			}
			lastSeq = e.Seq
			count++
			if count >= limit {
				break
			}
		}
		return head, count, firstSeq, lastSeq, verified, nil
	}

	if snapSeq == 0 {
		return head, 0, 0, 0, true, nil
	}
	f, openErr := os.Open(logPath)
	if openErr != nil {
		return head, 0, 0, 0, false, openErr
	}
	defer f.Close()
	if fi, sErr := f.Stat(); sErr != nil || !fi.Mode().IsRegular() {
		if sErr != nil {
			return head, 0, 0, 0, false, sErr
		}
		return head, 0, 0, 0, false, fmt.Errorf("audit log path is not a regular file: %s", logPath)
	}
	br := bufio.NewReaderSize(f, 64*1024)
	verified = true
	prevHash := genesisAuditHash
	var prevSeq uint64
	for {
		rawLine, isEOF, readErr := readAuditLineBounded(br, maxAuditLineBytes)
		if readErr != nil {
			return head, count, firstSeq, lastSeq, false, readErr
		}
		line := strings.TrimSpace(string(rawLine))
		if line != "" {
			var e AuditEntry
			if uErr := json.Unmarshal([]byte(line), &e); uErr != nil {
				return head, count, firstSeq, lastSeq, false, uErr
			}
			if e.Seq > snapSeq {
				break
			}
			if (prevSeq == 0 && e.Seq != 1) || (prevSeq > 0 && e.Seq != prevSeq+1) || e.PrevHash != prevHash {
				verified = false
			} else if want, hErr := computeAuditHashErr(e); hErr != nil || e.EntryHash != want {
				verified = false
			}
			prevSeq = e.Seq
			prevHash = e.EntryHash
			if count < limit && matchesAuditFilter(e, filter, ns, actor, action) {
				if eErr := emit(e); eErr != nil {
					return head, count, firstSeq, lastSeq, verified, eErr
				}
				if count == 0 {
					firstSeq = e.Seq
				}
				lastSeq = e.Seq
				count++
			}
			if prevSeq == snapSeq {
				break
			}
		}
		if isEOF {
			break
		}
	}
	if prevSeq != snapSeq || prevHash != head {
		verified = false
	}
	return head, count, firstSeq, lastSeq, verified, nil
}

// ExportNDJSON 以 NDJSON 格式流式导出审计日志（支持覆盖超过 maxInMem 的全盘历史），同时计算导出内容 SHA-256 摘要。
func (a *AuditLog) ExportNDJSON(w io.Writer, filter AuditFilter) (ExportReceipt, error) {
	h := sha256.New()
	mw := io.MultiWriter(w, h)
	head, count, firstSeq, lastSeq, verified, err := a.streamEntries(filter, func(e AuditEntry) error {
		b, err := json.Marshal(e)
		if err != nil {
			return err
		}
		_, err = mw.Write(append(b, '\n'))
		return err
	})
	if err != nil {
		return ExportReceipt{}, err
	}
	return ExportReceipt{
		Format:        "ndjson",
		Count:         count,
		FirstSeq:      firstSeq,
		LastSeq:       lastSeq,
		ChainHeadHash: head,
		ExportSHA256:  "sha256:" + hex.EncodeToString(h.Sum(nil)),
		Verified:      verified,
		ExportedAt:    time.Now().UTC(),
	}, nil
}

// ExportCSV 以 CSV 格式流式安全导出审计日志（自动防御电子表格公式注入）。
func (a *AuditLog) ExportCSV(w io.Writer, filter AuditFilter) (ExportReceipt, error) {
	h := sha256.New()
	mw := io.MultiWriter(w, h)
	cw := csv.NewWriter(mw)
	header := []string{"seq", "timestamp", "namespace", "actor_id", "actor_roles", "action", "resource", "outcome", "details", "prev_hash", "entry_hash"}
	if err := cw.Write(header); err != nil {
		return ExportReceipt{}, err
	}
	head, count, firstSeq, lastSeq, verified, err := a.streamEntries(filter, func(e AuditEntry) error {
		roleStrs := make([]string, len(e.ActorRoles))
		for i, r := range e.ActorRoles {
			roleStrs[i] = string(r)
		}
		detailsJSON := ""
		if len(e.Details) > 0 {
			b, mErr := json.Marshal(e.Details)
			if mErr != nil {
				return mErr
			}
			detailsJSON = string(b)
		}
		row := []string{
			strconv.FormatUint(e.Seq, 10),
			e.Timestamp.UTC().Format(time.RFC3339Nano),
			sanitizeCSVCell(e.Namespace),
			sanitizeCSVCell(e.ActorID),
			sanitizeCSVCell(strings.Join(roleStrs, ",")),
			sanitizeCSVCell(e.Action),
			sanitizeCSVCell(e.Resource),
			sanitizeCSVCell(e.Outcome),
			sanitizeCSVCell(detailsJSON),
			e.PrevHash,
			e.EntryHash,
		}
		return cw.Write(row)
	})
	if err != nil {
		return ExportReceipt{}, err
	}
	cw.Flush()
	if err := cw.Error(); err != nil {
		return ExportReceipt{}, err
	}
	return ExportReceipt{
		Format:        "csv",
		Count:         count,
		FirstSeq:      firstSeq,
		LastSeq:       lastSeq,
		ChainHeadHash: head,
		ExportSHA256:  "sha256:" + hex.EncodeToString(h.Sum(nil)),
		Verified:      verified,
		ExportedAt:    time.Now().UTC(),
	}, nil
}

func namespaceAllowed(target string, allowed []string) bool {
	for _, ns := range allowed {
		if ns == WildcardNS || strings.EqualFold(strings.TrimSpace(ns), target) {
			return true
		}
	}
	return false
}

func isCSVIgnoredPrefixRune(r rune) bool {
	return unicode.IsSpace(r) || r == '\ufeff' || r == '\u200b' || (r >= 0 && r <= 0x1f)
}

func isCSVFormulaTriggerRune(r rune) bool {
	switch r {
	case '=', '+', '-', '@', '|', '%', '\t', '\r', '\n', '\v', '\f':
		return true
	default:
		return r >= 0 && r <= 0x1f
	}
}

func sanitizeCSVCell(s string) string {
	if s == "" {
		return ""
	}
	first, _ := utf8.DecodeRuneInString(s)
	if isCSVFormulaTriggerRune(first) {
		return "'" + s
	}
	trimmed := strings.TrimLeftFunc(s, isCSVIgnoredPrefixRune)
	if trimmed == "" {
		for _, r := range s {
			if isCSVFormulaTriggerRune(r) {
				return "'" + s
			}
		}
		return s
	}
	firstEff, _ := utf8.DecodeRuneInString(trimmed)
	if isCSVFormulaTriggerRune(firstEff) {
		return "'" + s
	}
	return s
}

func computeAuditHash(e AuditEntry) string {
	h, _ := computeAuditHashErr(e)
	return h
}

func computeAuditHashErr(e AuditEntry) (string, error) {
	payload := struct {
		Seq        uint64         `json:"seq"`
		Timestamp  string         `json:"timestamp"`
		Namespace  string         `json:"namespace"`
		ActorID    string         `json:"actor_id"`
		ActorRoles []Role         `json:"actor_roles,omitempty"`
		Action     string         `json:"action"`
		Resource   string         `json:"resource"`
		Outcome    string         `json:"outcome"`
		Details    map[string]any `json:"details,omitempty"`
		PrevHash   string         `json:"prev_hash"`
	}{
		Seq:        e.Seq,
		Timestamp:  e.Timestamp.UTC().Format(time.RFC3339Nano),
		Namespace:  e.Namespace,
		ActorID:    e.ActorID,
		ActorRoles: e.ActorRoles,
		Action:     e.Action,
		Resource:   e.Resource,
		Outcome:    e.Outcome,
		Details:    e.Details,
		PrevHash:   e.PrevHash,
	}
	b, err := json.Marshal(payload)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(b)
	return "sha256:" + hex.EncodeToString(sum[:]), nil
}

func cloneAuditEntry(e AuditEntry) AuditEntry {
	cp, err := cloneAuditEntryErr(e)
	if err != nil {
		return e
	}
	return cp
}

func cloneAuditEntryErr(e AuditEntry) (AuditEntry, error) {
	cp := e
	if len(e.ActorRoles) > 0 {
		cp.ActorRoles = append([]Role(nil), e.ActorRoles...)
	}
	if len(e.Details) > 0 {
		b, err := json.Marshal(e.Details)
		if err != nil {
			return AuditEntry{}, err
		}
		var m map[string]any
		if err := json.Unmarshal(b, &m); err != nil {
			return AuditEntry{}, err
		}
		cp.Details = m
	}
	return cp, nil
}
