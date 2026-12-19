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
)

const (
	genesisAuditHash    = "sha256:0000000000000000000000000000000000000000000000000000000000000000"
	defaultMaxAuditMem  = 10000
	defaultAuditExpLim  = 10000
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

// AuditLog 实现基于 SHA-256 哈希链的不可篡改审计日志，支持可选 JSONL 落盘与 NDJSON/CSV 安全导出。
type AuditLog struct {
	mu       sync.RWMutex
	logPath  string
	maxInMem int
	entries  []AuditEntry
	lastSeq  uint64
	headHash string
	file     *os.File
}

// NewAuditLog 创建审计日志实例；若 logPath 非空则加载并校验已有 JSONL 历史链。
func NewAuditLog(logPath string, maxInMem int) (*AuditLog, error) {
	if maxInMem <= 0 {
		maxInMem = defaultMaxAuditMem
	}
	al := &AuditLog{
		logPath:  strings.TrimSpace(logPath),
		maxInMem: maxInMem,
		headHash: genesisAuditHash,
	}
	if al.logPath != "" {
		if err := os.MkdirAll(filepath.Dir(al.logPath), 0o700); err != nil {
			return nil, fmt.Errorf("create audit log dir: %w", err)
		}
		raw, err := os.ReadFile(al.logPath)
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("read audit log file: %w", err)
		}
		if err == nil && len(raw) > 0 {
			sc := bufio.NewScanner(strings.NewReader(string(raw)))
			sc.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
			for sc.Scan() {
				line := strings.TrimSpace(sc.Text())
				if line == "" {
					continue
				}
				var e AuditEntry
				if err := json.Unmarshal([]byte(line), &e); err != nil {
					return nil, fmt.Errorf("parse audit log entry: %w", err)
				}
				al.entries = append(al.entries, e)
				al.lastSeq = e.Seq
				al.headHash = e.EntryHash
			}
			if err := sc.Err(); err != nil {
				return nil, fmt.Errorf("scan audit log file: %w", err)
			}
			if len(al.entries) > 0 && al.entries[0].Seq != 1 {
				return nil, fmt.Errorf("audit log truncated: first entry seq is %d (expected 1)", al.entries[0].Seq)
			}
			if ok, brokenAt, err := al.verifyLocked(); !ok {
				return nil, fmt.Errorf("audit log chain integrity check failed at seq %d: %w", brokenAt, err)
			}
			if len(al.entries) > al.maxInMem {
				al.entries = al.entries[len(al.entries)-al.maxInMem:]
			}
		}
		f, err := os.OpenFile(al.logPath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
		if err != nil {
			return nil, fmt.Errorf("open audit log file: %w", err)
		}
		al.file = f
	}
	return al, nil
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

// RecordErr 追加一条不可篡改的哈希链审计日志，并在序列化或落盘失败时返回错误且保持内存链一致。
func (a *AuditLog) RecordErr(entry AuditEntry) (AuditEntry, error) {
	a.mu.Lock()
	defer a.mu.Unlock()

	if entry.Timestamp.IsZero() {
		entry.Timestamp = time.Now().UTC()
	} else {
		entry.Timestamp = entry.Timestamp.UTC()
	}
	if strings.TrimSpace(entry.Namespace) == "" {
		entry.Namespace = DefaultNamespace
	}
	// 先执行 JSON 往返规范化再计算哈希，确保内存中摘要与落盘重载后完全一致
	cp := cloneAuditEntry(entry)
	nextSeq := a.lastSeq + 1
	cp.Seq = nextSeq
	cp.PrevHash = a.headHash
	cp.EntryHash = computeAuditHash(cp)

	if a.file != nil {
		b, err := json.Marshal(cp)
		if err != nil {
			return AuditEntry{}, fmt.Errorf("marshal audit entry: %w", err)
		}
		if _, err := a.file.Write(append(b, '\n')); err != nil {
			return AuditEntry{}, fmt.Errorf("write audit entry: %w", err)
		}
	}

	a.lastSeq = nextSeq
	a.headHash = cp.EntryHash
	a.entries = append(a.entries, cp)
	if len(a.entries) > a.maxInMem {
		a.entries = a.entries[len(a.entries)-a.maxInMem:]
	}
	return cloneAuditEntry(cp), nil
}

// VerifyChain 逐条校验内存哈希链连续性与摘要完整性。
func (a *AuditLog) VerifyChain() (ok bool, brokenAt uint64, err error) {
	a.mu.RLock()
	defer a.mu.RUnlock()
	return a.verifyLocked()
}

func (a *AuditLog) verifyLocked() (bool, uint64, error) {
	if len(a.entries) == 0 {
		return true, 0, nil
	}
	prev := a.entries[0].PrevHash
	if a.entries[0].Seq == 1 && prev != genesisAuditHash {
		return false, a.entries[0].Seq, fmt.Errorf("genesis prev_hash mismatch")
	}
	for i, e := range a.entries {
		if e.PrevHash != prev {
			return false, e.Seq, fmt.Errorf("prev_hash mismatch at seq %d", e.Seq)
		}
		if i > 0 && e.Seq != a.entries[i-1].Seq+1 {
			return false, e.Seq, fmt.Errorf("non-contiguous sequence at seq %d", e.Seq)
		}
		want := computeAuditHash(e)
		if e.EntryHash != want {
			return false, e.Seq, fmt.Errorf("entry_hash mismatch at seq %d", e.Seq)
		}
		prev = e.EntryHash
	}
	return true, 0, nil
}

// Query 返回满足过滤条件的审计日志深拷贝副本。
func (a *AuditLog) Query(filter AuditFilter) []AuditEntry {
	a.mu.RLock()
	defer a.mu.RUnlock()
	return a.queryLocked(filter)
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
		if ns != "" && e.Namespace != ns {
			continue
		}
		if len(filter.AllowedNamespaces) > 0 && !namespaceAllowed(e.Namespace, filter.AllowedNamespaces) {
			continue
		}
		if actor != "" && e.ActorID != actor {
			continue
		}
		if action != "" && e.Action != action {
			continue
		}
		if !filter.Since.IsZero() && e.Timestamp.Before(filter.Since) {
			continue
		}
		if !filter.Until.IsZero() && e.Timestamp.After(filter.Until) {
			continue
		}
		out = append(out, cloneAuditEntry(e))
		if len(out) >= limit {
			break
		}
	}
	return out
}

// ExportNDJSON 以 NDJSON 格式流式导出审计日志，同时计算导出内容 SHA-256 摘要。
func (a *AuditLog) ExportNDJSON(w io.Writer, filter AuditFilter) (ExportReceipt, error) {
	a.mu.RLock()
	verified, _, _ := a.verifyLocked()
	head := a.headHash
	items := a.queryLocked(filter)
	a.mu.RUnlock()

	h := sha256.New()
	mw := io.MultiWriter(w, h)
	for _, e := range items {
		b, err := json.Marshal(e)
		if err != nil {
			return ExportReceipt{}, err
		}
		if _, err := mw.Write(append(b, '\n')); err != nil {
			return ExportReceipt{}, err
		}
	}
	receipt := ExportReceipt{
		Format:        "ndjson",
		Count:         len(items),
		ChainHeadHash: head,
		ExportSHA256:  "sha256:" + hex.EncodeToString(h.Sum(nil)),
		Verified:      verified,
		ExportedAt:    time.Now().UTC(),
	}
	if len(items) > 0 {
		receipt.FirstSeq = items[0].Seq
		receipt.LastSeq = items[len(items)-1].Seq
	}
	return receipt, nil
}

// ExportCSV 以 CSV 格式安全导出审计日志（自动防御电子表格公式注入）。
func (a *AuditLog) ExportCSV(w io.Writer, filter AuditFilter) (ExportReceipt, error) {
	a.mu.RLock()
	verified, _, _ := a.verifyLocked()
	head := a.headHash
	items := a.queryLocked(filter)
	a.mu.RUnlock()

	h := sha256.New()
	mw := io.MultiWriter(w, h)
	cw := csv.NewWriter(mw)
	header := []string{"seq", "timestamp", "namespace", "actor_id", "actor_roles", "action", "resource", "outcome", "details", "prev_hash", "entry_hash"}
	if err := cw.Write(header); err != nil {
		return ExportReceipt{}, err
	}
	for _, e := range items {
		roleStrs := make([]string, len(e.ActorRoles))
		for i, r := range e.ActorRoles {
			roleStrs[i] = string(r)
		}
		detailsJSON := ""
		if len(e.Details) > 0 {
			if b, err := json.Marshal(e.Details); err == nil {
				detailsJSON = string(b)
			}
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
		if err := cw.Write(row); err != nil {
			return ExportReceipt{}, err
		}
	}
	cw.Flush()
	if err := cw.Error(); err != nil {
		return ExportReceipt{}, err
	}
	receipt := ExportReceipt{
		Format:        "csv",
		Count:         len(items),
		ChainHeadHash: head,
		ExportSHA256:  "sha256:" + hex.EncodeToString(h.Sum(nil)),
		Verified:      verified,
		ExportedAt:    time.Now().UTC(),
	}
	if len(items) > 0 {
		receipt.FirstSeq = items[0].Seq
		receipt.LastSeq = items[len(items)-1].Seq
	}
	return receipt, nil
}

func namespaceAllowed(target string, allowed []string) bool {
	for _, ns := range allowed {
		if ns == WildcardNS || strings.EqualFold(strings.TrimSpace(ns), target) {
			return true
		}
	}
	return false
}

func sanitizeCSVCell(s string) string {
	if s == "" {
		return ""
	}
	trimmed := strings.TrimLeft(s, " ")
	if trimmed == "" {
		return s
	}
	switch trimmed[0] {
	case '=', '+', '-', '@', '\t', '\r', '\n':
		return "'" + s
	default:
		return s
	}
}

func computeAuditHash(e AuditEntry) string {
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
	b, _ := json.Marshal(payload)
	sum := sha256.Sum256(b)
	return "sha256:" + hex.EncodeToString(sum[:])
}

func cloneAuditEntry(e AuditEntry) AuditEntry {
	cp := e
	if len(e.ActorRoles) > 0 {
		cp.ActorRoles = append([]Role(nil), e.ActorRoles...)
	}
	if len(e.Details) > 0 {
		if b, err := json.Marshal(e.Details); err == nil {
			var m map[string]any
			if json.Unmarshal(b, &m) == nil {
				cp.Details = m
			}
		}
	}
	return cp
}
