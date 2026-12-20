package store

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"hash/crc32"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/evoregistry/evoregistry/internal/model"
	v1 "github.com/evoregistry/evoregistry/pkg/api/v1"
	"github.com/evoregistry/evoregistry/pkg/cloudevents"
)

type walEntry struct {
	Kind string          `json:"kind"`
	Data json.RawMessage `json:"data"`
}

// walBatchFrame 将单事务内的多条 WAL 条目打包为带 CRC32 校验的原子帧。
type walBatchFrame struct {
	CRC32   uint32          `json:"crc32"`
	Payload json.RawMessage `json:"payload"`
}

// MemoryWALStore 提供并发安全的纯内存索引，并可选通过追加式 JSONL WAL 持久化至本地磁盘。
// 所有写操作严格遵循“先打包 CRC32 原子事务帧写入并 fsync WAL，成功后才提交内存索引”的事务一致性契约。
type MemoryWALStore struct {
	mu           sync.RWMutex
	nowFn        func() time.Time
	walPath      string
	disableFsync bool
	tainted      bool
	artifacts    map[string]ArtifactRecord
	attestations map[string][]v1.Attestation
	routes       map[string]v1.AliasRoute
	snapshots    map[string]v1.ForensicSnapshot
	runs         map[string]v1.EvolutionRun
	skills       map[string]v1.SkillSpec
	vcr          map[string]v1.VCRCassette
	approvals    map[string]v1.ApprovalRequest
	outbox       map[string]OutboxRecord
	outboxLeases map[string]outboxLease // 纯内存租约（带 Fencing Token）：防止即时发送与后台补偿并发双发，重启后自动失效以便补偿
}

// SetClock 注入可控时钟（传 nil 恢复 time.Now().UTC()）；回调内不得重入调用 Store 方法以免死锁。
func (s *MemoryWALStore) SetClock(fn func() time.Time) {
	s.mu.Lock()
	s.nowFn = fn
	s.mu.Unlock()
}

func (s *MemoryWALStore) nowUTCLocked() time.Time {
	if s.nowFn != nil {
		return s.nowFn().UTC()
	}
	return time.Now().UTC()
}

// NewMemoryWALStore 创建存储实例；walPath 为空时运行在纯内存模式（默认开启 fsync）。
func NewMemoryWALStore(walPath string) (*MemoryWALStore, error) {
	return NewMemoryWALStoreWithOptions(walPath, false)
}

// NewMemoryWALStoreWithOptions 创建可显式配置 disableFsync 的 MemoryWALStore 实例。
func NewMemoryWALStoreWithOptions(walPath string, disableFsync bool) (*MemoryWALStore, error) {
	s := &MemoryWALStore{
		walPath:      walPath,
		disableFsync: disableFsync,
		artifacts:    make(map[string]ArtifactRecord),
		attestations: make(map[string][]v1.Attestation),
		routes:       make(map[string]v1.AliasRoute),
		snapshots:    make(map[string]v1.ForensicSnapshot),
		runs:         make(map[string]v1.EvolutionRun),
		skills:       make(map[string]v1.SkillSpec),
		vcr:          make(map[string]v1.VCRCassette),
		approvals:    make(map[string]v1.ApprovalRequest),
		outbox:       make(map[string]OutboxRecord),
		outboxLeases: make(map[string]outboxLease),
	}
	if walPath != "" {
		if err := os.MkdirAll(filepath.Dir(walPath), 0o755); err != nil {
			return nil, fmt.Errorf("create wal dir: %w", err)
		}
		if err := s.replayWAL(); err != nil {
			return nil, err
		}
	}
	return s, nil
}

type walRecord struct {
	kind    string
	payload any
}

func (s *MemoryWALStore) appendWAL(kind string, payload any) error {
	return s.appendWALBatch(walRecord{kind: kind, payload: payload})
}

// appendWALBatch 将同一事务内的多条 WAL 记录打包为单帧 CRC32 校验事务帧原子落盘，失败时 Truncate 回滚偏移量。
func (s *MemoryWALStore) appendWALBatch(records ...walRecord) error {
	if s.tainted {
		return errors.New("wal store is tainted after durability failure; restart required for recovery")
	}
	if s.walPath == "" || len(records) == 0 {
		return nil
	}
	entries := make([]walEntry, 0, len(records))
	for _, r := range records {
		raw, err := json.Marshal(r.payload)
		if err != nil {
			return err
		}
		entries = append(entries, walEntry{Kind: r.kind, Data: raw})
	}
	payloadRaw, err := json.Marshal(entries)
	if err != nil {
		return err
	}
	frame := walBatchFrame{
		CRC32:   crc32.ChecksumIEEE(payloadRaw),
		Payload: payloadRaw,
	}
	line, err := json.Marshal(frame)
	if err != nil {
		return err
	}
	line = append(line, '\n')
	if len(line) > maxWALFrameBytes {
		return fmt.Errorf("%w (%d > %d bytes)", errWALLineTooLong, len(line), maxWALFrameBytes)
	}

	created := false
	f, err := os.OpenFile(s.walPath, os.O_CREATE|os.O_EXCL|os.O_APPEND|os.O_RDWR, 0o600)
	if err == nil {
		created = true
	} else if errors.Is(err, os.ErrExist) {
		f, err = os.OpenFile(s.walPath, os.O_APPEND|os.O_RDWR, 0o600)
	}
	if err != nil {
		return err
	}
	info, iErr := f.Stat()
	if iErr != nil {
		_ = f.Close()
		return iErr
	}
	if !info.Mode().IsRegular() {
		_ = f.Close()
		return fmt.Errorf("wal path is not a regular file: %s", s.walPath)
	}
	origSize := info.Size()
	rollback := func(cause error) error {
		tErr := f.Truncate(origSize)
		var syncErr error
		if tErr == nil && !s.disableFsync {
			syncErr = f.Sync()
		}
		cErr := f.Close()
		if tErr != nil || syncErr != nil {
			s.tainted = true
		}
		return errors.Join(cause, tErr, syncErr, cErr)
	}
	if _, writeErr := f.Write(line); writeErr != nil {
		return rollback(writeErr)
	}
	if !s.disableFsync {
		if syncErr := f.Sync(); syncErr != nil {
			return rollback(syncErr)
		}
	}
	if closeErr := f.Close(); closeErr != nil {
		s.tainted = true
		return fmt.Errorf("wal close after sync (store tainted): %w", closeErr)
	}
	if created && !s.disableFsync {
		if dirErr := syncDir(filepath.Dir(s.walPath)); dirErr != nil {
			s.tainted = true
			return fmt.Errorf("wal dir sync after commit (store tainted): %w", dirErr)
		}
	}
	return nil
}

func decodeWALLineEntries(line []byte) ([]walEntry, error) {
	var top map[string]json.RawMessage
	if err := json.Unmarshal(line, &top); err != nil {
		return nil, err
	}
	_, hasCRC := top["crc32"]
	rawPayload, hasPayload := top["payload"]
	if hasCRC || hasPayload {
		// 严格走新格式事务帧校验，禁止损坏后静默跌落至旧格式分支
		if !hasCRC || !hasPayload || len(rawPayload) == 0 || bytes.Equal(bytes.TrimSpace(rawPayload), []byte("null")) {
			return nil, errors.New("malformed wal batch frame: missing crc32 or payload")
		}
		var frame walBatchFrame
		dec := json.NewDecoder(bytes.NewReader(line))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&frame); err != nil {
			return nil, err
		}
		if crc32.ChecksumIEEE(frame.Payload) != frame.CRC32 {
			return nil, errors.New("wal batch frame crc32 checksum mismatch")
		}
		if len(frame.Payload) == 0 || bytes.TrimSpace(frame.Payload)[0] != '[' {
			return nil, errors.New("wal batch frame payload must be a JSON array")
		}
		var entries []walEntry
		if err := json.Unmarshal(frame.Payload, &entries); err != nil {
			return nil, err
		}
		return entries, nil
	}
	// 向下兼容历史单条 walEntry 行格式
	var e walEntry
	if err := json.Unmarshal(line, &e); err != nil {
		return nil, err
	}
	if e.Kind == "" {
		return nil, errors.New("empty wal entry kind")
	}
	return []walEntry{e}, nil
}

func (s *MemoryWALStore) replayWAL() error {
	f, err := os.Open(s.walPath)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}

	var walSize int64
	var endsWithNewline bool
	if info, statErr := f.Stat(); statErr != nil {
		_ = f.Close()
		return statErr
	} else if info.Size() > 0 {
		walSize = info.Size()
		var last [1]byte
		if _, readErr := f.ReadAt(last[:], walSize-1); readErr != nil {
			_ = f.Close()
			return readErr
		}
		endsWithNewline = last[0] == '\n'
	}

	seenAttestations := make(map[string]bool)
	r := bufio.NewReaderSize(f, 64*1024)
	lineNo := 0
	var offset, validOffset int64
	needTruncate := false
	lastValidEndedWithNewline := true
	for {
		rawLine, isEOF, readErr := readLineBounded(r, maxWALFrameBytes)
		if readErr != nil {
			_ = f.Close()
			return readErr
		}
		trimmed := bytes.TrimSpace(rawLine)
		if len(trimmed) > 0 {
			lineNo++
			entries, parseErr := decodeWALLineEntries(trimmed)
			if parseErr != nil {
				if isEOF {
					needTruncate = true
					break
				}
				onlyWS, wsErr := isOnlyWhitespaceRemaining(r)
				if wsErr == nil && onlyWS {
					needTruncate = true
					break
				}
				_ = f.Close()
				return fmt.Errorf("corrupt wal frame at line %d: %w", lineNo, parseErr)
			}
			for _, e := range entries {
				s.applyWALEntryLocked(e, seenAttestations)
			}
		}
		offset += int64(len(rawLine))
		validOffset = offset
		if len(rawLine) > 0 {
			lastValidEndedWithNewline = rawLine[len(rawLine)-1] == '\n'
		}
		if isEOF {
			break
		}
	}
	if closeErr := f.Close(); closeErr != nil {
		return closeErr
	}

	if needTruncate {
		if truncErr := os.Truncate(s.walPath, validOffset); truncErr != nil {
			return fmt.Errorf("truncate torn wal tail: %w", truncErr)
		}
		endsWithNewline = validOffset == 0 || lastValidEndedWithNewline
		walSize = validOffset
	}

	// 若上次进程异常断电导致末尾残留无换行符的半截行，补齐换行分隔并 fsync。
	if walSize > 0 && !endsWithNewline {
		wf, openErr := os.OpenFile(s.walPath, os.O_APPEND|os.O_WRONLY, 0o600)
		if openErr != nil {
			return fmt.Errorf("repair wal trailing newline open: %w", openErr)
		}
		_, writeErr := wf.Write([]byte{'\n'})
		var syncErr error
		if writeErr == nil && !s.disableFsync {
			syncErr = wf.Sync()
		}
		closeErr := wf.Close()
		if writeErr != nil {
			return fmt.Errorf("repair wal trailing newline write: %w", writeErr)
		}
		if syncErr != nil {
			return fmt.Errorf("repair wal trailing newline sync: %w", syncErr)
		}
		if closeErr != nil {
			return fmt.Errorf("repair wal trailing newline close: %w", closeErr)
		}
		if !s.disableFsync {
			if dirErr := syncDir(filepath.Dir(s.walPath)); dirErr != nil {
				return dirErr
			}
		}
	} else if needTruncate && !s.disableFsync {
		wf, openErr := os.OpenFile(s.walPath, os.O_RDWR, 0o600)
		if openErr != nil {
			return openErr
		}
		syncErr := wf.Sync()
		closeErr := wf.Close()
		if syncErr != nil {
			return syncErr
		}
		if closeErr != nil {
			return closeErr
		}
		if dirErr := syncDir(filepath.Dir(s.walPath)); dirErr != nil {
			return dirErr
		}
	}
	return nil
}

func (s *MemoryWALStore) applyWALEntryLocked(e walEntry, seenAttestations map[string]bool) {
	switch e.Kind {
	case "artifact":
		var rec ArtifactRecord
		if json.Unmarshal(e.Data, &rec) == nil && rec.Artifact.ContentHash != "" {
			s.artifacts[rec.Artifact.ContentHash] = cloneArtifactRecord(rec)
		}
	case "attestation":
		var att v1.Attestation
		if json.Unmarshal(e.Data, &att) == nil && att.ContentHash != "" {
			if att.ID != "" {
				if seenAttestations[att.ID] {
					return
				}
				seenAttestations[att.ID] = true
			}
			s.attestations[att.ContentHash] = append(s.attestations[att.ContentHash], cloneAttestation(att))
		}
	case "route":
		var r v1.AliasRoute
		if json.Unmarshal(e.Data, &r) == nil && r.AliasURI != "" {
			if r.Version <= 0 {
				r.Version = 1
			}
			s.routes[r.AliasURI] = r
		}
	case "snapshot":
		var snap v1.ForensicSnapshot
		if json.Unmarshal(e.Data, &snap) == nil && snap.IncidentID != "" {
			s.snapshots[snap.IncidentID] = cloneSnapshot(snap)
		}
	case "run":
		var run v1.EvolutionRun
		if json.Unmarshal(e.Data, &run) == nil && run.RunID != "" {
			s.runs[run.RunID] = cloneEvolutionRun(run)
		}
	case "skill":
		var sk v1.SkillSpec
		if json.Unmarshal(e.Data, &sk) == nil && sk.Name != "" {
			s.skills[sk.Name] = cloneSkillSpec(sk)
		}
	case "vcr_put":
		var vc v1.VCRCassette
		if json.Unmarshal(e.Data, &vc) == nil && vc.Key != "" {
			s.vcr[vc.Key] = cloneVCRCassette(vc)
		}
	case "vcr_delete":
		var key string
		if json.Unmarshal(e.Data, &key) == nil && key != "" {
			delete(s.vcr, key)
		}
	case "artifact_delete":
		var h string
		if json.Unmarshal(e.Data, &h) == nil && h != "" {
			delete(s.artifacts, h)
			delete(s.attestations, h)
		}
	case "route_delete":
		var uri string
		if json.Unmarshal(e.Data, &uri) == nil && uri != "" {
			delete(s.routes, uri)
		}
	case "skill_delete":
		var name string
		if json.Unmarshal(e.Data, &name) == nil && name != "" {
			delete(s.skills, name)
		}
	case "snapshot_delete":
		var id string
		if json.Unmarshal(e.Data, &id) == nil && id != "" {
			delete(s.snapshots, id)
		}
	case "run_delete":
		var id string
		if json.Unmarshal(e.Data, &id) == nil && id != "" {
			delete(s.runs, id)
		}
	case "approval_delete":
		var id string
		if json.Unmarshal(e.Data, &id) == nil && id != "" {
			delete(s.approvals, id)
		}
	case "outbox_delete":
		var id string
		if json.Unmarshal(e.Data, &id) == nil && id != "" {
			delete(s.outbox, id)
			delete(s.outboxLeases, id)
		}
	case "approval":
		var ap v1.ApprovalRequest
		if json.Unmarshal(e.Data, &ap) == nil && ap.ID != "" {
			s.approvals[ap.ID] = cloneApprovalRequest(ap)
		}
	case "outbox":
		var ob OutboxRecord
		if json.Unmarshal(e.Data, &ob) == nil && ob.Event.ID != "" {
			// 保持单调性：已派发记录不被较旧状态覆盖；dead_letter 不被较旧时间戳 pending 覆盖
			if existing, ok := s.outbox[ob.Event.ID]; ok {
				if existing.Status == OutboxStatusDispatched && ob.Status != OutboxStatusDispatched {
					return
				}
				if existing.Status == OutboxStatusDeadLetter && ob.Status == OutboxStatusPending && !ob.UpdatedAt.After(existing.UpdatedAt) {
					return
				}
			}
			s.outbox[ob.Event.ID] = cloneOutboxRecord(ob)
		}
	}
}

func (s *MemoryWALStore) PutArtifact(rec ArtifactRecord, outbox *cloudevents.Event) error {
	return s.PutArtifactWithOutboxClaim(rec, outbox, "", 0)
}

func (s *MemoryWALStore) PutArtifactWithOutboxClaim(rec ArtifactRecord, outbox *cloudevents.Event, ownerToken string, ttl time.Duration) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, exists := s.artifacts[rec.Artifact.ContentHash]; exists {
		return fmt.Errorf("%w: artifact %s", ErrArtifactAlreadyExists, rec.Artifact.ContentHash)
	}
	now := s.nowUTCLocked()
	stored := cloneArtifactRecord(rec)
	stored.UpdatedAt = now

	batch := []walRecord{{kind: "artifact", payload: stored}}
	var ob *OutboxRecord
	if outbox != nil {
		if strings.TrimSpace(outbox.ID) == "" {
			return errors.New("outbox event id is required")
		}
		if _, exists := s.outbox[outbox.ID]; exists {
			return fmt.Errorf("outbox event %s already exists", outbox.ID)
		}
		recOb := cloneOutboxRecord(OutboxRecord{
			Event:     *outbox,
			Status:    OutboxStatusPending,
			CreatedAt: now,
			UpdatedAt: now,
		})
		ob = &recOb
		batch = append(batch, walRecord{kind: "outbox", payload: recOb})
	}

	if err := s.appendWALBatch(batch...); err != nil {
		return err
	}
	s.artifacts[stored.Artifact.ContentHash] = stored
	if ob != nil {
		s.outbox[ob.Event.ID] = *ob
		if tok := strings.TrimSpace(ownerToken); tok != "" && ttl > 0 {
			s.outboxLeases[ob.Event.ID] = outboxLease{owner: tok, until: now.Add(ttl)}
		}
	}
	return nil
}

func (s *MemoryWALStore) GetArtifact(contentHash string) (ArtifactRecord, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	rec, ok := s.artifacts[contentHash]
	if !ok {
		return ArtifactRecord{}, false
	}
	return cloneArtifactRecord(rec), true
}

func (s *MemoryWALStore) ListArtifacts() []ArtifactRecord {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]ArtifactRecord, 0, len(s.artifacts))
	for _, r := range s.artifacts {
		out = append(out, cloneArtifactRecord(r))
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].Artifact.CreatedAt.After(out[j].Artifact.CreatedAt)
	})
	return out
}

func (s *MemoryWALStore) UpdateArtifactState(contentHash string, to model.ArtifactState, att *v1.Attestation, outbox *cloudevents.Event) (ArtifactRecord, error) {
	return s.UpdateArtifactStateWithOutboxClaim(contentHash, to, att, outbox, "", 0)
}

func (s *MemoryWALStore) UpdateArtifactStateWithOutboxClaim(contentHash string, to model.ArtifactState, att *v1.Attestation, outbox *cloudevents.Event, ownerToken string, ttl time.Duration) (ArtifactRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	rec, ok := s.artifacts[contentHash]
	if !ok {
		return ArtifactRecord{}, fmt.Errorf("artifact %s not found", contentHash)
	}
	if rec.State == to && (att != nil || outbox != nil) {
		return ArtifactRecord{}, fmt.Errorf("%w: artifact %s already in state %s", ErrArtifactTransitionConflict, contentHash, to)
	}
	if err := model.ValidateArtifactTransition(rec.State, to); err != nil {
		return ArtifactRecord{}, err
	}
	now := s.nowUTCLocked()
	updated := cloneArtifactRecord(rec)
	updated.State = to
	updated.UpdatedAt = now

	batch := []walRecord{{kind: "artifact", payload: updated}}
	var attCopy *v1.Attestation
	if att != nil {
		ac := cloneAttestation(*att)
		attCopy = &ac
		batch = append(batch, walRecord{kind: "attestation", payload: ac})
	}
	var ob *OutboxRecord
	if outbox != nil {
		if strings.TrimSpace(outbox.ID) == "" {
			return ArtifactRecord{}, errors.New("outbox event id is required")
		}
		if _, exists := s.outbox[outbox.ID]; exists {
			return ArtifactRecord{}, fmt.Errorf("outbox event %s already exists", outbox.ID)
		}
		recOb := cloneOutboxRecord(OutboxRecord{
			Event:     *outbox,
			Status:    OutboxStatusPending,
			CreatedAt: now,
			UpdatedAt: now,
		})
		ob = &recOb
		batch = append(batch, walRecord{kind: "outbox", payload: recOb})
	}

	if err := s.appendWALBatch(batch...); err != nil {
		return ArtifactRecord{}, err
	}
	s.artifacts[contentHash] = updated
	if attCopy != nil {
		s.attestations[contentHash] = append(s.attestations[contentHash], *attCopy)
	}
	if ob != nil {
		s.outbox[ob.Event.ID] = *ob
		if tok := strings.TrimSpace(ownerToken); tok != "" && ttl > 0 {
			s.outboxLeases[ob.Event.ID] = outboxLease{owner: tok, until: now.Add(ttl)}
		}
	}
	return cloneArtifactRecord(updated), nil
}

func (s *MemoryWALStore) ListAttestations(contentHash string) []v1.Attestation {
	s.mu.RLock()
	defer s.mu.RUnlock()
	list := s.attestations[contentHash]
	cp := make([]v1.Attestation, len(list))
	for i, a := range list {
		cp[i] = cloneAttestation(a)
	}
	return cp
}

func (s *MemoryWALStore) PutRoute(route v1.AliasRoute) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if cur, exists := s.routes[route.AliasURI]; exists {
		route.Version = cur.Version + 1
	} else if route.Version <= 0 {
		route.Version = 1
	}
	route.UpdatedAt = s.nowUTCLocked()
	if err := s.appendWAL("route", route); err != nil {
		return err
	}
	s.routes[route.AliasURI] = route
	return nil
}

func (s *MemoryWALStore) PutRouteCAS(expectedVersion int64, route v1.AliasRoute, outbox *cloudevents.Event, ownerToken string, ttl time.Duration) (v1.AliasRoute, error) {
	if strings.TrimSpace(route.AliasURI) == "" {
		return v1.AliasRoute{}, errors.New("route alias_uri is required")
	}
	if expectedVersion < 0 {
		return v1.AliasRoute{}, errors.New("expected route version must be non-negative")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	cur, exists := s.routes[route.AliasURI]
	if expectedVersion == 0 {
		if exists {
			return v1.AliasRoute{}, ErrRouteConflict
		}
	} else if !exists || cur.Version != expectedVersion {
		return v1.AliasRoute{}, ErrRouteConflict
	}
	now := s.nowUTCLocked()
	cp := route
	cp.Version = expectedVersion + 1
	cp.UpdatedAt = now
	batch := []walRecord{{kind: "route", payload: cp}}
	var ob *OutboxRecord
	if outbox != nil {
		if strings.TrimSpace(outbox.ID) == "" {
			return v1.AliasRoute{}, errors.New("outbox event id is required")
		}
		if _, dup := s.outbox[outbox.ID]; dup {
			return v1.AliasRoute{}, fmt.Errorf("outbox event %s already exists", outbox.ID)
		}
		recOb := cloneOutboxRecord(OutboxRecord{
			Event:     *outbox,
			Status:    OutboxStatusPending,
			CreatedAt: now,
			UpdatedAt: now,
		})
		ob = &recOb
		batch = append(batch, walRecord{kind: "outbox", payload: recOb})
	}
	if err := s.appendWALBatch(batch...); err != nil {
		return v1.AliasRoute{}, err
	}
	s.routes[cp.AliasURI] = cp
	if ob != nil {
		s.outbox[ob.Event.ID] = *ob
		if tok := strings.TrimSpace(ownerToken); tok != "" && ttl > 0 {
			s.outboxLeases[ob.Event.ID] = outboxLease{owner: tok, until: now.Add(ttl)}
		}
	}
	return cp, nil
}

func (s *MemoryWALStore) DeleteRouteWithOutbox(aliasURI string, outbox *cloudevents.Event, ownerToken string, ttl time.Duration) error {
	if strings.TrimSpace(aliasURI) == "" {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, exists := s.routes[aliasURI]; !exists {
		return nil
	}
	now := s.nowUTCLocked()
	batch := []walRecord{{kind: "route_delete", payload: aliasURI}}
	var ob *OutboxRecord
	if outbox != nil {
		if strings.TrimSpace(outbox.ID) == "" {
			return errors.New("outbox event id is required")
		}
		if _, dup := s.outbox[outbox.ID]; dup {
			return fmt.Errorf("outbox event %s already exists", outbox.ID)
		}
		recOb := cloneOutboxRecord(OutboxRecord{
			Event:     *outbox,
			Status:    OutboxStatusPending,
			CreatedAt: now,
			UpdatedAt: now,
		})
		ob = &recOb
		batch = append(batch, walRecord{kind: "outbox", payload: recOb})
	}
	if err := s.appendWALBatch(batch...); err != nil {
		return err
	}
	delete(s.routes, aliasURI)
	if ob != nil {
		s.outbox[ob.Event.ID] = *ob
		if tok := strings.TrimSpace(ownerToken); tok != "" && ttl > 0 {
			s.outboxLeases[ob.Event.ID] = outboxLease{owner: tok, until: now.Add(ttl)}
		}
	}
	return nil
}

func (s *MemoryWALStore) GetRoute(aliasURI string) (v1.AliasRoute, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	r, ok := s.routes[aliasURI]
	return r, ok
}

func (s *MemoryWALStore) ListRoutes() []v1.AliasRoute {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]v1.AliasRoute, 0, len(s.routes))
	for _, r := range s.routes {
		out = append(out, r)
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].AliasURI < out[j].AliasURI
	})
	return out
}

func (s *MemoryWALStore) PutSnapshot(snap v1.ForensicSnapshot) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	cp := cloneSnapshot(snap)
	if err := s.appendWAL("snapshot", cp); err != nil {
		return err
	}
	s.snapshots[cp.IncidentID] = cp
	return nil
}

func (s *MemoryWALStore) GetSnapshot(incidentID string) (v1.ForensicSnapshot, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	snap, ok := s.snapshots[incidentID]
	if !ok {
		return v1.ForensicSnapshot{}, false
	}
	return cloneSnapshot(snap), true
}

func (s *MemoryWALStore) LatestSnapshotForHash(failedHash string) (v1.ForensicSnapshot, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var latest v1.ForensicSnapshot
	found := false
	for _, snap := range s.snapshots {
		if snap.FailedHash == failedHash {
			if !found || snap.CapturedAt.After(latest.CapturedAt) {
				latest = snap
				found = true
			}
		}
	}
	if !found {
		return v1.ForensicSnapshot{}, false
	}
	return cloneSnapshot(latest), true
}

func (s *MemoryWALStore) ListSnapshots() []v1.ForensicSnapshot {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]v1.ForensicSnapshot, 0, len(s.snapshots))
	for _, snap := range s.snapshots {
		out = append(out, cloneSnapshot(snap))
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].CapturedAt.After(out[j].CapturedAt)
	})
	return out
}

func (s *MemoryWALStore) PutEvolutionRun(run v1.EvolutionRun) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	cp := cloneEvolutionRun(run)
	if cur, ok := s.runs[cp.RunID]; ok {
		curVer := cur.Version
		if curVer <= 0 {
			curVer = 1
		}
		cp.Version = curVer + 1
	} else {
		cp.Version = 1
	}
	cp.UpdatedAt = s.nowUTCLocked()
	if err := s.appendWAL("run", cp); err != nil {
		return err
	}
	s.runs[cp.RunID] = cp
	return nil
}

func (s *MemoryWALStore) PutEvolutionRunCAS(expectedVersion int64, run v1.EvolutionRun) (v1.EvolutionRun, error) {
	if strings.TrimSpace(run.RunID) == "" || strings.TrimSpace(run.ToolName) == "" || strings.TrimSpace(run.ParentHash) == "" {
		return v1.EvolutionRun{}, errors.New("evolution run requires run_id, tool_name, and parent_hash")
	}
	if expectedVersion < 0 {
		return v1.EvolutionRun{}, errors.New("expected evolution run version must be non-negative")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	cur, exists := s.runs[run.RunID]
	if expectedVersion == 0 {
		if exists {
			return v1.EvolutionRun{}, ErrEvolutionRunConflict
		}
	} else {
		if !exists {
			return v1.EvolutionRun{}, ErrEvolutionRunConflict
		}
		curVer := cur.Version
		if curVer <= 0 {
			curVer = 1
		}
		if curVer != expectedVersion {
			return v1.EvolutionRun{}, ErrEvolutionRunConflict
		}
	}
	cp := cloneEvolutionRun(run)
	if expectedVersion == 0 {
		cp.Version = 1
	} else {
		cp.Version = expectedVersion + 1
	}
	if cp.CreatedAt.IsZero() {
		if exists && !cur.CreatedAt.IsZero() {
			cp.CreatedAt = cur.CreatedAt
		} else {
			cp.CreatedAt = s.nowUTCLocked()
		}
	}
	cp.UpdatedAt = s.nowUTCLocked()
	if err := s.appendWAL("run", cp); err != nil {
		return v1.EvolutionRun{}, err
	}
	s.runs[cp.RunID] = cp
	return cloneEvolutionRun(cp), nil
}

func (s *MemoryWALStore) GetEvolutionRun(runID string) (v1.EvolutionRun, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	r, ok := s.runs[runID]
	if !ok {
		return v1.EvolutionRun{}, false
	}
	return cloneEvolutionRun(r), true
}

func (s *MemoryWALStore) ListEvolutionRuns() []v1.EvolutionRun {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]v1.EvolutionRun, 0, len(s.runs))
	for _, r := range s.runs {
		out = append(out, cloneEvolutionRun(r))
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].CreatedAt.After(out[j].CreatedAt)
	})
	return out
}

func (s *MemoryWALStore) PutSkill(skill v1.SkillSpec) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	cp := cloneSkillSpec(skill)
	if err := s.appendWAL("skill", cp); err != nil {
		return err
	}
	s.skills[cp.Name] = cp
	return nil
}

func (s *MemoryWALStore) GetSkill(name string) (v1.SkillSpec, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	sk, ok := s.skills[name]
	if !ok {
		return v1.SkillSpec{}, false
	}
	return cloneSkillSpec(sk), true
}

func (s *MemoryWALStore) ListSkills() []v1.SkillSpec {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]v1.SkillSpec, 0, len(s.skills))
	for _, sk := range s.skills {
		out = append(out, cloneSkillSpec(sk))
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].Name < out[j].Name
	})
	return out
}

func (s *MemoryWALStore) ListOutbox() []OutboxRecord {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]OutboxRecord, 0, len(s.outbox))
	for _, o := range s.outbox {
		out = append(out, cloneOutboxRecord(o))
	}
	sort.Slice(out, func(i, j int) bool {
		if !out[i].CreatedAt.Equal(out[j].CreatedAt) {
			return out[i].CreatedAt.Before(out[j].CreatedAt)
		}
		return out[i].Event.ID < out[j].Event.ID
	})
	return out
}

func (s *MemoryWALStore) GetOutbox(eventID string) (OutboxRecord, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	rec, ok := s.outbox[eventID]
	if !ok {
		return OutboxRecord{}, false
	}
	return cloneOutboxRecord(rec), true
}

func (s *MemoryWALStore) ListPendingOutbox(now time.Time) []OutboxRecord {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]OutboxRecord, 0)
	for _, o := range s.outbox {
		if o.Status != OutboxStatusPending {
			continue
		}
		if lease, leased := s.outboxLeases[o.Event.ID]; leased && lease.until.After(now) {
			continue
		}
		if o.NextAttemptAt != nil && o.NextAttemptAt.After(now) {
			continue
		}
		out = append(out, cloneOutboxRecord(o))
	}
	sort.Slice(out, func(i, j int) bool {
		if !out[i].CreatedAt.Equal(out[j].CreatedAt) {
			return out[i].CreatedAt.Before(out[j].CreatedAt)
		}
		return out[i].Event.ID < out[j].Event.ID
	})
	return out
}

func (s *MemoryWALStore) TryClaimOutbox(eventID string, ttl time.Duration) bool {
	return s.TryClaimOutboxOwned(eventID, "__legacy__", ttl)
}

func (s *MemoryWALStore) TryClaimOutboxOwned(eventID, ownerToken string, ttl time.Duration) bool {
	if eventID == "" || strings.TrimSpace(ownerToken) == "" {
		return false
	}
	if ttl <= 0 {
		ttl = 10 * time.Second
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.nowUTCLocked()
	for id, l := range s.outboxLeases {
		if !l.until.After(now) {
			delete(s.outboxLeases, id)
		}
	}
	if l, ok := s.outboxLeases[eventID]; ok && l.until.After(now) {
		return false
	}
	s.outboxLeases[eventID] = outboxLease{owner: strings.TrimSpace(ownerToken), until: now.Add(ttl)}
	return true
}

func (s *MemoryWALStore) ReleaseOutboxClaim(eventID string) {
	if eventID == "" {
		return
	}
	s.mu.Lock()
	delete(s.outboxLeases, eventID)
	s.mu.Unlock()
}

func (s *MemoryWALStore) ReleaseOutboxClaimOwned(eventID, ownerToken string) {
	if eventID == "" || strings.TrimSpace(ownerToken) == "" {
		return
	}
	tok := strings.TrimSpace(ownerToken)
	s.mu.Lock()
	if l, ok := s.outboxLeases[eventID]; ok && l.owner == tok {
		delete(s.outboxLeases, eventID)
	}
	s.mu.Unlock()
}

func (s *MemoryWALStore) MarkOutboxDispatched(eventID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	rec, ok := s.outbox[eventID]
	if !ok {
		return nil
	}
	if rec.Status == OutboxStatusDispatched {
		return nil
	}
	if rec.Status == OutboxStatusDeadLetter {
		return fmt.Errorf("outbox event %s is %s; requeue before marking dispatched", eventID, rec.Status)
	}
	now := s.nowUTCLocked()
	rec.Status = OutboxStatusDispatched
	rec.LastError = ""
	rec.NextAttemptAt = nil
	rec.UpdatedAt = now
	rec.DispatchedAt = &now
	if err := s.appendWAL("outbox", rec); err != nil {
		return err
	}
	s.outbox[eventID] = rec
	delete(s.outboxLeases, eventID)
	return nil
}

func (s *MemoryWALStore) RecordOutboxFailure(eventID, lastErr string, nextAttempt time.Time, maxRetries int) (OutboxRecord, error) {
	return s.RecordOutboxFailureOwned(eventID, "", lastErr, nextAttempt, maxRetries)
}

func (s *MemoryWALStore) RecordOutboxFailureOwned(eventID, ownerToken, lastErr string, nextAttempt time.Time, maxRetries int) (OutboxRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	rec, ok := s.outbox[eventID]
	if !ok {
		return OutboxRecord{}, fmt.Errorf("outbox event %s not found", eventID)
	}
	if rec.Status == OutboxStatusDispatched || rec.Status == OutboxStatusDeadLetter {
		return cloneOutboxRecord(rec), nil
	}
	now := s.nowUTCLocked()
	if owner := strings.TrimSpace(ownerToken); owner != "" {
		if lease, leased := s.outboxLeases[eventID]; leased && lease.until.After(now) && lease.owner != "" && lease.owner != owner {
			return OutboxRecord{}, ErrOutboxLeaseLost
		}
	}
	rec.RetryCount++
	rec.LastError = lastErr
	rec.UpdatedAt = now
	if maxRetries > 0 && rec.RetryCount >= maxRetries {
		rec.Status = OutboxStatusDeadLetter
		rec.NextAttemptAt = nil
	} else {
		rec.Status = OutboxStatusPending
		t := nextAttempt.UTC()
		rec.NextAttemptAt = &t
	}
	if err := s.appendWAL("outbox", rec); err != nil {
		return OutboxRecord{}, err
	}
	s.outbox[eventID] = rec
	delete(s.outboxLeases, eventID)
	return cloneOutboxRecord(rec), nil
}

func (s *MemoryWALStore) RequeueDeadLetter(eventID string) (OutboxRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	rec, ok := s.outbox[eventID]
	if !ok {
		return OutboxRecord{}, fmt.Errorf("outbox event %s not found", eventID)
	}
	if rec.Status != OutboxStatusDeadLetter {
		return OutboxRecord{}, fmt.Errorf("outbox event %s is %s, not %s", eventID, rec.Status, OutboxStatusDeadLetter)
	}
	now := s.nowUTCLocked()
	if !now.After(rec.UpdatedAt) {
		now = rec.UpdatedAt.Add(time.Nanosecond)
	}
	cp := cloneOutboxRecord(rec)
	cp.Status = OutboxStatusPending
	cp.RetryCount = 0
	cp.LastError = ""
	cp.NextAttemptAt = nil
	cp.UpdatedAt = now
	if err := s.appendWAL("outbox", cp); err != nil {
		return OutboxRecord{}, err
	}
	s.outbox[eventID] = cp
	delete(s.outboxLeases, eventID)
	return cloneOutboxRecord(cp), nil
}

func (s *MemoryWALStore) PutVCRCassette(c v1.VCRCassette) error {
	if strings.TrimSpace(c.Key) == "" {
		return errors.New("vcr cassette key is required")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	cp := cloneVCRCassette(c)
	if cp.RecordedAt.IsZero() {
		cp.RecordedAt = s.nowUTCLocked()
	}
	if err := s.appendWAL("vcr_put", cp); err != nil {
		return err
	}
	s.vcr[cp.Key] = cp
	return nil
}

func (s *MemoryWALStore) GetVCRCassette(key string) (v1.VCRCassette, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	c, ok := s.vcr[key]
	if !ok {
		return v1.VCRCassette{}, false
	}
	return cloneVCRCassette(c), true
}

func (s *MemoryWALStore) ListVCRCassettes() []v1.VCRCassette {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]v1.VCRCassette, 0, len(s.vcr))
	for _, c := range s.vcr {
		out = append(out, cloneVCRCassette(c))
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].Key < out[j].Key
	})
	return out
}

func (s *MemoryWALStore) DeleteVCRCassette(key string) error {
	if strings.TrimSpace(key) == "" {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.appendWAL("vcr_delete", key); err != nil {
		return err
	}
	delete(s.vcr, key)
	return nil
}

func (s *MemoryWALStore) PutApproval(req v1.ApprovalRequest) error {
	if strings.TrimSpace(req.ID) == "" {
		return errors.New("approval id is required")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	cp := cloneApprovalRequest(req)
	if cp.CreatedAt.IsZero() {
		cp.CreatedAt = s.nowUTCLocked()
	}
	if err := s.appendWAL("approval", cp); err != nil {
		return err
	}
	s.approvals[cp.ID] = cp
	return nil
}

func (s *MemoryWALStore) GetApproval(id string) (v1.ApprovalRequest, bool) {
	ap, ok, _ := s.GetApprovalErr(id)
	return ap, ok
}

func (s *MemoryWALStore) GetApprovalErr(id string) (v1.ApprovalRequest, bool, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	ap, ok := s.approvals[id]
	if !ok {
		return v1.ApprovalRequest{}, false, nil
	}
	return cloneApprovalRequest(ap), true, nil
}

func (s *MemoryWALStore) ListApprovals() []v1.ApprovalRequest {
	out, _ := s.ListApprovalsErr()
	return out
}

func (s *MemoryWALStore) ListApprovalsErr() ([]v1.ApprovalRequest, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]v1.ApprovalRequest, 0, len(s.approvals))
	for _, ap := range s.approvals {
		out = append(out, cloneApprovalRequest(ap))
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].CreatedAt.After(out[j].CreatedAt)
	})
	return out, nil
}

func (s *MemoryWALStore) UpdateApprovalCAS(expectedStatus string, updated v1.ApprovalRequest) error {
	if strings.TrimSpace(updated.ID) == "" {
		return errors.New("approval id is required")
	}
	if strings.TrimSpace(expectedStatus) == "" {
		return errors.New("expected approval status is required")
	}
	if strings.TrimSpace(updated.Status) == "" {
		return errors.New("approval status is required")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	cur, ok := s.approvals[updated.ID]
	if !ok || cur.Status != expectedStatus {
		return ErrApprovalConflict
	}
	cp := cloneApprovalRequest(updated)
	if cp.CreatedAt.IsZero() {
		cp.CreatedAt = cur.CreatedAt
	}
	if err := s.appendWAL("approval", cp); err != nil {
		return err
	}
	s.approvals[cp.ID] = cp
	return nil
}

func (s *MemoryWALStore) RecordAttestation(contentHash string, expectedState model.ArtifactState, att v1.Attestation) error {
	if strings.TrimSpace(contentHash) == "" {
		return errors.New("content_hash is required")
	}
	if strings.TrimSpace(att.ID) == "" {
		return errors.New("attestation id is required")
	}
	if att.ContentHash != "" && att.ContentHash != contentHash {
		return fmt.Errorf("attestation content_hash %q does not match %q", att.ContentHash, contentHash)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	rec, ok := s.artifacts[contentHash]
	if !ok {
		return fmt.Errorf("artifact %s not found", contentHash)
	}
	if expectedState != "" && rec.State != expectedState {
		return fmt.Errorf("%w: artifact %s in state %s, want %s", ErrArtifactTransitionConflict, contentHash, rec.State, expectedState)
	}
	for _, list := range s.attestations {
		for _, existing := range list {
			if existing.ID == att.ID {
				return fmt.Errorf("attestation %s already exists", att.ID)
			}
		}
	}
	cp := cloneAttestation(att)
	cp.ContentHash = contentHash
	if cp.IssuedAt.IsZero() {
		cp.IssuedAt = s.nowUTCLocked()
	}
	if err := s.appendWAL("attestation", cp); err != nil {
		return err
	}
	s.attestations[contentHash] = append(s.attestations[contentHash], cp)
	return nil
}

func (s *MemoryWALStore) DeleteArtifact(contentHash string) error {
	if strings.TrimSpace(contentHash) == "" {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.appendWAL("artifact_delete", contentHash); err != nil {
		return err
	}
	delete(s.artifacts, contentHash)
	delete(s.attestations, contentHash)
	return nil
}

func (s *MemoryWALStore) DeleteRoute(aliasURI string) error {
	if strings.TrimSpace(aliasURI) == "" {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.appendWAL("route_delete", aliasURI); err != nil {
		return err
	}
	delete(s.routes, aliasURI)
	return nil
}

func (s *MemoryWALStore) DeleteSkill(name string) error {
	if strings.TrimSpace(name) == "" {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.appendWAL("skill_delete", name); err != nil {
		return err
	}
	delete(s.skills, name)
	return nil
}

func (s *MemoryWALStore) DeleteSnapshot(incidentID string) error {
	if strings.TrimSpace(incidentID) == "" {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.appendWAL("snapshot_delete", incidentID); err != nil {
		return err
	}
	delete(s.snapshots, incidentID)
	return nil
}

func (s *MemoryWALStore) DeleteEvolutionRun(runID string) error {
	if strings.TrimSpace(runID) == "" {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.appendWAL("run_delete", runID); err != nil {
		return err
	}
	delete(s.runs, runID)
	return nil
}

func (s *MemoryWALStore) DeleteApproval(id string) error {
	if strings.TrimSpace(id) == "" {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.appendWAL("approval_delete", id); err != nil {
		return err
	}
	delete(s.approvals, id)
	return nil
}

func (s *MemoryWALStore) DeleteOutbox(eventID string) error {
	if strings.TrimSpace(eventID) == "" {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.appendWAL("outbox_delete", eventID); err != nil {
		return err
	}
	delete(s.outbox, eventID)
	delete(s.outboxLeases, eventID)
	return nil
}

