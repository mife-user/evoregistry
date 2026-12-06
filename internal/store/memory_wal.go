package store

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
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

// MemoryWALStore 提供并发安全的纯内存索引，并可选通过追加式 JSONL WAL 持久化至本地磁盘。
// 所有写操作严格遵循“先批量序列化并写入 WAL，成功后才提交内存索引”的事务一致性契约。
type MemoryWALStore struct {
	mu           sync.RWMutex
	walPath      string
	artifacts    map[string]ArtifactRecord
	attestations map[string][]v1.Attestation
	routes       map[string]v1.AliasRoute
	snapshots    map[string]v1.ForensicSnapshot
	runs         map[string]v1.EvolutionRun
	skills       map[string]v1.SkillSpec
	outbox       map[string]OutboxRecord
	outboxLeases map[string]time.Time // 纯内存租约：防止即时发送与后台补偿并发双发，重启后自动失效以便补偿
}

// NewMemoryWALStore 创建存储实例；walPath 为空时运行在纯内存模式（适用于单元测试）。
func NewMemoryWALStore(walPath string) (*MemoryWALStore, error) {
	s := &MemoryWALStore{
		walPath:      walPath,
		artifacts:    make(map[string]ArtifactRecord),
		attestations: make(map[string][]v1.Attestation),
		routes:       make(map[string]v1.AliasRoute),
		snapshots:    make(map[string]v1.ForensicSnapshot),
		runs:         make(map[string]v1.EvolutionRun),
		skills:       make(map[string]v1.SkillSpec),
		outbox:       make(map[string]OutboxRecord),
		outboxLeases: make(map[string]time.Time),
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

// appendWALBatch 将同一事务内的多条 WAL 记录拼接为单一 buffer 原子写入，防止部分落盘导致分裂状态。
func (s *MemoryWALStore) appendWALBatch(records ...walRecord) error {
	if s.walPath == "" || len(records) == 0 {
		return nil
	}
	var buf bytes.Buffer
	for _, r := range records {
		raw, err := json.Marshal(r.payload)
		if err != nil {
			return err
		}
		line, err := json.Marshal(walEntry{Kind: r.kind, Data: raw})
		if err != nil {
			return err
		}
		buf.Write(line)
		buf.WriteByte('\n')
	}
	f, err := os.OpenFile(s.walPath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644)
	if err != nil {
		return err
	}
	_, writeErr := f.Write(buf.Bytes())
	closeErr := f.Close()
	if writeErr != nil {
		return writeErr
	}
	return closeErr
}

func (s *MemoryWALStore) replayWAL() error {
	f, err := os.Open(s.walPath)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer f.Close()

	seenAttestations := make(map[string]bool)
	scanner := bufio.NewScanner(f)
	scanner.Buffer(make([]byte, 64*1024), 4*1024*1024)
	for scanner.Scan() {
		var e walEntry
		if err := json.Unmarshal(scanner.Bytes(), &e); err != nil {
			continue
		}
		switch e.Kind {
		case "artifact":
			var rec ArtifactRecord
			if json.Unmarshal(e.Data, &rec) == nil {
				s.artifacts[rec.Artifact.ContentHash] = rec
			}
		case "attestation":
			var att v1.Attestation
			if json.Unmarshal(e.Data, &att) == nil {
				if att.ID != "" {
					if seenAttestations[att.ID] {
						continue
					}
					seenAttestations[att.ID] = true
				}
				s.attestations[att.ContentHash] = append(s.attestations[att.ContentHash], att)
			}
		case "route":
			var r v1.AliasRoute
			if json.Unmarshal(e.Data, &r) == nil {
				s.routes[r.AliasURI] = r
			}
		case "snapshot":
			var snap v1.ForensicSnapshot
			if json.Unmarshal(e.Data, &snap) == nil {
				s.snapshots[snap.IncidentID] = snap
			}
		case "run":
			var run v1.EvolutionRun
			if json.Unmarshal(e.Data, &run) == nil {
				s.runs[run.RunID] = run
			}
		case "skill":
			var sk v1.SkillSpec
			if json.Unmarshal(e.Data, &sk) == nil && sk.Name != "" {
				s.skills[sk.Name] = cloneSkillSpec(sk)
			}
		case "outbox":
			var ob OutboxRecord
			if json.Unmarshal(e.Data, &ob) == nil && ob.Event.ID != "" {
				// 保持单调性：已派发记录不被较旧的 pending/dead_letter 覆盖
				if existing, ok := s.outbox[ob.Event.ID]; ok && existing.Status == OutboxStatusDispatched && ob.Status != OutboxStatusDispatched {
					continue
				}
				s.outbox[ob.Event.ID] = ob
			}
		}
	}
	if err := scanner.Err(); err != nil {
		return err
	}
	// 若上次进程异常断电导致末尾残留无换行符的半截行，补齐换行分隔以防后续追加写入粘连丢失。
	if info, statErr := f.Stat(); statErr == nil && info.Size() > 0 {
		var last [1]byte
		if _, readErr := f.ReadAt(last[:], info.Size()-1); readErr == nil && last[0] != '\n' {
			wf, openErr := os.OpenFile(s.walPath, os.O_APPEND|os.O_WRONLY, 0o644)
			if openErr != nil {
				return fmt.Errorf("repair wal trailing newline open: %w", openErr)
			}
			_, writeErr := wf.Write([]byte{'\n'})
			closeErr := wf.Close()
			if writeErr != nil {
				return fmt.Errorf("repair wal trailing newline write: %w", writeErr)
			}
			if closeErr != nil {
				return fmt.Errorf("repair wal trailing newline close: %w", closeErr)
			}
		}
	}
	return nil
}

func (s *MemoryWALStore) PutArtifact(rec ArtifactRecord, outbox *cloudevents.Event) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, exists := s.artifacts[rec.Artifact.ContentHash]; exists {
		return fmt.Errorf("artifact %s already exists (immutable ledger)", rec.Artifact.ContentHash)
	}
	now := time.Now().UTC()
	rec.UpdatedAt = now

	batch := []walRecord{{kind: "artifact", payload: rec}}
	var ob *OutboxRecord
	if outbox != nil {
		recOb := OutboxRecord{
			Event:     *outbox,
			Status:    OutboxStatusPending,
			CreatedAt: now,
			UpdatedAt: now,
		}
		ob = &recOb
		batch = append(batch, walRecord{kind: "outbox", payload: recOb})
	}

	if err := s.appendWALBatch(batch...); err != nil {
		return err
	}
	s.artifacts[rec.Artifact.ContentHash] = rec
	if ob != nil {
		s.outbox[outbox.ID] = *ob
	}
	return nil
}

func (s *MemoryWALStore) GetArtifact(contentHash string) (ArtifactRecord, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	rec, ok := s.artifacts[contentHash]
	return rec, ok
}

func (s *MemoryWALStore) ListArtifacts() []ArtifactRecord {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]ArtifactRecord, 0, len(s.artifacts))
	for _, r := range s.artifacts {
		out = append(out, r)
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].Artifact.CreatedAt.After(out[j].Artifact.CreatedAt)
	})
	return out
}

func (s *MemoryWALStore) UpdateArtifactState(contentHash string, to model.ArtifactState, att *v1.Attestation, outbox *cloudevents.Event) (ArtifactRecord, error) {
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
	now := time.Now().UTC()
	rec.State = to
	rec.UpdatedAt = now

	batch := []walRecord{{kind: "artifact", payload: rec}}
	if att != nil {
		batch = append(batch, walRecord{kind: "attestation", payload: *att})
	}
	var ob *OutboxRecord
	if outbox != nil {
		recOb := OutboxRecord{
			Event:     *outbox,
			Status:    OutboxStatusPending,
			CreatedAt: now,
			UpdatedAt: now,
		}
		ob = &recOb
		batch = append(batch, walRecord{kind: "outbox", payload: recOb})
	}

	if err := s.appendWALBatch(batch...); err != nil {
		return ArtifactRecord{}, err
	}
	s.artifacts[contentHash] = rec
	if att != nil {
		s.attestations[contentHash] = append(s.attestations[contentHash], *att)
	}
	if ob != nil {
		s.outbox[outbox.ID] = *ob
	}
	return rec, nil
}

func (s *MemoryWALStore) ListAttestations(contentHash string) []v1.Attestation {
	s.mu.RLock()
	defer s.mu.RUnlock()
	list := s.attestations[contentHash]
	cp := make([]v1.Attestation, len(list))
	copy(cp, list)
	return cp
}

func (s *MemoryWALStore) PutRoute(route v1.AliasRoute) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	route.UpdatedAt = time.Now().UTC()
	if err := s.appendWAL("route", route); err != nil {
		return err
	}
	s.routes[route.AliasURI] = route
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
	if err := s.appendWAL("snapshot", snap); err != nil {
		return err
	}
	s.snapshots[snap.IncidentID] = snap
	return nil
}

func (s *MemoryWALStore) GetSnapshot(incidentID string) (v1.ForensicSnapshot, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	snap, ok := s.snapshots[incidentID]
	return snap, ok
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
	return latest, found
}

func (s *MemoryWALStore) ListSnapshots() []v1.ForensicSnapshot {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]v1.ForensicSnapshot, 0, len(s.snapshots))
	for _, snap := range s.snapshots {
		out = append(out, snap)
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].CapturedAt.After(out[j].CapturedAt)
	})
	return out
}

func (s *MemoryWALStore) PutEvolutionRun(run v1.EvolutionRun) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	run.UpdatedAt = time.Now().UTC()
	if err := s.appendWAL("run", run); err != nil {
		return err
	}
	s.runs[run.RunID] = run
	return nil
}

func (s *MemoryWALStore) GetEvolutionRun(runID string) (v1.EvolutionRun, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	r, ok := s.runs[runID]
	return r, ok
}

func (s *MemoryWALStore) ListEvolutionRuns() []v1.EvolutionRun {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]v1.EvolutionRun, 0, len(s.runs))
	for _, r := range s.runs {
		out = append(out, r)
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

func cloneSkillSpec(sk v1.SkillSpec) v1.SkillSpec {
	cp := sk
	if sk.OutputMapping != nil {
		cp.OutputMapping = make(map[string]string, len(sk.OutputMapping))
		for k, v := range sk.OutputMapping {
			cp.OutputMapping[k] = v
		}
	}
	if sk.Nodes != nil {
		cp.Nodes = make([]v1.SkillNode, len(sk.Nodes))
		for i, n := range sk.Nodes {
			nc := n
			if n.DependsOn != nil {
				nc.DependsOn = append([]string(nil), n.DependsOn...)
			}
			if n.InputMapping != nil {
				nc.InputMapping = make(map[string]string, len(n.InputMapping))
				for k, v := range n.InputMapping {
					nc.InputMapping[k] = v
				}
			}
			if n.FallbackOutput != nil {
				nc.FallbackOutput = cloneAnyMap(n.FallbackOutput)
			}
			cp.Nodes[i] = nc
		}
	}
	return cp
}

func cloneAnyMap(m map[string]any) map[string]any {
	cp := make(map[string]any, len(m))
	for k, v := range m {
		switch tv := v.(type) {
		case map[string]any:
			cp[k] = cloneAnyMap(tv)
		case []any:
			sl := make([]any, len(tv))
			copy(sl, tv)
			cp[k] = sl
		default:
			cp[k] = tv
		}
	}
	return cp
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
		if until, leased := s.outboxLeases[o.Event.ID]; leased && until.After(now) {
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
	if eventID == "" {
		return false
	}
	if ttl <= 0 {
		ttl = 10 * time.Second
	}
	now := time.Now().UTC()
	s.mu.Lock()
	defer s.mu.Unlock()
	if until, ok := s.outboxLeases[eventID]; ok && until.After(now) {
		return false
	}
	s.outboxLeases[eventID] = now.Add(ttl)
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
	now := time.Now().UTC()
	rec.Status = OutboxStatusDispatched
	rec.LastError = ""
	rec.NextAttemptAt = nil
	rec.UpdatedAt = now
	rec.DispatchedAt = &now
	if err := s.appendWAL("outbox", rec); err != nil {
		return err
	}
	s.outbox[eventID] = rec
	return nil
}

func (s *MemoryWALStore) RecordOutboxFailure(eventID, lastErr string, nextAttempt time.Time, maxRetries int) (OutboxRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	rec, ok := s.outbox[eventID]
	if !ok {
		return OutboxRecord{}, fmt.Errorf("outbox event %s not found", eventID)
	}
	if rec.Status == OutboxStatusDispatched || rec.Status == OutboxStatusDeadLetter {
		return cloneOutboxRecord(rec), nil
	}
	now := time.Now().UTC()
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
	now := time.Now().UTC()
	rec.Status = OutboxStatusPending
	rec.RetryCount = 0
	rec.LastError = ""
	rec.NextAttemptAt = nil
	rec.UpdatedAt = now
	if err := s.appendWAL("outbox", rec); err != nil {
		return OutboxRecord{}, err
	}
	s.outbox[eventID] = rec
	return cloneOutboxRecord(rec), nil
}

func cloneOutboxRecord(rec OutboxRecord) OutboxRecord {
	cp := rec
	if rec.NextAttemptAt != nil {
		t := *rec.NextAttemptAt
		cp.NextAttemptAt = &t
	}
	if rec.DispatchedAt != nil {
		t := *rec.DispatchedAt
		cp.DispatchedAt = &t
	}
	return cp
}
