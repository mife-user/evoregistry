package store

import (
	"bufio"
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

const (
	embeddedSnapshotFile    = "snapshot.json"
	embeddedDeltaFile       = "delta.wal"
	defaultAutoCompactEvery = 256
)

// EmbeddedConfig 配置零外部依赖的纯 Go 事务持久化引擎（支持 CRC32 帧校验、fsync 与原子快照压缩）。
type EmbeddedConfig struct {
	DataDir        string
	AutoCompactOps int
	DisableFsync   bool
}

type embeddedSnapshotPayload struct {
	CheckpointSeq uint64                        `json:"checkpoint_seq"`
	Artifacts     map[string]ArtifactRecord     `json:"artifacts"`
	Attestations  map[string][]v1.Attestation   `json:"attestations"`
	Routes        map[string]v1.AliasRoute      `json:"routes"`
	Snapshots     map[string]v1.ForensicSnapshot `json:"snapshots"`
	Runs          map[string]v1.EvolutionRun    `json:"runs"`
	Skills        map[string]v1.SkillSpec       `json:"skills"`
	Outbox        map[string]OutboxRecord       `json:"outbox"`
}

type embeddedSnapshotEnvelope struct {
	CRC32   uint32          `json:"crc32"`
	Payload json.RawMessage `json:"payload"`
}

type embeddedDeltaFrame struct {
	CRC32 uint32     `json:"crc32"`
	Seq   uint64     `json:"seq"`
	Batch []walEntry `json:"batch"`
}

// EmbeddedStore 是零依赖纯 Go 事务存储引擎：
// 结合 7 表关系约束、CRC32 增量帧（delta.wal）+ fsync 与原子检查点压缩快照（snapshot.json），
// 在保持纯 MIT 标准库零外部依赖的同时实现崩溃强一致恢复与有界磁盘体积。
type EmbeddedStore struct {
	mu             sync.RWMutex
	cfg            EmbeddedConfig
	snapshotPath   string
	deltaPath      string
	seq            uint64
	opsSinceComp   int
	artifacts      map[string]ArtifactRecord
	attestations   map[string][]v1.Attestation
	routes         map[string]v1.AliasRoute
	snapshots      map[string]v1.ForensicSnapshot
	runs           map[string]v1.EvolutionRun
	skills         map[string]v1.SkillSpec
	outbox         map[string]OutboxRecord
	outboxLeases   map[string]time.Time
}

// NewEmbeddedStore 初始化并从 snapshot.json + delta.wal 恢复纯 Go 持久化存储引擎。
func NewEmbeddedStore(cfg EmbeddedConfig) (*EmbeddedStore, error) {
	if strings.TrimSpace(cfg.DataDir) == "" {
		return nil, errors.New("embedded store requires non-empty DataDir")
	}
	if cfg.AutoCompactOps <= 0 {
		cfg.AutoCompactOps = defaultAutoCompactEvery
	}
	if err := os.MkdirAll(cfg.DataDir, 0o755); err != nil {
		return nil, fmt.Errorf("create embedded data dir: %w", err)
	}
	s := &EmbeddedStore{
		cfg:          cfg,
		snapshotPath: filepath.Join(cfg.DataDir, embeddedSnapshotFile),
		deltaPath:    filepath.Join(cfg.DataDir, embeddedDeltaFile),
		artifacts:    make(map[string]ArtifactRecord),
		attestations: make(map[string][]v1.Attestation),
		routes:       make(map[string]v1.AliasRoute),
		snapshots:    make(map[string]v1.ForensicSnapshot),
		runs:         make(map[string]v1.EvolutionRun),
		skills:       make(map[string]v1.SkillSpec),
		outbox:       make(map[string]OutboxRecord),
		outboxLeases: make(map[string]time.Time),
	}
	if err := s.recover(); err != nil {
		return nil, err
	}
	return s, nil
}

func (s *EmbeddedStore) recover() error {
	var checkpointSeq uint64
	if rawSnap, err := os.ReadFile(s.snapshotPath); err == nil && len(rawSnap) > 0 {
		var env embeddedSnapshotEnvelope
		if uErr := json.Unmarshal(rawSnap, &env); uErr != nil {
			return fmt.Errorf("corrupt embedded snapshot envelope: %w", uErr)
		}
		if crc32.ChecksumIEEE(env.Payload) != env.CRC32 {
			return fmt.Errorf("embedded snapshot crc32 checksum mismatch")
		}
		var payload embeddedSnapshotPayload
		if uErr := json.Unmarshal(env.Payload, &payload); uErr != nil {
			return fmt.Errorf("corrupt embedded snapshot payload: %w", uErr)
		}
		checkpointSeq = payload.CheckpointSeq
		s.seq = checkpointSeq
		if payload.Artifacts != nil {
			s.artifacts = payload.Artifacts
		}
		if payload.Attestations != nil {
			s.attestations = payload.Attestations
		}
		if payload.Routes != nil {
			s.routes = payload.Routes
		}
		if payload.Snapshots != nil {
			s.snapshots = payload.Snapshots
		}
		if payload.Runs != nil {
			s.runs = payload.Runs
		}
		if payload.Skills != nil {
			s.skills = payload.Skills
		}
		if payload.Outbox != nil {
			s.outbox = payload.Outbox
		}
	} else if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}

	f, err := os.Open(s.deltaPath)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer f.Close()

	seenAtt := make(map[string]bool)
	for _, list := range s.attestations {
		for _, a := range list {
			if a.ID != "" {
				seenAtt[a.ID] = true
			}
		}
	}

	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64*1024), 4*1024*1024)
	for sc.Scan() {
		var frame embeddedDeltaFrame
		if json.Unmarshal(sc.Bytes(), &frame) != nil {
			continue
		}
		batchRaw, err := json.Marshal(frame.Batch)
		if err != nil || crc32.ChecksumIEEE(batchRaw) != frame.CRC32 {
			// CRC 校验失败（断电截断或位损坏），跳过该残帧
			continue
		}
		if frame.Seq <= checkpointSeq {
			continue
		}
		if frame.Seq > s.seq {
			s.seq = frame.Seq
		}
		for _, e := range frame.Batch {
			s.applyEntryLocked(e, seenAtt)
		}
		s.opsSinceComp++
	}
	if err := sc.Err(); err != nil {
		return err
	}
	if info, statErr := f.Stat(); statErr == nil && info.Size() > 0 {
		var last [1]byte
		if _, readErr := f.ReadAt(last[:], info.Size()-1); readErr == nil && last[0] != '\n' {
			wf, openErr := os.OpenFile(s.deltaPath, os.O_APPEND|os.O_WRONLY, 0o644)
			if openErr != nil {
				return fmt.Errorf("repair embedded delta newline: %w", openErr)
			}
			_, wErr := wf.Write([]byte{'\n'})
			cErr := wf.Close()
			if wErr != nil {
				return wErr
			}
			if cErr != nil {
				return cErr
			}
		}
	}
	return nil
}

func (s *EmbeddedStore) applyEntryLocked(e walEntry, seenAtt map[string]bool) {
	switch e.Kind {
	case "artifact":
		var rec ArtifactRecord
		if json.Unmarshal(e.Data, &rec) == nil && rec.Artifact.ContentHash != "" {
			s.artifacts[rec.Artifact.ContentHash] = rec
		}
	case "attestation":
		var att v1.Attestation
		if json.Unmarshal(e.Data, &att) == nil {
			if att.ID != "" {
				if seenAtt[att.ID] {
					return
				}
				seenAtt[att.ID] = true
			}
			s.attestations[att.ContentHash] = append(s.attestations[att.ContentHash], att)
		}
	case "route":
		var rt v1.AliasRoute
		if json.Unmarshal(e.Data, &rt) == nil && rt.AliasURI != "" {
			s.routes[rt.AliasURI] = rt
		}
	case "snapshot":
		var snap v1.ForensicSnapshot
		if json.Unmarshal(e.Data, &snap) == nil && snap.IncidentID != "" {
			s.snapshots[snap.IncidentID] = snap
		}
	case "run":
		var run v1.EvolutionRun
		if json.Unmarshal(e.Data, &run) == nil && run.RunID != "" {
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
			if existing, ok := s.outbox[ob.Event.ID]; ok && existing.Status == OutboxStatusDispatched && ob.Status != OutboxStatusDispatched {
				return
			}
			s.outbox[ob.Event.ID] = ob
		}
	}
}

func (s *EmbeddedStore) commitDeltaLocked(records ...walRecord) error {
	if len(records) == 0 {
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
	batchRaw, err := json.Marshal(entries)
	if err != nil {
		return err
	}
	nextSeq := s.seq + 1
	frame := embeddedDeltaFrame{
		CRC32: crc32.ChecksumIEEE(batchRaw),
		Seq:   nextSeq,
		Batch: entries,
	}
	line, err := json.Marshal(frame)
	if err != nil {
		return err
	}
	line = append(line, '\n')

	f, err := os.OpenFile(s.deltaPath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644)
	if err != nil {
		return err
	}
	if _, wErr := f.Write(line); wErr != nil {
		_ = f.Close()
		return wErr
	}
	if !s.cfg.DisableFsync {
		if syncErr := f.Sync(); syncErr != nil {
			_ = f.Close()
			return syncErr
		}
	}
	if cErr := f.Close(); cErr != nil {
		return cErr
	}
	s.seq = nextSeq
	s.opsSinceComp++
	return nil
}

// Compact 将全量表状态原子刷写至带 CRC32 校验的 snapshot.json 并截断 delta.wal。
func (s *EmbeddedStore) Compact() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.compactLocked()
}

func (s *EmbeddedStore) compactLocked() error {
	payload := embeddedSnapshotPayload{
		CheckpointSeq: s.seq,
		Artifacts:     s.artifacts,
		Attestations:  s.attestations,
		Routes:        s.routes,
		Snapshots:     s.snapshots,
		Runs:          s.runs,
		Skills:        s.skills,
		Outbox:        s.outbox,
	}
	payloadRaw, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	env := embeddedSnapshotEnvelope{
		CRC32:   crc32.ChecksumIEEE(payloadRaw),
		Payload: payloadRaw,
	}
	envBytes, err := json.Marshal(env)
	if err != nil {
		return err
	}

	tmpPath := s.snapshotPath + ".tmp"
	f, err := os.OpenFile(tmpPath, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o644)
	if err != nil {
		return err
	}
	if _, wErr := f.Write(envBytes); wErr != nil {
		_ = f.Close()
		_ = os.Remove(tmpPath)
		return wErr
	}
	if !s.cfg.DisableFsync {
		if syncErr := f.Sync(); syncErr != nil {
			_ = f.Close()
			_ = os.Remove(tmpPath)
			return syncErr
		}
	}
	if cErr := f.Close(); cErr != nil {
		_ = os.Remove(tmpPath)
		return cErr
	}
	if err := os.Rename(tmpPath, s.snapshotPath); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	if err := os.WriteFile(s.deltaPath, nil, 0o644); err != nil {
		return err
	}
	s.opsSinceComp = 0
	return nil
}

func (s *EmbeddedStore) maybeAutoCompactLocked() {
	if s.cfg.AutoCompactOps > 0 && s.opsSinceComp >= s.cfg.AutoCompactOps {
		_ = s.compactLocked()
	}
}

func (s *EmbeddedStore) PutArtifact(rec ArtifactRecord, outbox *cloudevents.Event) error {
	if strings.TrimSpace(rec.Artifact.ContentHash) == "" {
		return errors.New("artifact content_hash is required")
	}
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
	if err := s.commitDeltaLocked(batch...); err != nil {
		return err
	}
	s.artifacts[rec.Artifact.ContentHash] = rec
	if ob != nil {
		s.outbox[outbox.ID] = *ob
	}
	s.maybeAutoCompactLocked()
	return nil
}

func (s *EmbeddedStore) GetArtifact(contentHash string) (ArtifactRecord, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	rec, ok := s.artifacts[contentHash]
	return rec, ok
}

func (s *EmbeddedStore) ListArtifacts() []ArtifactRecord {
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

func (s *EmbeddedStore) UpdateArtifactState(contentHash string, to model.ArtifactState, att *v1.Attestation, outbox *cloudevents.Event) (ArtifactRecord, error) {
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
	if att != nil && att.ContentHash != "" && att.ContentHash != contentHash {
		return ArtifactRecord{}, fmt.Errorf("attestation foreign key mismatch: %s != %s", att.ContentHash, contentHash)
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
	if err := s.commitDeltaLocked(batch...); err != nil {
		return ArtifactRecord{}, err
	}
	s.artifacts[contentHash] = rec
	if att != nil {
		s.attestations[contentHash] = append(s.attestations[contentHash], *att)
	}
	if ob != nil {
		s.outbox[outbox.ID] = *ob
	}
	s.maybeAutoCompactLocked()
	return rec, nil
}

func (s *EmbeddedStore) ListAttestations(contentHash string) []v1.Attestation {
	s.mu.RLock()
	defer s.mu.RUnlock()
	list := s.attestations[contentHash]
	cp := make([]v1.Attestation, len(list))
	copy(cp, list)
	return cp
}

func (s *EmbeddedStore) PutRoute(route v1.AliasRoute) error {
	if strings.TrimSpace(route.AliasURI) == "" {
		return errors.New("route alias_uri is required")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	route.UpdatedAt = time.Now().UTC()
	if err := s.commitDeltaLocked(walRecord{kind: "route", payload: route}); err != nil {
		return err
	}
	s.routes[route.AliasURI] = route
	s.maybeAutoCompactLocked()
	return nil
}

func (s *EmbeddedStore) GetRoute(aliasURI string) (v1.AliasRoute, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	r, ok := s.routes[aliasURI]
	return r, ok
}

func (s *EmbeddedStore) ListRoutes() []v1.AliasRoute {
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

func (s *EmbeddedStore) PutSnapshot(snap v1.ForensicSnapshot) error {
	if strings.TrimSpace(snap.IncidentID) == "" {
		return errors.New("snapshot incident_id is required")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.commitDeltaLocked(walRecord{kind: "snapshot", payload: snap}); err != nil {
		return err
	}
	s.snapshots[snap.IncidentID] = snap
	s.maybeAutoCompactLocked()
	return nil
}

func (s *EmbeddedStore) GetSnapshot(incidentID string) (v1.ForensicSnapshot, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	snap, ok := s.snapshots[incidentID]
	return snap, ok
}

func (s *EmbeddedStore) LatestSnapshotForHash(failedHash string) (v1.ForensicSnapshot, bool) {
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

func (s *EmbeddedStore) ListSnapshots() []v1.ForensicSnapshot {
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

func (s *EmbeddedStore) PutEvolutionRun(run v1.EvolutionRun) error {
	if strings.TrimSpace(run.RunID) == "" || strings.TrimSpace(run.ToolName) == "" || strings.TrimSpace(run.ParentHash) == "" {
		return errors.New("evolution run requires run_id, tool_name, and parent_hash")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	run.UpdatedAt = time.Now().UTC()
	if err := s.commitDeltaLocked(walRecord{kind: "run", payload: run}); err != nil {
		return err
	}
	s.runs[run.RunID] = run
	s.maybeAutoCompactLocked()
	return nil
}

func (s *EmbeddedStore) GetEvolutionRun(runID string) (v1.EvolutionRun, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	r, ok := s.runs[runID]
	return r, ok
}

func (s *EmbeddedStore) ListEvolutionRuns() []v1.EvolutionRun {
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

func (s *EmbeddedStore) PutSkill(skill v1.SkillSpec) error {
	if strings.TrimSpace(skill.Name) == "" {
		return errors.New("skill name is required")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	cp := cloneSkillSpec(skill)
	if err := s.commitDeltaLocked(walRecord{kind: "skill", payload: cp}); err != nil {
		return err
	}
	s.skills[cp.Name] = cp
	s.maybeAutoCompactLocked()
	return nil
}

func (s *EmbeddedStore) GetSkill(name string) (v1.SkillSpec, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	sk, ok := s.skills[name]
	if !ok {
		return v1.SkillSpec{}, false
	}
	return cloneSkillSpec(sk), true
}

func (s *EmbeddedStore) ListSkills() []v1.SkillSpec {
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

func (s *EmbeddedStore) ListOutbox() []OutboxRecord {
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

func (s *EmbeddedStore) GetOutbox(eventID string) (OutboxRecord, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	rec, ok := s.outbox[eventID]
	if !ok {
		return OutboxRecord{}, false
	}
	return cloneOutboxRecord(rec), true
}

func (s *EmbeddedStore) ListPendingOutbox(now time.Time) []OutboxRecord {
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

func (s *EmbeddedStore) TryClaimOutbox(eventID string, ttl time.Duration) bool {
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

func (s *EmbeddedStore) ReleaseOutboxClaim(eventID string) {
	if eventID == "" {
		return
	}
	s.mu.Lock()
	delete(s.outboxLeases, eventID)
	s.mu.Unlock()
}

func (s *EmbeddedStore) MarkOutboxDispatched(eventID string) error {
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
	if err := s.commitDeltaLocked(walRecord{kind: "outbox", payload: rec}); err != nil {
		return err
	}
	s.outbox[eventID] = rec
	s.maybeAutoCompactLocked()
	return nil
}

func (s *EmbeddedStore) RecordOutboxFailure(eventID, lastErr string, nextAttempt time.Time, maxRetries int) (OutboxRecord, error) {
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
	if err := s.commitDeltaLocked(walRecord{kind: "outbox", payload: rec}); err != nil {
		return OutboxRecord{}, err
	}
	s.outbox[eventID] = rec
	s.maybeAutoCompactLocked()
	return cloneOutboxRecord(rec), nil
}

func (s *EmbeddedStore) RequeueDeadLetter(eventID string) (OutboxRecord, error) {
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
	if err := s.commitDeltaLocked(walRecord{kind: "outbox", payload: rec}); err != nil {
		return OutboxRecord{}, err
	}
	s.outbox[eventID] = rec
	s.maybeAutoCompactLocked()
	return cloneOutboxRecord(rec), nil
}
