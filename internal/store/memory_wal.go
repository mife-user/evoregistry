package store

import (
	"bufio"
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
type MemoryWALStore struct {
	mu           sync.RWMutex
	walPath      string
	artifacts    map[string]ArtifactRecord
	attestations map[string][]v1.Attestation
	routes       map[string]v1.AliasRoute
	snapshots    map[string]v1.ForensicSnapshot
	runs         map[string]v1.EvolutionRun
	outbox       map[string]OutboxRecord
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
		outbox:       make(map[string]OutboxRecord),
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

func (s *MemoryWALStore) appendWAL(kind string, payload any) error {
	if s.walPath == "" {
		return nil
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	line, err := json.Marshal(walEntry{Kind: kind, Data: raw})
	if err != nil {
		return err
	}
	f, err := os.OpenFile(s.walPath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644)
	if err != nil {
		return err
	}
	defer f.Close()
	_, err = f.Write(append(line, '\n'))
	return err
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
		case "outbox":
			var ob OutboxRecord
			if json.Unmarshal(e.Data, &ob) == nil && ob.Event.ID != "" {
				s.outbox[ob.Event.ID] = ob
			}
		}
	}
	return scanner.Err()
}

func (s *MemoryWALStore) PutArtifact(rec ArtifactRecord, outbox *cloudevents.Event) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, exists := s.artifacts[rec.Artifact.ContentHash]; exists {
		return fmt.Errorf("artifact %s already exists (immutable ledger)", rec.Artifact.ContentHash)
	}
	rec.UpdatedAt = time.Now().UTC()
	s.artifacts[rec.Artifact.ContentHash] = rec
	if outbox != nil {
		ob := OutboxRecord{
			Event:     *outbox,
			Status:    "pending",
			CreatedAt: time.Now().UTC(),
		}
		s.outbox[outbox.ID] = ob
		if err := s.appendWAL("outbox", ob); err != nil {
			return err
		}
	}
	return s.appendWAL("artifact", rec)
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
	if err := model.ValidateArtifactTransition(rec.State, to); err != nil {
		return ArtifactRecord{}, err
	}
	rec.State = to
	rec.UpdatedAt = time.Now().UTC()
	s.artifacts[contentHash] = rec
	if att != nil {
		s.attestations[contentHash] = append(s.attestations[contentHash], *att)
		_ = s.appendWAL("attestation", *att)
	}
	if outbox != nil {
		ob := OutboxRecord{
			Event:     *outbox,
			Status:    "pending",
			CreatedAt: time.Now().UTC(),
		}
		s.outbox[outbox.ID] = ob
		if err := s.appendWAL("outbox", ob); err != nil {
			return rec, err
		}
	}
	return rec, s.appendWAL("artifact", rec)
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
	s.routes[route.AliasURI] = route
	return s.appendWAL("route", route)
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
	s.snapshots[snap.IncidentID] = snap
	return s.appendWAL("snapshot", snap)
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
	s.runs[run.RunID] = run
	return s.appendWAL("run", run)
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

func (s *MemoryWALStore) ListOutbox() []OutboxRecord {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]OutboxRecord, 0, len(s.outbox))
	for _, o := range s.outbox {
		out = append(out, o)
	}
	sort.Slice(out, func(i, j int) bool {
		if !out[i].CreatedAt.Equal(out[j].CreatedAt) {
			return out[i].CreatedAt.Before(out[j].CreatedAt)
		}
		return out[i].Event.ID < out[j].Event.ID
	})
	return out
}

func (s *MemoryWALStore) MarkOutboxDispatched(eventID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	rec, ok := s.outbox[eventID]
	if !ok {
		return nil
	}
	now := time.Now().UTC()
	rec.Status = "dispatched"
	rec.DispatchedAt = &now
	s.outbox[eventID] = rec
	return s.appendWAL("outbox", rec)
}
