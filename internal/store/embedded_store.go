package store

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"runtime"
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
	Now            func() time.Time
}

type embeddedSnapshotPayload struct {
	CheckpointSeq uint64                         `json:"checkpoint_seq"`
	Artifacts     map[string]ArtifactRecord      `json:"artifacts"`
	Attestations  map[string][]v1.Attestation    `json:"attestations"`
	Routes        map[string]v1.AliasRoute       `json:"routes"`
	Snapshots     map[string]v1.ForensicSnapshot `json:"snapshots"`
	Runs          map[string]v1.EvolutionRun     `json:"runs"`
	Skills        map[string]v1.SkillSpec        `json:"skills"`
	VCR           map[string]v1.VCRCassette      `json:"vcr,omitempty"`
	Approvals     map[string]v1.ApprovalRequest  `json:"approvals,omitempty"`
	Outbox        map[string]OutboxRecord        `json:"outbox"`
}

type embeddedSnapshotEnvelope struct {
	CRC32   uint32          `json:"crc32"`
	Payload json.RawMessage `json:"payload"`
}

type embeddedDeltaPayload struct {
	Seq   uint64     `json:"seq"`
	Batch []walEntry `json:"batch"`
}

type embeddedDeltaFrame struct {
	CRC32   uint32          `json:"crc32"`
	Payload json.RawMessage `json:"payload"`
}

// EmbeddedStore 是零依赖纯 Go 事务存储引擎：
// 结合 7 表关系约束、CRC32 增量帧（delta.wal）+ fsync 与原子检查点压缩快照（snapshot.json），
// 在保持纯 MIT 标准库零外部依赖的同时实现崩溃强一致恢复与有界磁盘体积。
type EmbeddedStore struct {
	mu                sync.RWMutex
	cfg               EmbeddedConfig
	nowFn             func() time.Time
	writeWALHook      func(f *os.File, data []byte) (int, error)
	writeSnapshotHook func(f *os.File, data []byte) (int, error)
	snapshotPath      string
	deltaPath    string
	lock         *fileLock
	closed       bool
	tainted      bool
	seq          uint64
	opsSinceComp int
	artifacts    map[string]ArtifactRecord
	attestations map[string][]v1.Attestation
	seenAtt      map[string]bool
	routes       map[string]v1.AliasRoute
	snapshots    map[string]v1.ForensicSnapshot
	runs         map[string]v1.EvolutionRun
	skills       map[string]v1.SkillSpec
	vcr          map[string]v1.VCRCassette
	approvals    map[string]v1.ApprovalRequest
	outbox       map[string]OutboxRecord
	outboxLeases map[string]outboxLease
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
	lock, err := acquireFileLock(filepath.Join(cfg.DataDir, "LOCK"))
	if err != nil {
		return nil, err
	}
	s := &EmbeddedStore{
		cfg:          cfg,
		nowFn:        cfg.Now,
		snapshotPath: filepath.Join(cfg.DataDir, embeddedSnapshotFile),
		deltaPath:    filepath.Join(cfg.DataDir, embeddedDeltaFile),
		lock:         lock,
		artifacts:    make(map[string]ArtifactRecord),
		attestations: make(map[string][]v1.Attestation),
		seenAtt:      make(map[string]bool),
		routes:       make(map[string]v1.AliasRoute),
		snapshots:    make(map[string]v1.ForensicSnapshot),
		runs:         make(map[string]v1.EvolutionRun),
		skills:       make(map[string]v1.SkillSpec),
		vcr:          make(map[string]v1.VCRCassette),
		approvals:    make(map[string]v1.ApprovalRequest),
		outbox:       make(map[string]OutboxRecord),
		outboxLeases: make(map[string]outboxLease),
	}
	if err := s.recover(); err != nil {
		_ = lock.Release()
		return nil, err
	}
	return s, nil
}

// SetClock 注入可控时钟（传 nil 恢复 time.Now().UTC()）；回调内不得重入调用 Store 方法以免死锁。
func (s *EmbeddedStore) SetClock(fn func() time.Time) {
	s.mu.Lock()
	s.nowFn = fn
	s.mu.Unlock()
}

func (s *EmbeddedStore) nowUTCLocked() time.Time {
	if s.nowFn != nil {
		return s.nowFn().UTC()
	}
	return time.Now().UTC()
}

// Close 关闭存储实例并释放目录排他文件锁。
func (s *EmbeddedStore) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil
	}
	s.closed = true
	if s.lock != nil {
		err := s.lock.Release()
		s.lock = nil
		return err
	}
	return nil
}

func (s *EmbeddedStore) recover() error {
	var checkpointSeq uint64
	snapFile, err := os.Open(s.snapshotPath)
	if err == nil {
		snapInfo, statErr := snapFile.Stat()
		if statErr != nil {
			_ = snapFile.Close()
			return statErr
		}
		if snapInfo.Size() == 0 {
			_ = snapFile.Close()
			return fmt.Errorf("corrupt embedded snapshot: empty file")
		}
		if snapInfo.Size() > maxSnapshotFileBytes {
			_ = snapFile.Close()
			return fmt.Errorf("embedded snapshot exceeds size limit (%d > %d bytes)", snapInfo.Size(), maxSnapshotFileBytes)
		}
		rawSnap, readErr := io.ReadAll(io.LimitReader(snapFile, maxSnapshotFileBytes+1))
		closeErr := snapFile.Close()
		if readErr != nil {
			return readErr
		}
		if closeErr != nil {
			return closeErr
		}
		if len(rawSnap) > maxSnapshotFileBytes {
			return fmt.Errorf("embedded snapshot exceeds size limit (%d bytes)", maxSnapshotFileBytes)
		}
		var env embeddedSnapshotEnvelope
		if uErr := json.Unmarshal(rawSnap, &env); uErr != nil {
			return fmt.Errorf("corrupt embedded snapshot envelope: %w", uErr)
		}
		if len(env.Payload) == 0 || bytes.Equal(bytes.TrimSpace(env.Payload), []byte("null")) || crc32.ChecksumIEEE(env.Payload) != env.CRC32 {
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
			for k, rt := range payload.Routes {
				if rt.Version <= 0 {
					rt.Version = 1
					payload.Routes[k] = rt
				}
			}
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
		if payload.VCR != nil {
			s.vcr = payload.VCR
		}
		if payload.Approvals != nil {
			s.approvals = payload.Approvals
		}
		if payload.Outbox != nil {
			s.outbox = payload.Outbox
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}

	for _, list := range s.attestations {
		for _, a := range list {
			if a.ID != "" {
				s.seenAtt[a.ID] = true
			}
		}
	}

	if entries, rErr := os.ReadDir(s.cfg.DataDir); rErr == nil {
		for _, de := range entries {
			if strings.HasPrefix(de.Name(), "snapshot.") && strings.HasSuffix(de.Name(), ".tmp") {
				_ = os.Remove(filepath.Join(s.cfg.DataDir, de.Name()))
			}
		}
	}

	f, err := os.Open(s.deltaPath)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}

	var deltaSize int64
	var endsWithNewline bool
	if info, statErr := f.Stat(); statErr != nil {
		_ = f.Close()
		return statErr
	} else if info.Size() > 0 {
		deltaSize = info.Size()
		var last [1]byte
		if _, readAtErr := f.ReadAt(last[:], deltaSize-1); readAtErr != nil {
			_ = f.Close()
			return readAtErr
		}
		endsWithNewline = last[0] == '\n'
	}

	r := bufio.NewReaderSize(f, 64*1024)
	lineNo := 0
	var offset int64
	var validOffset int64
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
			frame, parseErr := decodeDeltaFrame(trimmed)
			if parseErr != nil {
				if isEOF {
					needTruncate = true
					break
				}
				onlyWS, wsErr := isOnlyWhitespaceRemaining(r)
				if wsErr == nil && onlyWS {
					// 仅当末尾残帧位于文件尾部时容忍断电截断并在恢复后裁除尾部残字节
					needTruncate = true
					break
				}
				_ = f.Close()
				return fmt.Errorf("corrupt embedded delta frame at line %d: %w", lineNo, parseErr)
			}
			if frame.Seq == 0 {
				_ = f.Close()
				return fmt.Errorf("invalid embedded delta frame seq=0 at line %d", lineNo)
			}
			if frame.Seq > checkpointSeq {
				if frame.Seq <= s.seq {
					_ = f.Close()
					return fmt.Errorf("non-monotonic embedded delta seq at line %d: got %d <= %d", lineNo, frame.Seq, s.seq)
				}
				s.seq = frame.Seq
				for _, e := range frame.Batch {
					s.applyEntryLocked(e)
				}
				s.opsSinceComp++
			} else if s.seq > checkpointSeq {
				_ = f.Close()
				return fmt.Errorf("out-of-order embedded delta seq at line %d: got %d <= checkpoint %d after seq %d", lineNo, frame.Seq, checkpointSeq, s.seq)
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
		if truncErr := os.Truncate(s.deltaPath, validOffset); truncErr != nil {
			return fmt.Errorf("truncate torn embedded delta tail: %w", truncErr)
		}
		endsWithNewline = validOffset == 0 || lastValidEndedWithNewline
		deltaSize = validOffset
	}

	// 若断电导致 delta.wal 末行无换行符，先关闭只读句柄后再安全补齐换行并落盘，避免下一次追加粘连
	if deltaSize > 0 && !endsWithNewline {
		wf, openErr := os.OpenFile(s.deltaPath, os.O_APPEND|os.O_WRONLY, 0o600)
		if openErr != nil {
			return fmt.Errorf("repair embedded delta newline: %w", openErr)
		}
		_, wErr := wf.Write([]byte{'\n'})
		var syncErr error
		if wErr == nil && !s.cfg.DisableFsync {
			syncErr = wf.Sync()
		}
		cErr := wf.Close()
		if wErr != nil {
			return wErr
		}
		if syncErr != nil {
			return syncErr
		}
		if cErr != nil {
			return cErr
		}
		if !s.cfg.DisableFsync {
			if dirErr := syncDir(s.cfg.DataDir); dirErr != nil {
				return dirErr
			}
		}
	} else if needTruncate && !s.cfg.DisableFsync {
		wf, openErr := os.OpenFile(s.deltaPath, os.O_RDWR, 0o600)
		if openErr != nil {
			return openErr
		}
		syncErr := wf.Sync()
		cErr := wf.Close()
		if syncErr != nil {
			return syncErr
		}
		if cErr != nil {
			return cErr
		}
		if dirErr := syncDir(s.cfg.DataDir); dirErr != nil {
			return dirErr
		}
	}
	return nil
}

func decodeDeltaFrame(line []byte) (embeddedDeltaPayload, error) {
	var frame embeddedDeltaFrame
	if err := json.Unmarshal(line, &frame); err != nil {
		return embeddedDeltaPayload{}, err
	}
	if len(frame.Payload) == 0 || bytes.Equal(bytes.TrimSpace(frame.Payload), []byte("null")) {
		return embeddedDeltaPayload{}, errors.New("empty delta frame payload")
	}
	if crc32.ChecksumIEEE(frame.Payload) != frame.CRC32 {
		return embeddedDeltaPayload{}, errors.New("crc32 checksum mismatch")
	}
	var payload embeddedDeltaPayload
	if err := json.Unmarshal(frame.Payload, &payload); err != nil {
		return embeddedDeltaPayload{}, err
	}
	return payload, nil
}

func (s *EmbeddedStore) applyEntryLocked(e walEntry) {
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
				if s.seenAtt[att.ID] {
					return
				}
				s.seenAtt[att.ID] = true
			}
			s.attestations[att.ContentHash] = append(s.attestations[att.ContentHash], cloneAttestation(att))
		}
	case "route":
		var rt v1.AliasRoute
		if json.Unmarshal(e.Data, &rt) == nil && rt.AliasURI != "" {
			if rt.Version <= 0 {
				rt.Version = 1
			}
			s.routes[rt.AliasURI] = rt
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

func (s *EmbeddedStore) commitDeltaLocked(records ...walRecord) error {
	if s.closed {
		return errors.New("embedded store is closed")
	}
	if s.tainted {
		return errors.New("embedded store is tainted after durability failure; restart required for recovery")
	}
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
	nextSeq := s.seq + 1
	payload := embeddedDeltaPayload{
		Seq:   nextSeq,
		Batch: entries,
	}
	payloadRaw, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	frame := embeddedDeltaFrame{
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

	// 原子 O_CREATE|O_EXCL 判定是否首次创建，消除 Stat + OpenFile TOCTOU
	created := false
	f, err := os.OpenFile(s.deltaPath, os.O_CREATE|os.O_EXCL|os.O_APPEND|os.O_RDWR, 0o600)
	if err == nil {
		created = true
	} else if errors.Is(err, os.ErrExist) {
		f, err = os.OpenFile(s.deltaPath, os.O_APPEND|os.O_RDWR, 0o600)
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
		return fmt.Errorf("embedded delta path is not a regular file: %s", s.deltaPath)
	}
	origSize := info.Size()

	// 仅在序列化、尺寸校验、OpenFile 与 Stat 全部成功且即将 Write 前推进 s.seq，
	// 确保写失败后绝不复用 seq，且非 I/O 错误不浪费 seq。
	s.seq = nextSeq
	rollback := func(cause error) error {
		var cErr, tErr, syncErr error
		if runtime.GOOS == "windows" {
			// Windows rejects Truncate on O_APPEND handles; close first, then truncate & reopen-sync.
			cErr = f.Close()
			tErr = os.Truncate(s.deltaPath, origSize)
			if tErr == nil && !s.cfg.DisableFsync {
				if sf, oErr := os.OpenFile(s.deltaPath, os.O_RDWR, 0o600); oErr == nil {
					syncErr = sf.Sync()
					if scErr := sf.Close(); syncErr == nil {
						syncErr = scErr
					}
				} else {
					syncErr = oErr
				}
			}
		} else {
			tErr = f.Truncate(origSize)
			if tErr == nil && !s.cfg.DisableFsync {
				syncErr = f.Sync()
			}
			cErr = f.Close()
		}
		if cErr != nil || tErr != nil || syncErr != nil {
			s.tainted = true
		}
		return errors.Join(cause, tErr, syncErr, cErr)
	}
	writeFn := s.writeWALHook
	if writeFn == nil {
		writeFn = func(wf *os.File, data []byte) (int, error) { return wf.Write(data) }
	}
	if n, wErr := writeFn(f, line); wErr != nil || n != len(line) {
		if wErr == nil {
			wErr = errors.New("short write appending embedded delta frame")
		}
		return rollback(wErr)
	}
	if !s.cfg.DisableFsync {
		if syncErr := f.Sync(); syncErr != nil {
			return rollback(syncErr)
		}
	}
	if cErr := f.Close(); cErr != nil {
		// 帧已 Write+Sync 落盘，但 Close 失败；置 tainted 拒绝后续写入与 Compact 抹除
		s.tainted = true
		return fmt.Errorf("embedded delta close after sync (store tainted): %w", cErr)
	}
	if created && !s.cfg.DisableFsync {
		if dirErr := syncDir(s.cfg.DataDir); dirErr != nil {
			s.tainted = true
			return fmt.Errorf("embedded delta dir sync after commit (store tainted): %w", dirErr)
		}
	}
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
	if s.closed {
		return errors.New("embedded store is closed")
	}
	if s.tainted {
		return errors.New("embedded store is tainted after durability failure; restart required for recovery")
	}
	payload := embeddedSnapshotPayload{
		CheckpointSeq: s.seq,
		Artifacts:     s.artifacts,
		Attestations:  s.attestations,
		Routes:        s.routes,
		Snapshots:     s.snapshots,
		Runs:          s.runs,
		Skills:        s.skills,
		VCR:           s.vcr,
		Approvals:     s.approvals,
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
	if len(envBytes) > maxSnapshotFileBytes {
		return fmt.Errorf("embedded snapshot exceeds size limit (%d > %d bytes); refusing to compact", len(envBytes), maxSnapshotFileBytes)
	}

	tmpFile, err := os.CreateTemp(s.cfg.DataDir, "snapshot.*.tmp")
	if err != nil {
		return err
	}
	tmpPath := tmpFile.Name()
	writeSnapFn := s.writeSnapshotHook
	if writeSnapFn == nil {
		writeSnapFn = func(wf *os.File, data []byte) (int, error) { return wf.Write(data) }
	}
	if n, wErr := writeSnapFn(tmpFile, envBytes); wErr != nil || n != len(envBytes) {
		if wErr == nil {
			wErr = errors.New("short write creating embedded snapshot")
		}
		_ = tmpFile.Close()
		_ = os.Remove(tmpPath)
		return wErr
	}
	if !s.cfg.DisableFsync {
		if syncErr := tmpFile.Sync(); syncErr != nil {
			_ = tmpFile.Close()
			_ = os.Remove(tmpPath)
			return syncErr
		}
	}
	if cErr := tmpFile.Close(); cErr != nil {
		_ = os.Remove(tmpPath)
		return cErr
	}
	if err := os.Rename(tmpPath, s.snapshotPath); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	// POSIX 崩溃安全关键步骤：必须先 fsync 父目录使新 snapshot rename 持久化，再截断 delta.wal
	if !s.cfg.DisableFsync {
		if dirErr := syncDir(s.cfg.DataDir); dirErr != nil {
			return dirErr
		}
	}

	df, err := os.OpenFile(s.deltaPath, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	if !s.cfg.DisableFsync {
		if syncErr := df.Sync(); syncErr != nil {
			_ = df.Close()
			return syncErr
		}
	}
	if cErr := df.Close(); cErr != nil {
		return cErr
	}
	if !s.cfg.DisableFsync {
		if dirErr := syncDir(s.cfg.DataDir); dirErr != nil {
			return dirErr
		}
	}
	s.opsSinceComp = 0
	return nil
}

func (s *EmbeddedStore) maybeAutoCompactLocked() {
	if s.cfg.AutoCompactOps > 0 && s.opsSinceComp >= s.cfg.AutoCompactOps {
		if err := s.compactLocked(); err != nil {
			slog.Warn("embedded store auto-compact failed", "error", err)
			// 重置计数以退避，避免磁盘故障时每次写入均重复失败刷盘
			s.opsSinceComp = 0
		}
	}
}

func (s *EmbeddedStore) PutArtifact(rec ArtifactRecord, outbox *cloudevents.Event) error {
	return s.PutArtifactWithOutboxClaim(rec, outbox, "", 0)
}

func (s *EmbeddedStore) PutArtifactWithOutboxClaim(rec ArtifactRecord, outbox *cloudevents.Event, ownerToken string, ttl time.Duration) error {
	if strings.TrimSpace(rec.Artifact.ContentHash) == "" {
		return errors.New("artifact content_hash is required")
	}
	if outbox != nil && strings.TrimSpace(outbox.ID) == "" {
		return errors.New("outbox event id is required")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, exists := s.artifacts[rec.Artifact.ContentHash]; exists {
		return fmt.Errorf("%w: artifact %s", ErrArtifactAlreadyExists, rec.Artifact.ContentHash)
	}
	if outbox != nil {
		if _, exists := s.outbox[outbox.ID]; exists {
			return fmt.Errorf("outbox event %s already exists", outbox.ID)
		}
	}
	now := s.nowUTCLocked()
	stored := cloneArtifactRecord(rec)
	if stored.Artifact.CreatedAt.IsZero() {
		stored.Artifact.CreatedAt = now
	}
	stored.UpdatedAt = now
	batch := []walRecord{{kind: "artifact", payload: stored}}
	var ob *OutboxRecord
	if outbox != nil {
		recOb := cloneOutboxRecord(OutboxRecord{
			Event:     *outbox,
			Status:    OutboxStatusPending,
			CreatedAt: now,
			UpdatedAt: now,
		})
		ob = &recOb
		batch = append(batch, walRecord{kind: "outbox", payload: recOb})
	}
	if err := s.commitDeltaLocked(batch...); err != nil {
		return err
	}
	s.artifacts[stored.Artifact.ContentHash] = stored
	if ob != nil {
		s.outbox[ob.Event.ID] = *ob
		if tok := strings.TrimSpace(ownerToken); tok != "" && ttl > 0 {
			s.outboxLeases[ob.Event.ID] = outboxLease{owner: tok, until: now.Add(ttl)}
		}
	}
	s.maybeAutoCompactLocked()
	return nil
}

func (s *EmbeddedStore) GetArtifact(contentHash string) (ArtifactRecord, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	rec, ok := s.artifacts[contentHash]
	if !ok {
		return ArtifactRecord{}, false
	}
	return cloneArtifactRecord(rec), true
}

func (s *EmbeddedStore) ListArtifacts() []ArtifactRecord {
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

func (s *EmbeddedStore) UpdateArtifactState(contentHash string, to model.ArtifactState, att *v1.Attestation, outbox *cloudevents.Event) (ArtifactRecord, error) {
	return s.UpdateArtifactStateWithOutboxClaim(contentHash, to, att, outbox, "", 0)
}

func (s *EmbeddedStore) UpdateArtifactStateWithOutboxClaim(contentHash string, to model.ArtifactState, att *v1.Attestation, outbox *cloudevents.Event, ownerToken string, ttl time.Duration) (ArtifactRecord, error) {
	if outbox != nil && strings.TrimSpace(outbox.ID) == "" {
		return ArtifactRecord{}, errors.New("outbox event id is required")
	}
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
	var attCopy *v1.Attestation
	if att != nil {
		c := cloneAttestation(*att)
		if strings.TrimSpace(c.ID) == "" {
			return ArtifactRecord{}, errors.New("attestation id is required")
		}
		if s.seenAtt[c.ID] {
			return ArtifactRecord{}, fmt.Errorf("attestation id %s already exists", c.ID)
		}
		if strings.TrimSpace(c.ContentHash) == "" {
			c.ContentHash = contentHash
		} else if c.ContentHash != contentHash {
			return ArtifactRecord{}, fmt.Errorf("attestation foreign key mismatch: %s != %s", c.ContentHash, contentHash)
		}
		if c.IssuedAt.IsZero() {
			c.IssuedAt = now
		}
		attCopy = &c
	}
	if outbox != nil {
		if _, exists := s.outbox[outbox.ID]; exists {
			return ArtifactRecord{}, fmt.Errorf("outbox event %s already exists", outbox.ID)
		}
	}

	updated := cloneArtifactRecord(rec)
	updated.State = to
	updated.UpdatedAt = now
	batch := []walRecord{{kind: "artifact", payload: updated}}
	if attCopy != nil {
		batch = append(batch, walRecord{kind: "attestation", payload: *attCopy})
	}
	var ob *OutboxRecord
	if outbox != nil {
		recOb := cloneOutboxRecord(OutboxRecord{
			Event:     *outbox,
			Status:    OutboxStatusPending,
			CreatedAt: now,
			UpdatedAt: now,
		})
		ob = &recOb
		batch = append(batch, walRecord{kind: "outbox", payload: recOb})
	}
	if err := s.commitDeltaLocked(batch...); err != nil {
		return ArtifactRecord{}, err
	}
	s.artifacts[contentHash] = updated
	if attCopy != nil {
		s.seenAtt[attCopy.ID] = true
		s.attestations[contentHash] = append(s.attestations[contentHash], *attCopy)
	}
	if ob != nil {
		s.outbox[ob.Event.ID] = *ob
		if tok := strings.TrimSpace(ownerToken); tok != "" && ttl > 0 {
			s.outboxLeases[ob.Event.ID] = outboxLease{owner: tok, until: now.Add(ttl)}
		}
	}
	s.maybeAutoCompactLocked()
	return cloneArtifactRecord(updated), nil
}

func (s *EmbeddedStore) ListAttestations(contentHash string) []v1.Attestation {
	s.mu.RLock()
	defer s.mu.RUnlock()
	list := s.attestations[contentHash]
	cp := make([]v1.Attestation, len(list))
	for i, a := range list {
		cp[i] = cloneAttestation(a)
	}
	return cp
}

func (s *EmbeddedStore) PutRoute(route v1.AliasRoute) error {
	if strings.TrimSpace(route.AliasURI) == "" {
		return errors.New("route alias_uri is required")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if cur, exists := s.routes[route.AliasURI]; exists {
		route.Version = cur.Version + 1
	} else if route.Version <= 0 {
		route.Version = 1
	}
	route.UpdatedAt = s.nowUTCLocked()
	if err := s.commitDeltaLocked(walRecord{kind: "route", payload: route}); err != nil {
		return err
	}
	s.routes[route.AliasURI] = route
	s.maybeAutoCompactLocked()
	return nil
}

func (s *EmbeddedStore) PutRouteCAS(expectedVersion int64, route v1.AliasRoute, outbox *cloudevents.Event, ownerToken string, ttl time.Duration) (v1.AliasRoute, error) {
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
	if err := s.commitDeltaLocked(batch...); err != nil {
		return v1.AliasRoute{}, err
	}
	s.routes[cp.AliasURI] = cp
	if ob != nil {
		s.outbox[ob.Event.ID] = *ob
		if tok := strings.TrimSpace(ownerToken); tok != "" && ttl > 0 {
			s.outboxLeases[ob.Event.ID] = outboxLease{owner: tok, until: now.Add(ttl)}
		}
	}
	s.maybeAutoCompactLocked()
	return cp, nil
}

func (s *EmbeddedStore) DeleteRouteWithOutbox(aliasURI string, outbox *cloudevents.Event, ownerToken string, ttl time.Duration) error {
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
	if err := s.commitDeltaLocked(batch...); err != nil {
		return err
	}
	delete(s.routes, aliasURI)
	if ob != nil {
		s.outbox[ob.Event.ID] = *ob
		if tok := strings.TrimSpace(ownerToken); tok != "" && ttl > 0 {
			s.outboxLeases[ob.Event.ID] = outboxLease{owner: tok, until: now.Add(ttl)}
		}
	}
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
	cp := cloneSnapshot(snap)
	if err := s.commitDeltaLocked(walRecord{kind: "snapshot", payload: cp}); err != nil {
		return err
	}
	s.snapshots[cp.IncidentID] = cp
	s.maybeAutoCompactLocked()
	return nil
}

func (s *EmbeddedStore) GetSnapshot(incidentID string) (v1.ForensicSnapshot, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	snap, ok := s.snapshots[incidentID]
	if !ok {
		return v1.ForensicSnapshot{}, false
	}
	return cloneSnapshot(snap), true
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
	if !found {
		return v1.ForensicSnapshot{}, false
	}
	return cloneSnapshot(latest), true
}

func (s *EmbeddedStore) ListSnapshots() []v1.ForensicSnapshot {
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

func (s *EmbeddedStore) PutEvolutionRun(run v1.EvolutionRun) error {
	if strings.TrimSpace(run.RunID) == "" || strings.TrimSpace(run.ToolName) == "" || strings.TrimSpace(run.ParentHash) == "" {
		return errors.New("evolution run requires run_id, tool_name, and parent_hash")
	}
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
	if err := s.commitDeltaLocked(walRecord{kind: "run", payload: cp}); err != nil {
		return err
	}
	s.runs[cp.RunID] = cp
	s.maybeAutoCompactLocked()
	return nil
}

func (s *EmbeddedStore) PutEvolutionRunCAS(expectedVersion int64, run v1.EvolutionRun) (v1.EvolutionRun, error) {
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
	if err := s.commitDeltaLocked(walRecord{kind: "run", payload: cp}); err != nil {
		return v1.EvolutionRun{}, err
	}
	s.runs[cp.RunID] = cp
	s.maybeAutoCompactLocked()
	return cloneEvolutionRun(cp), nil
}

func (s *EmbeddedStore) GetEvolutionRun(runID string) (v1.EvolutionRun, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	r, ok := s.runs[runID]
	if !ok {
		return v1.EvolutionRun{}, false
	}
	return cloneEvolutionRun(r), true
}

func (s *EmbeddedStore) ListEvolutionRuns() []v1.EvolutionRun {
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

func (s *EmbeddedStore) TryClaimOutbox(eventID string, ttl time.Duration) bool {
	return s.TryClaimOutboxOwned(eventID, "__legacy__", ttl)
}

func (s *EmbeddedStore) TryClaimOutboxOwned(eventID, ownerToken string, ttl time.Duration) bool {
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

func (s *EmbeddedStore) ReleaseOutboxClaim(eventID string) {
	if eventID == "" {
		return
	}
	s.mu.Lock()
	delete(s.outboxLeases, eventID)
	s.mu.Unlock()
}

func (s *EmbeddedStore) ReleaseOutboxClaimOwned(eventID, ownerToken string) {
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
	now := s.nowUTCLocked()
	if !now.After(rec.UpdatedAt) {
		now = rec.UpdatedAt.Add(time.Nanosecond)
	}
	cp := cloneOutboxRecord(rec)
	cp.Status = OutboxStatusDispatched
	cp.LastError = ""
	cp.NextAttemptAt = nil
	cp.UpdatedAt = now
	cp.DispatchedAt = &now
	if err := s.commitDeltaLocked(walRecord{kind: "outbox", payload: cp}); err != nil {
		return err
	}
	s.outbox[eventID] = cp
	delete(s.outboxLeases, eventID)
	s.maybeAutoCompactLocked()
	return nil
}

func (s *EmbeddedStore) RecordOutboxFailure(eventID, lastErr string, nextAttempt time.Time, maxRetries int) (OutboxRecord, error) {
	return s.RecordOutboxFailureOwned(eventID, "", lastErr, nextAttempt, maxRetries)
}

func (s *EmbeddedStore) RecordOutboxFailureOwned(eventID, ownerToken, lastErr string, nextAttempt time.Time, maxRetries int) (OutboxRecord, error) {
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
	if !now.After(rec.UpdatedAt) {
		now = rec.UpdatedAt.Add(time.Nanosecond)
	}
	cp := cloneOutboxRecord(rec)
	cp.RetryCount++
	cp.LastError = lastErr
	cp.UpdatedAt = now
	if maxRetries > 0 && cp.RetryCount >= maxRetries {
		cp.Status = OutboxStatusDeadLetter
		cp.NextAttemptAt = nil
	} else {
		cp.Status = OutboxStatusPending
		t := nextAttempt.UTC()
		cp.NextAttemptAt = &t
	}
	if err := s.commitDeltaLocked(walRecord{kind: "outbox", payload: cp}); err != nil {
		return OutboxRecord{}, err
	}
	s.outbox[eventID] = cp
	delete(s.outboxLeases, eventID)
	s.maybeAutoCompactLocked()
	return cloneOutboxRecord(cp), nil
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
	if err := s.commitDeltaLocked(walRecord{kind: "outbox", payload: cp}); err != nil {
		return OutboxRecord{}, err
	}
	s.outbox[eventID] = cp
	delete(s.outboxLeases, eventID)
	s.maybeAutoCompactLocked()
	return cloneOutboxRecord(cp), nil
}

func (s *EmbeddedStore) PutVCRCassette(c v1.VCRCassette) error {
	if strings.TrimSpace(c.Key) == "" {
		return errors.New("vcr cassette key is required")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	cp := cloneVCRCassette(c)
	if cp.RecordedAt.IsZero() {
		cp.RecordedAt = s.nowUTCLocked()
	}
	if err := s.commitDeltaLocked(walRecord{kind: "vcr_put", payload: cp}); err != nil {
		return err
	}
	s.vcr[cp.Key] = cp
	s.maybeAutoCompactLocked()
	return nil
}

func (s *EmbeddedStore) GetVCRCassette(key string) (v1.VCRCassette, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	c, ok := s.vcr[key]
	if !ok {
		return v1.VCRCassette{}, false
	}
	return cloneVCRCassette(c), true
}

func (s *EmbeddedStore) ListVCRCassettes() []v1.VCRCassette {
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

func (s *EmbeddedStore) DeleteVCRCassette(key string) error {
	if strings.TrimSpace(key) == "" {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.commitDeltaLocked(walRecord{kind: "vcr_delete", payload: key}); err != nil {
		return err
	}
	delete(s.vcr, key)
	s.maybeAutoCompactLocked()
	return nil
}

func (s *EmbeddedStore) PutApproval(req v1.ApprovalRequest) error {
	if strings.TrimSpace(req.ID) == "" {
		return errors.New("approval id is required")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	cp := cloneApprovalRequest(req)
	if cp.CreatedAt.IsZero() {
		cp.CreatedAt = s.nowUTCLocked()
	}
	if err := s.commitDeltaLocked(walRecord{kind: "approval", payload: cp}); err != nil {
		return err
	}
	s.approvals[cp.ID] = cp
	s.maybeAutoCompactLocked()
	return nil
}

func (s *EmbeddedStore) GetApproval(id string) (v1.ApprovalRequest, bool) {
	ap, ok, _ := s.GetApprovalErr(id)
	return ap, ok
}

func (s *EmbeddedStore) GetApprovalErr(id string) (v1.ApprovalRequest, bool, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	ap, ok := s.approvals[id]
	if !ok {
		return v1.ApprovalRequest{}, false, nil
	}
	return cloneApprovalRequest(ap), true, nil
}

func (s *EmbeddedStore) ListApprovals() []v1.ApprovalRequest {
	out, _ := s.ListApprovalsErr()
	return out
}

func (s *EmbeddedStore) ListApprovalsErr() ([]v1.ApprovalRequest, error) {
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

func (s *EmbeddedStore) UpdateApprovalCAS(expectedStatus string, updated v1.ApprovalRequest) error {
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
	if err := s.commitDeltaLocked(walRecord{kind: "approval", payload: cp}); err != nil {
		return err
	}
	s.approvals[cp.ID] = cp
	s.maybeAutoCompactLocked()
	return nil
}

func (s *EmbeddedStore) RecordAttestation(contentHash string, expectedState model.ArtifactState, att v1.Attestation) error {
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
	if s.seenAtt[att.ID] {
		return fmt.Errorf("attestation %s already exists", att.ID)
	}
	cp := cloneAttestation(att)
	cp.ContentHash = contentHash
	if cp.IssuedAt.IsZero() {
		cp.IssuedAt = s.nowUTCLocked()
	}
	if err := s.commitDeltaLocked(walRecord{kind: "attestation", payload: cp}); err != nil {
		return err
	}
	s.seenAtt[cp.ID] = true
	s.attestations[contentHash] = append(s.attestations[contentHash], cp)
	s.maybeAutoCompactLocked()
	return nil
}

func (s *EmbeddedStore) DeleteArtifact(contentHash string) error {
	if strings.TrimSpace(contentHash) == "" {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.commitDeltaLocked(walRecord{kind: "artifact_delete", payload: contentHash}); err != nil {
		return err
	}
	delete(s.artifacts, contentHash)
	delete(s.attestations, contentHash)
	s.maybeAutoCompactLocked()
	return nil
}

func (s *EmbeddedStore) DeleteRoute(aliasURI string) error {
	if strings.TrimSpace(aliasURI) == "" {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.commitDeltaLocked(walRecord{kind: "route_delete", payload: aliasURI}); err != nil {
		return err
	}
	delete(s.routes, aliasURI)
	s.maybeAutoCompactLocked()
	return nil
}

func (s *EmbeddedStore) DeleteSkill(name string) error {
	if strings.TrimSpace(name) == "" {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.commitDeltaLocked(walRecord{kind: "skill_delete", payload: name}); err != nil {
		return err
	}
	delete(s.skills, name)
	s.maybeAutoCompactLocked()
	return nil
}

func (s *EmbeddedStore) DeleteSnapshot(incidentID string) error {
	if strings.TrimSpace(incidentID) == "" {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.commitDeltaLocked(walRecord{kind: "snapshot_delete", payload: incidentID}); err != nil {
		return err
	}
	delete(s.snapshots, incidentID)
	s.maybeAutoCompactLocked()
	return nil
}

func (s *EmbeddedStore) DeleteEvolutionRun(runID string) error {
	if strings.TrimSpace(runID) == "" {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.commitDeltaLocked(walRecord{kind: "run_delete", payload: runID}); err != nil {
		return err
	}
	delete(s.runs, runID)
	s.maybeAutoCompactLocked()
	return nil
}

func (s *EmbeddedStore) DeleteApproval(id string) error {
	if strings.TrimSpace(id) == "" {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.commitDeltaLocked(walRecord{kind: "approval_delete", payload: id}); err != nil {
		return err
	}
	delete(s.approvals, id)
	s.maybeAutoCompactLocked()
	return nil
}

func (s *EmbeddedStore) DeleteOutbox(eventID string) error {
	if strings.TrimSpace(eventID) == "" {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.commitDeltaLocked(walRecord{kind: "outbox_delete", payload: eventID}); err != nil {
		return err
	}
	delete(s.outbox, eventID)
	delete(s.outboxLeases, eventID)
	s.maybeAutoCompactLocked()
	return nil
}
