package store

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/evoregistry/evoregistry/internal/model"
	v1 "github.com/evoregistry/evoregistry/pkg/api/v1"
	"github.com/evoregistry/evoregistry/pkg/cloudevents"
)

func TestEmbeddedStoreRelationalConstraintsCRC32CompactAndRecovery(t *testing.T) {
	dataDir := filepath.Join(t.TempDir(), "embedded")
	st1, err := NewEmbeddedStore(EmbeddedConfig{
		DataDir:        dataDir,
		AutoCompactOps: 100,
		DisableFsync:   true,
	})
	if err != nil {
		t.Fatalf("NewEmbeddedStore failed: %v", err)
	}

	evt1 := cloudevents.NewEvent(cloudevents.EventArtifactDraftCreated, "test", "sha256:emb-v1", map[string]any{"k": 1})
	artRec := ArtifactRecord{
		Artifact: v1.ToolArtifact{
			ContentHash:     "sha256:emb-v1",
			Name:            "tool:emb_demo",
			ActorRole:       v1.ActorHuman,
			SideEffectLevel: v1.SideEffectReadOnly,
			CreatedAt:       time.Now().UTC(),
			Payload:         v1.ToolPayload{Entrypoint: "main:execute", SourceCode: "def execute(p): return {}"},
		},
		State: model.ArtifactPendingAudit,
	}
	if err := st1.PutArtifact(artRec, &evt1); err != nil {
		t.Fatalf("PutArtifact failed: %v", err)
	}
	// 不可变主键唯一约束
	if err := st1.PutArtifact(artRec, nil); err == nil {
		t.Fatal("expected duplicate PutArtifact to fail")
	}

	// 外键约束：attestation.ContentHash 与目标制品不一致必须拒绝
	badAtt := &v1.Attestation{
		ID:          "att-bad",
		ContentHash: "sha256:other",
		Stage:       "security_gateway",
		Verdict:     "passed",
		Summary:     "bad",
		IssuedBy:    "test",
		IssuedAt:    time.Now().UTC(),
	}
	if _, err := st1.UpdateArtifactState("sha256:emb-v1", model.ArtifactTesting, badAtt, nil); err == nil {
		t.Fatal("expected foreign key mismatch error on attestation")
	}

	goodAtt := &v1.Attestation{
		ID:          "att-ok",
		ContentHash: "sha256:emb-v1",
		Stage:       "security_gateway",
		Verdict:     "passed",
		Summary:     "ok",
		IssuedBy:    "test",
		IssuedAt:    time.Now().UTC(),
	}
	if _, err := st1.UpdateArtifactState("sha256:emb-v1", model.ArtifactTesting, goodAtt, nil); err != nil {
		t.Fatalf("UpdateArtifactState failed: %v", err)
	}
	if err := st1.MarkOutboxDispatched(evt1.ID); err != nil {
		t.Fatal(err)
	}
	if err := st1.PutRoute(v1.AliasRoute{AliasURI: "tool:emb_demo@stable", ToolName: "tool:emb_demo", PrimaryHash: "sha256:emb-v1", Mode: string(model.RouteModeDirect)}); err != nil {
		t.Fatal(err)
	}
	if err := st1.PutSnapshot(v1.ForensicSnapshot{IncidentID: "inc-emb-1", ToolName: "tool:emb_demo", FailedHash: "sha256:emb-v1", ErrorSignature: "sig", CapturedAt: time.Now().UTC()}); err != nil {
		t.Fatal(err)
	}
	if err := st1.PutEvolutionRun(v1.EvolutionRun{RunID: "run-emb-1", LockKey: "k", ToolName: "tool:emb_demo", ParentHash: "sha256:emb-v1", SnapshotID: "inc-emb-1", State: string(model.RunOpen), CreatedAt: time.Now().UTC()}); err != nil {
		t.Fatal(err)
	}
	if err := st1.PutSkill(v1.SkillSpec{Name: "skill:emb", ContentHash: "sha256:sk-1", Nodes: []v1.SkillNode{{ID: "n1", ToolRef: "tool:emb_demo@stable"}}}); err != nil {
		t.Fatal(err)
	}

	// 触发 Compact() 原子检查点压缩，验证 delta.wal 被截断清空且 snapshot.json 存在
	if err := st1.Compact(); err != nil {
		t.Fatalf("Compact failed: %v", err)
	}
	deltaInfo, err := os.Stat(filepath.Join(dataDir, embeddedDeltaFile))
	if err != nil || deltaInfo.Size() != 0 {
		t.Fatalf("expected truncated delta.wal after Compact, err=%v size=%v", err, deltaInfo)
	}

	// 压缩后再增量写入一条新状态，并人为追加 CRC32 损坏的末尾残帧（无换行符）
	if _, err := st1.UpdateArtifactState("sha256:emb-v1", model.ArtifactActive, nil, nil); err != nil {
		t.Fatal(err)
	}
	f, err := os.OpenFile(filepath.Join(dataDir, embeddedDeltaFile), os.O_APPEND|os.O_WRONLY, 0o644)
	if err != nil {
		t.Fatal(err)
	}
	// 末尾无换行的断电残帧应被安全忽略并补齐换行
	_, _ = f.WriteString(`{"crc32":999,"payload":{"seq":1000`)
	_ = f.Close()
	if err := st1.Close(); err != nil {
		t.Fatal(err)
	}

	// 重启恢复：从 snapshot.json + delta.wal 完整还原全部 7 张表并自动修复末尾换行
	st2, err := NewEmbeddedStore(EmbeddedConfig{DataDir: dataDir, DisableFsync: true})
	if err != nil {
		t.Fatalf("recover EmbeddedStore failed: %v", err)
	}
	if rec, ok := st2.GetArtifact("sha256:emb-v1"); !ok || rec.State != model.ArtifactActive {
		t.Fatalf("expected active artifact after snapshot+delta recovery, got ok=%v rec=%+v", ok, rec)
	}
	if atts := st2.ListAttestations("sha256:emb-v1"); len(atts) != 1 || atts[0].ID != "att-ok" {
		t.Fatalf("expected 1 attestation restored, got %+v", atts)
	}
	if sk, ok := st2.GetSkill("skill:emb"); !ok || sk.ContentHash != "sha256:sk-1" {
		t.Fatalf("expected skill restored from snapshot, got ok=%v sk=%+v", ok, sk)
	}
	if ob, ok := st2.GetOutbox(evt1.ID); !ok || ob.Status != OutboxStatusDispatched {
		t.Fatalf("expected outbox restored as dispatched, got ok=%v ob=%+v", ok, ob)
	}

	// 验证换行修复后再次追加写入并二次重启仍完整恢复
	if err := st2.PutRoute(v1.AliasRoute{AliasURI: "tool:emb_post@stable", ToolName: "tool:emb_post", PrimaryHash: "sha256:emb-v1", Mode: string(model.RouteModeDirect)}); err != nil {
		t.Fatalf("post-recovery PutRoute failed: %v", err)
	}
	if err := st2.Close(); err != nil {
		t.Fatal(err)
	}
	st3, err := NewEmbeddedStore(EmbeddedConfig{DataDir: dataDir, DisableFsync: true})
	if err != nil {
		t.Fatalf("second recovery failed: %v", err)
	}
	defer st3.Close()
	if _, ok := st3.GetRoute("tool:emb_post@stable"); !ok {
		t.Fatal("expected post-recovery write to persist across second restart")
	}
}

func TestEmbeddedStoreConstraintsCorruptionAndDeepCopyRace(t *testing.T) {
	// 1. 0 字节 snapshot.json 必须明确报错（不能静默忽略丢数据）
	zeroDir := filepath.Join(t.TempDir(), "zero-snap")
	_ = os.MkdirAll(zeroDir, 0o755)
	if err := os.WriteFile(filepath.Join(zeroDir, embeddedSnapshotFile), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := NewEmbeddedStore(EmbeddedConfig{DataDir: zeroDir, DisableFsync: true}); err == nil {
		t.Fatal("expected error on 0-byte snapshot.json")
	}

	// 2. 中间帧损坏（包含篡改 Seq 导致 CRC32 失配）必须拒绝启动防止静默丢帧
	midDir := filepath.Join(t.TempDir(), "mid-corrupt")
	stMid, err := NewEmbeddedStore(EmbeddedConfig{DataDir: midDir, DisableFsync: true})
	if err != nil {
		t.Fatal(err)
	}
	if err := stMid.PutRoute(v1.AliasRoute{AliasURI: "tool:r1@stable", ToolName: "r1", PrimaryHash: "h1", Mode: string(model.RouteModeDirect)}); err != nil {
		t.Fatal(err)
	}
	deltaFile := filepath.Join(midDir, embeddedDeltaFile)
	rawDelta, err := os.ReadFile(deltaFile)
	if err != nil {
		t.Fatal(err)
	}
	// 在有效帧之后追加一个有效帧 + 把第一帧篡改为坏 CRC（使坏帧位于中间行）
	if err := stMid.PutRoute(v1.AliasRoute{AliasURI: "tool:r2@stable", ToolName: "r2", PrimaryHash: "h2", Mode: string(model.RouteModeDirect)}); err != nil {
		t.Fatal(err)
	}
	corrupted := `{"crc32":12345,"payload":{"seq":99,"batch":[]}}` + "\n" + string(rawDelta)
	if err := os.WriteFile(deltaFile, []byte(corrupted), 0o644); err != nil {
		t.Fatal(err)
	}
	_ = stMid.Close()
	if _, err := NewEmbeddedStore(EmbeddedConfig{DataDir: midDir, DisableFsync: true}); err == nil {
		t.Fatal("expected error when middle delta frame is corrupted")
	}

	// 3. 验证 att.ContentHash 空值自动回填、att.ID 唯一性、outbox.ID 唯一性、退避/死信重入、租约过期清理
	dataDir := filepath.Join(t.TempDir(), "constraints")
	st, err := NewEmbeddedStore(EmbeddedConfig{DataDir: dataDir, AutoCompactOps: 4, DisableFsync: true})
	if err != nil {
		t.Fatal(err)
	}
	evt := cloudevents.NewEvent(cloudevents.EventArtifactDraftCreated, "test", "sha256:c1", map[string]any{"nested": map[string]any{"k": "v"}})
	rec := ArtifactRecord{
		Artifact: v1.ToolArtifact{
			ContentHash:     "sha256:c1",
			Name:            "tool:c1",
			ActorRole:       v1.ActorHuman,
			SideEffectLevel: v1.SideEffectReadOnly,
			Contract:        v1.ContractSpec{InputSchema: map[string]any{"type": "object"}},
			Payload:         v1.ToolPayload{Entrypoint: "main:execute", SourceCode: "def execute(p): return {}"},
		},
		State: model.ArtifactPendingAudit,
	}
	if err := st.PutArtifact(rec, &evt); err != nil {
		t.Fatal(err)
	}
	// 重复 outbox ID 拒绝
	if err := st.PutArtifact(ArtifactRecord{
		Artifact: v1.ToolArtifact{ContentHash: "sha256:c2", Name: "tool:c2", ActorRole: v1.ActorHuman, SideEffectLevel: v1.SideEffectReadOnly, Payload: v1.ToolPayload{Entrypoint: "main:execute", SourceCode: "x"}},
		State:    model.ArtifactPendingAudit,
	}, &evt); err == nil {
		t.Fatal("expected duplicate outbox.ID error")
	}
	// att.ContentHash 为空应自动回填并在重启后可查
	emptyHashAtt := &v1.Attestation{
		ID:       "att-empty-hash",
		Stage:    "security_gateway",
		Verdict:  "passed",
		Summary:  "backfilled",
		Details:  map[string]any{"k": "v"},
		IssuedBy: "test",
	}
	if _, err := st.UpdateArtifactState("sha256:c1", model.ArtifactTesting, emptyHashAtt, nil); err != nil {
		t.Fatalf("expected empty att.ContentHash to backfill, got: %v", err)
	}
	// 重复 att.ID 必须拒绝
	if _, err := st.UpdateArtifactState("sha256:c1", model.ArtifactActive, &v1.Attestation{
		ID:       "att-empty-hash",
		Stage:    "sandbox_runner",
		Verdict:  "passed",
		Summary:  "dup",
		IssuedBy: "test",
	}, nil); err == nil {
		t.Fatal("expected duplicate attestation.ID error")
	}

	// Outbox 退避、死信、重入与租约过期清理
	now := time.Now().UTC()
	if _, err := st.RecordOutboxFailure(evt.ID, "err1", now.Add(time.Minute), 1); err != nil {
		t.Fatal(err)
	}
	if _, err := st.RequeueDeadLetter(evt.ID); err != nil {
		t.Fatal(err)
	}
	clk := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	st.SetClock(func() time.Time { return clk })
	if !st.TryClaimOutbox("expired-evt", time.Nanosecond) {
		t.Fatal("expected lease claim")
	}
	clk = clk.Add(5 * time.Millisecond)
	if !st.TryClaimOutbox(evt.ID, time.Second) {
		t.Fatal("expected live claim")
	}
	if pending := st.ListPendingOutbox(clk); len(pending) != 0 {
		t.Fatalf("expected leased event hidden from ListPendingOutbox, got %+v", pending)
	}
	st.SetClock(nil)
	st.ReleaseOutboxClaim(evt.ID)

	// 验证深拷贝隔离：修改返回值不影响 Store 内部状态且并发 Compact 无 -race
	got, _ := st.GetArtifact("sha256:c1")
	got.Artifact.Contract.InputSchema["type"] = "mutated"
	got2, _ := st.GetArtifact("sha256:c1")
	if got2.Artifact.Contract.InputSchema["type"] != "object" {
		t.Fatalf("expected GetArtifact deep copy isolation, got %v", got2.Artifact.Contract.InputSchema["type"])
	}

	_ = st.Close()
	stRestart, err := NewEmbeddedStore(EmbeddedConfig{DataDir: dataDir, DisableFsync: true})
	if err != nil {
		t.Fatal(err)
	}
	defer stRestart.Close()
	if atts := stRestart.ListAttestations("sha256:c1"); len(atts) != 1 || atts[0].ContentHash != "sha256:c1" {
		t.Fatalf("expected backfilled attestation restored after restart, got %+v", atts)
	}
}

func TestEmbeddedStoreAutoCompactAndConcurrentRace(t *testing.T) {
	dataDir := filepath.Join(t.TempDir(), "auto-compact")
	st, err := NewEmbeddedStore(EmbeddedConfig{
		DataDir:        dataDir,
		AutoCompactOps: 5,
		DisableFsync:   true,
	})
	if err != nil {
		t.Fatal(err)
	}

	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			h := fmt.Sprintf("sha256:conc-%d", idx)
			err := st.PutArtifact(ArtifactRecord{
				Artifact: v1.ToolArtifact{
					ContentHash:     h,
					Name:            fmt.Sprintf("tool:conc_%d", idx),
					ActorRole:       v1.ActorHuman,
					SideEffectLevel: v1.SideEffectReadOnly,
					CreatedAt:       time.Now().UTC(),
					Payload:         v1.ToolPayload{Entrypoint: "main:execute", SourceCode: "def execute(p): return {}"},
				},
				State: model.ArtifactPendingAudit,
			}, nil)
			if err != nil {
				t.Errorf("concurrent PutArtifact %d failed: %v", idx, err)
			}
			_ = st.ListArtifacts()
		}(i)
	}
	wg.Wait()

	_ = st.Close()
	stReload, err := NewEmbeddedStore(EmbeddedConfig{DataDir: dataDir, DisableFsync: true})
	if err != nil {
		t.Fatal(err)
	}
	defer stReload.Close()
	if arts := stReload.ListArtifacts(); len(arts) != 8 {
		t.Fatalf("expected 8 artifacts persisted across auto-compaction, got %d", len(arts))
	}
}

func TestEmbeddedStoreDeleteAndRecover(t *testing.T) {
	dataDir := t.TempDir()
	st, err := NewEmbeddedStore(EmbeddedConfig{DataDir: dataDir, DisableFsync: true})
	if err != nil {
		t.Fatal(err)
	}
	evt := cloudevents.NewEvent(cloudevents.EventArtifactDraftCreated, "test", "sha256:e1", nil)
	if err := st.PutArtifact(ArtifactRecord{
		Artifact: v1.ToolArtifact{ContentHash: "sha256:e1", Name: "tool:edel", CreatedAt: time.Now().UTC()},
		State:    model.ArtifactPendingAudit,
	}, &evt); err != nil {
		t.Fatal(err)
	}
	_ = st.PutRoute(v1.AliasRoute{AliasURI: "tool:edel@stable", ToolName: "tool:edel", PrimaryHash: "sha256:e1", Mode: "direct"})
	_ = st.PutSkill(v1.SkillSpec{Name: "skill:edel", ContentHash: "sha256:esk", Nodes: []v1.SkillNode{{ID: "n1", ToolRef: "tool:edel@stable"}}})
	_ = st.PutSnapshot(v1.ForensicSnapshot{IncidentID: "inc-edel", ToolName: "tool:edel", FailedHash: "sha256:e1"})
	_ = st.PutEvolutionRun(v1.EvolutionRun{RunID: "run-edel", ToolName: "tool:edel", SnapshotID: "inc-edel", State: "open"})
	_ = st.PutApproval(v1.ApprovalRequest{ID: "apr-edel", ToolName: "tool:edel", Status: "pending"})

	for _, fn := range []func() error{
		func() error { return st.DeleteArtifact("sha256:e1") },
		func() error { return st.DeleteRoute("tool:edel@stable") },
		func() error { return st.DeleteSkill("skill:edel") },
		func() error { return st.DeleteSnapshot("inc-edel") },
		func() error { return st.DeleteEvolutionRun("run-edel") },
		func() error { return st.DeleteApproval("apr-edel") },
		func() error { return st.DeleteOutbox(evt.ID) },
	} {
		if err := fn(); err != nil {
			t.Fatal(err)
		}
	}

	_ = st.Close()
	reloaded, err := NewEmbeddedStore(EmbeddedConfig{DataDir: dataDir, DisableFsync: true})
	if err != nil {
		t.Fatal(err)
	}
	defer reloaded.Close()
	if len(reloaded.ListArtifacts()) != 0 || len(reloaded.ListRoutes()) != 0 || len(reloaded.ListSkills()) != 0 ||
		len(reloaded.ListSnapshots()) != 0 || len(reloaded.ListEvolutionRuns()) != 0 || len(reloaded.ListApprovals()) != 0 ||
		len(reloaded.ListOutbox()) != 0 {
		t.Fatalf("expected all deleted records absent after embedded store recovery")
	}
}

func TestEmbeddedStoreLockNonMonotonicSeqAndDeadLetterMonotonicity(t *testing.T) {
	// 1. 排他文件锁：同一目录重复打开必须失败，Close() 后可重新打开
	lockDir := t.TempDir()
	st1, err := NewEmbeddedStore(EmbeddedConfig{DataDir: lockDir, DisableFsync: true})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := NewEmbeddedStore(EmbeddedConfig{DataDir: lockDir, DisableFsync: true}); err == nil {
		t.Fatal("expected second open on same DataDir to fail due to exclusive lock")
	}
	if err := st1.PutRoute(v1.AliasRoute{AliasURI: "tool:l1@stable", ToolName: "tool:l1", PrimaryHash: "h1", Mode: "direct"}); err != nil {
		t.Fatal(err)
	}
	if err := st1.Close(); err != nil {
		t.Fatal(err)
	}
	if err := st1.PutRoute(v1.AliasRoute{AliasURI: "tool:after@stable", ToolName: "tool:after", PrimaryHash: "h1", Mode: "direct"}); err == nil {
		t.Fatal("expected write after Close to fail")
	}

	// 2. 非单调重复 Seq 帧必须被 recover() 拒绝
	deltaPath := filepath.Join(lockDir, embeddedDeltaFile)
	rawDelta, err := os.ReadFile(deltaPath)
	if err != nil {
		t.Fatal(err)
	}
	// 追加一模一样的 seq=1 帧
	if err := os.WriteFile(deltaPath, append(rawDelta, rawDelta...), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := NewEmbeddedStore(EmbeddedConfig{DataDir: lockDir, DisableFsync: true}); err == nil || !strings.Contains(err.Error(), "non-monotonic") {
		t.Fatalf("expected non-monotonic seq error, got %v", err)
	}

	// 3. dead_letter 单调性：旧时间戳 pending 不得覆盖 dead_letter
	dlDir := t.TempDir()
	stDL, err := NewEmbeddedStore(EmbeddedConfig{DataDir: dlDir, DisableFsync: true})
	if err != nil {
		t.Fatal(err)
	}
	t0 := time.Now().UTC()
	evt := cloudevents.NewEvent(cloudevents.EventArtifactDraftCreated, "test", "sha256:dl1", nil)
	stDL.applyEntryLocked(walEntry{Kind: "outbox", Data: mustJSON(OutboxRecord{Event: evt, Status: OutboxStatusDeadLetter, UpdatedAt: t0})})
	stDL.applyEntryLocked(walEntry{Kind: "outbox", Data: mustJSON(OutboxRecord{Event: evt, Status: OutboxStatusPending, UpdatedAt: t0.Add(-time.Second)})})
	if ob, ok := stDL.GetOutbox(evt.ID); !ok || ob.Status != OutboxStatusDeadLetter {
		t.Fatalf("expected dead_letter preserved against older pending, got %+v", ob)
	}
	stDL.applyEntryLocked(walEntry{Kind: "outbox", Data: mustJSON(OutboxRecord{Event: evt, Status: OutboxStatusPending, UpdatedAt: t0.Add(time.Second)})})
	if ob, ok := stDL.GetOutbox(evt.ID); !ok || ob.Status != OutboxStatusPending {
		t.Fatalf("expected newer requeued pending to transition from dead_letter, got %+v", ob)
	}
	_ = stDL.Close()

	// 4. DisableFsync=false 路径与 RequeueDeadLetter 等值/未来时间戳保底
	fsyncDir := t.TempDir()
	stF, err := NewEmbeddedStore(EmbeddedConfig{DataDir: fsyncDir, DisableFsync: false})
	if err != nil {
		t.Fatal(err)
	}
	defer stF.Close()
	evtF := cloudevents.NewEvent(cloudevents.EventArtifactDraftCreated, "test", "sha256:fs1", nil)
	if err := stF.PutArtifact(ArtifactRecord{
		Artifact: v1.ToolArtifact{ContentHash: "sha256:fs1", Name: "tool:fs1", CreatedAt: time.Now().UTC()},
		State:    model.ArtifactPendingAudit,
	}, &evtF); err != nil {
		t.Fatal(err)
	}
	futureTime := time.Now().UTC().Add(time.Hour)
	if _, err := stF.RecordOutboxFailure(evtF.ID, "boom", futureTime, 1); err != nil {
		t.Fatal(err)
	}
	requeued, err := stF.RequeueDeadLetter(evtF.ID)
	if err != nil {
		t.Fatal(err)
	}
	if err := stF.Compact(); err != nil {
		t.Fatal(err)
	}
	_ = stF.Close()
	stF2, err := NewEmbeddedStore(EmbeddedConfig{DataDir: fsyncDir, DisableFsync: false})
	if err != nil {
		t.Fatal(err)
	}
	defer stF2.Close()
	if ob, ok := stF2.GetOutbox(evtF.ID); !ok || ob.Status != OutboxStatusPending || ob.UpdatedAt.Before(requeued.UpdatedAt) {
		t.Fatalf("expected requeued pending preserved across fsync restart, got ok=%v ob=%+v", ok, ob)
	}

	// 5. tainted 标记必须阻断后续写入与 Compact
	stF2.tainted = true
	if err := stF2.PutRoute(v1.AliasRoute{AliasURI: "tool:tainted@stable", ToolName: "t", PrimaryHash: "h", Mode: "direct"}); err == nil {
		t.Fatal("expected write rejected when store is tainted")
	}
	if err := stF2.Compact(); err == nil {
		t.Fatal("expected Compact rejected when store is tainted")
	}

	// 6. EmbeddedStore fenced outbox pre-claim & owner-checked release
	fencedDir := t.TempDir()
	stFO, err := NewEmbeddedStore(EmbeddedConfig{DataDir: fencedDir, DisableFsync: true})
	if err != nil {
		t.Fatal(err)
	}
	defer stFO.Close()
	foClk := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	stFO.SetClock(func() time.Time { return foClk })
	evtFO := cloudevents.NewEvent(cloudevents.EventArtifactDraftCreated, "test", "sha256:efo1", nil)
	if err := stFO.PutArtifactWithOutboxClaim(ArtifactRecord{
		Artifact: v1.ToolArtifact{ContentHash: "sha256:efo1", Name: "tool:efo1", CreatedAt: foClk},
		State:    model.ArtifactDraft,
	}, &evtFO, "emb-a", 80*time.Millisecond); err != nil {
		t.Fatalf("EmbeddedStore PutArtifactWithOutboxClaim: %v", err)
	}
	if stFO.TryClaimOutboxOwned(evtFO.ID, "emb-b", time.Second) {
		t.Fatal("emb-b must not claim active pre-claim lease")
	}
	stFO.ReleaseOutboxClaimOwned(evtFO.ID, "emb-b")
	if stFO.TryClaimOutboxOwned(evtFO.ID, "emb-b", time.Second) {
		t.Fatal("emb-b release must not clear emb-a lease")
	}
	foClk = foClk.Add(100 * time.Millisecond)
	if !stFO.TryClaimOutboxOwned(evtFO.ID, "emb-b", time.Second) {
		t.Fatal("emb-b should take over expired lease")
	}
	stFO.ReleaseOutboxClaimOwned(evtFO.ID, "emb-a")
	if stFO.TryClaimOutboxOwned(evtFO.ID, "emb-a", time.Second) {
		t.Fatal("stale emb-a must not release emb-b lease")
	}
	if _, err := stFO.RecordOutboxFailureOwned(evtFO.ID, "emb-a", "stale", time.Now().UTC(), 3); !errors.Is(err, ErrOutboxLeaseLost) {
		t.Fatalf("expected ErrOutboxLeaseLost on stale emb-a fail, got %v", err)
	}
	if recFail, err := stFO.RecordOutboxFailureOwned(evtFO.ID, "emb-b", "real", time.Now().UTC(), 3); err != nil || recFail.RetryCount != 1 {
		t.Fatalf("expected emb-b RecordOutboxFailureOwned ok, got rec=%+v err=%v", recFail, err)
	}
	if !stFO.TryClaimOutboxOwned(evtFO.ID, "emb-a", time.Second) {
		t.Fatal("expected lease cleared after RecordOutboxFailureOwned")
	}
	if err := stFO.MarkOutboxDispatched(evtFO.ID); err != nil {
		t.Fatal(err)
	}
	if _, leased := stFO.outboxLeases[evtFO.ID]; leased {
		t.Fatal("expected lease cleared after MarkOutboxDispatched")
	}
	evtEOU := cloudevents.NewEvent(cloudevents.EventArtifactAuditPassed, "test", "sha256:efo1", nil)
	if _, err := stFO.UpdateArtifactStateWithOutboxClaim("sha256:efo1", model.ArtifactPendingAudit, nil, &evtEOU, "emb-upd", time.Second); err != nil {
		t.Fatalf("EmbeddedStore UpdateArtifactStateWithOutboxClaim: %v", err)
	}
	if stFO.TryClaimOutboxOwned(evtEOU.ID, "emb-other", time.Second) {
		t.Fatal("emb-other must not steal UpdateArtifactStateWithOutboxClaim lease")
	}

	// H2-07: ApprovalStoreExt CAS & RecordAttestation on ArtifactTesting
	ap := v1.ApprovalRequest{ID: "em-apr-1", ToolName: "tool:em", Action: "promote_write_tool", Status: "pending"}
	if err := stFO.PutApproval(ap); err != nil {
		t.Fatal(err)
	}
	ap.Status = "approved"
	if err := stFO.UpdateApprovalCAS("pending", ap); err != nil {
		t.Fatalf("UpdateApprovalCAS failed: %v", err)
	}
	if err := stFO.UpdateApprovalCAS("pending", ap); !errors.Is(err, ErrApprovalConflict) {
		t.Fatalf("expected ErrApprovalConflict, got %v", err)
	}
	if got, ok, err := stFO.GetApprovalErr("em-apr-1"); err != nil || !ok || got.Status != "approved" {
		t.Fatalf("GetApprovalErr mismatch: ok=%v err=%v ap=%+v", ok, err, got)
	}
	if list, err := stFO.ListApprovalsErr(); err != nil || len(list) != 1 {
		t.Fatalf("ListApprovalsErr mismatch: err=%v len=%d", err, len(list))
	}
	artT := v1.ToolArtifact{Name: "tool:emt", ContentHash: "sha256:emt1", ActorRole: v1.ActorHuman, CreatedBy: "h"}
	if err := stFO.PutArtifact(ArtifactRecord{Artifact: artT, State: model.ArtifactTesting}, nil); err != nil {
		t.Fatal(err)
	}
	if err := stFO.RecordAttestation(artT.ContentHash, model.ArtifactTesting, v1.Attestation{ID: "em-att-1", Verdict: "pending_approval"}); err != nil {
		t.Fatalf("RecordAttestation failed: %v", err)
	}
	if err := stFO.RecordAttestation(artT.ContentHash, model.ArtifactActive, v1.Attestation{ID: "em-att-2"}); !errors.Is(err, ErrArtifactTransitionConflict) {
		t.Fatalf("expected ErrArtifactTransitionConflict, got %v", err)
	}
	if err := stFO.RecordAttestation(artT.ContentHash, model.ArtifactTesting, v1.Attestation{ID: "em-att-1"}); err == nil {
		t.Fatal("expected duplicate attestation ID rejected")
	}
	if err := stFO.RecordAttestation(artT.ContentHash, model.ArtifactTesting, v1.Attestation{}); err == nil {
		t.Fatal("expected empty attestation ID rejected")
	}
	if err := stFO.RecordAttestation(artT.ContentHash, model.ArtifactTesting, v1.Attestation{ID: "em-att-bad", ContentHash: "sha256:other"}); err == nil {
		t.Fatal("expected mismatched attestation content_hash rejected")
	}

	// H3-01: PutRouteCAS & DeleteRouteWithOutbox
	rEvt := cloudevents.NewEvent(cloudevents.EventRouteBound, "router", "tool:emcas@stable", nil)
	rt1, err := stFO.PutRouteCAS(0, v1.AliasRoute{AliasURI: "tool:emcas@stable", ToolName: "tool:emcas", PrimaryHash: "h1", Mode: "direct"}, &rEvt, "em-r1", time.Second)
	if err != nil || rt1.Version != 1 {
		t.Fatalf("EmbeddedStore PutRouteCAS v1 failed: rt=%+v err=%v", rt1, err)
	}
	if _, err := stFO.PutRouteCAS(0, rt1, nil, "", 0); !errors.Is(err, ErrRouteConflict) {
		t.Fatalf("expected ErrRouteConflict on duplicate insert, got %v", err)
	}
	rt2, err := stFO.PutRouteCAS(1, v1.AliasRoute{AliasURI: "tool:emcas@stable", ToolName: "tool:emcas", PrimaryHash: "h2", Mode: "direct"}, nil, "", 0)
	if err != nil || rt2.Version != 2 {
		t.Fatalf("EmbeddedStore PutRouteCAS v2 failed: rt=%+v err=%v", rt2, err)
	}
	if _, err := stFO.PutRouteCAS(1, rt1, nil, "", 0); !errors.Is(err, ErrRouteConflict) {
		t.Fatalf("expected ErrRouteConflict on stale version, got %v", err)
	}
	delEvt := cloudevents.NewEvent(cloudevents.EventRouteRolledBack, "router", "tool:emcas@stable", nil)
	if err := stFO.DeleteRouteWithOutbox("tool:emcas@stable", &delEvt, "em-del", time.Second); err != nil {
		t.Fatalf("EmbeddedStore DeleteRouteWithOutbox failed: %v", err)
	}
	if _, ok := stFO.GetOutbox(delEvt.ID); !ok {
		t.Fatal("expected delete outbox event persisted")
	}

	// H3-01 审查回归：存量无 version 路由回放默认补为 1、旧 PutRoute 禁回退、删除不存在路由不发 outbox
	legacyRaw := json.RawMessage(`{"alias_uri":"tool:elegacy@stable","tool_name":"tool:elegacy","primary_hash":"h1","mode":"direct"}`)
	stFO.applyEntryLocked(walEntry{Kind: "route", Data: legacyRaw})
	if leg, ok := stFO.GetRoute("tool:elegacy@stable"); !ok || leg.Version != 1 {
		t.Fatalf("expected legacy route version normalized to 1, ok=%v rt=%+v", ok, leg)
	}
	if _, err := stFO.PutRouteCAS(1, v1.AliasRoute{AliasURI: "tool:elegacy@stable", ToolName: "tool:elegacy", PrimaryHash: "h2", Mode: "direct"}, nil, "", 0); err != nil {
		t.Fatalf("expected CAS update on legacy route after normalization, got %v", err)
	}
	if err := stFO.PutRoute(v1.AliasRoute{AliasURI: "tool:elegacy@stable", ToolName: "tool:elegacy", PrimaryHash: "h3", Mode: "direct", Version: 1}); err != nil {
		t.Fatal(err)
	}
	if afterPut, _ := stFO.GetRoute("tool:elegacy@stable"); afterPut.Version != 3 {
		t.Fatalf("expected PutRoute to increment version to 3 instead of regressing, got %d", afterPut.Version)
	}
	ghostEvt := cloudevents.NewEvent(cloudevents.EventRouteRolledBack, "router", "tool:eghost@stable", nil)
	if err := stFO.DeleteRouteWithOutbox("tool:eghost@stable", &ghostEvt, "g", time.Second); err != nil {
		t.Fatal(err)
	}
	if _, ok := stFO.GetOutbox(ghostEvt.ID); ok {
		t.Fatal("expected deleting non-existent route not to emit outbox event")
	}
}

func TestH405EmbeddedStoreENOSPCAndShortWriteFaultInjection(t *testing.T) {
	dataDir := filepath.Join(t.TempDir(), "fault-embedded")
	st, err := NewEmbeddedStore(EmbeddedConfig{
		DataDir:        dataDir,
		AutoCompactOps: 100,
		DisableFsync:   false,
	})
	if err != nil {
		t.Fatalf("NewEmbeddedStore failed: %v", err)
	}
	closed := false
	defer func() {
		if !closed {
			_ = st.Close()
		}
	}()

	// Commit one baseline artifact cleanly.
	baseArt := v1.ToolArtifact{
		Name:            "tool:fault_base",
		ContentHash:     "sha256:fault-base",
		ActorRole:       v1.ActorHuman,
		CreatedBy:       "human:test",
		SideEffectLevel: v1.SideEffectReadOnly,
	}
	if err := st.PutArtifact(ArtifactRecord{Artifact: baseArt, State: model.ArtifactActive}, nil); err != nil {
		t.Fatalf("baseline PutArtifact failed: %v", err)
	}
	if st.tainted {
		t.Fatal("store unexpectedly tainted after clean baseline PutArtifact")
	}

	// 1. Inject ENOSPC during WAL append: write must fail and NOT pollute in-memory state.
	st.writeWALHook = func(f *os.File, data []byte) (int, error) {
		partial := len(data) / 2
		if partial > 0 {
			_, _ = f.Write(data[:partial])
		}
		return partial, syscall.ENOSPC
	}
	enospcArt := baseArt
	enospcArt.ContentHash = "sha256:fault-enospc"
	if err := st.PutArtifact(ArtifactRecord{Artifact: enospcArt, State: model.ArtifactActive}, nil); err == nil {
		t.Fatal("expected ENOSPC error on PutArtifact")
	} else {
		t.Logf("ENOSPC err: %v (tainted=%v)", err, st.tainted)
	}
	if _, ok := st.GetArtifact("sha256:fault-enospc"); ok {
		t.Fatal("failed ENOSPC write must not commit artifact to memory")
	}

	// 2. Inject short write (no explicit error returned) during WAL append.
	st.writeWALHook = func(f *os.File, data []byte) (int, error) {
		partial := len(data) / 3
		_, _ = f.Write(data[:partial])
		return partial, nil
	}
	shortArt := baseArt
	shortArt.ContentHash = "sha256:fault-short"
	if err := st.PutArtifact(ArtifactRecord{Artifact: shortArt, State: model.ArtifactActive}, nil); err == nil {
		t.Fatal("expected short-write error on PutArtifact")
	}
	if _, ok := st.GetArtifact("sha256:fault-short"); ok {
		t.Fatal("failed short write must not commit artifact to memory")
	}
	st.writeWALHook = nil

	// 3. Inject ENOSPC during Compact(): live state and snapshot must stay intact with no leftover tmp files.
	st.writeSnapshotHook = func(f *os.File, data []byte) (int, error) {
		return len(data) / 4, syscall.ENOSPC
	}
	if err := st.Compact(); err == nil {
		t.Fatal("expected ENOSPC error on Compact")
	}
	// 4. Inject short write (no explicit error) during Compact() and assert zero leftover temp files.
	st.writeSnapshotHook = func(f *os.File, data []byte) (int, error) {
		partial := len(data) / 5
		_, _ = f.Write(data[:partial])
		return partial, nil
	}
	if err := st.Compact(); err == nil {
		t.Fatal("expected short-write error on Compact")
	}
	st.writeSnapshotHook = nil
	if st.tainted {
		t.Fatal("expected store not tainted after clean rollback and failed compact")
	}
	entries, err := os.ReadDir(dataDir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), "snapshot.") && strings.HasSuffix(e.Name(), ".tmp") {
			t.Fatalf("leftover snapshot temp file found: %s", e.Name())
		}
	}

	if err := st.Close(); err != nil {
		t.Fatalf("Close failed: %v", err)
	}
	closed = true

	// Reopen and verify only the committed baseline artifact exists.
	st2, err := NewEmbeddedStore(EmbeddedConfig{DataDir: dataDir, AutoCompactOps: 100})
	if err != nil {
		t.Fatalf("reopen after fault injection failed: %v", err)
	}
	defer st2.Close()
	if _, ok := st2.GetArtifact("sha256:fault-base"); !ok {
		t.Fatal("expected baseline artifact preserved after fault injection reopen")
	}
	if _, ok := st2.GetArtifact("sha256:fault-enospc"); ok {
		t.Fatal("phantom ENOSPC artifact found after reopen")
	}
	if _, ok := st2.GetArtifact("sha256:fault-short"); ok {
		t.Fatal("phantom short-write artifact found after reopen")
	}
}

func mustJSON(v any) json.RawMessage {
	b, _ := json.Marshal(v)
	return b
}
