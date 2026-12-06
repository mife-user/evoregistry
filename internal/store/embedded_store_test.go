package store

import (
	"fmt"
	"os"
	"path/filepath"
	"sync"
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

	// 压缩后再增量写入一条新状态与死信记录，并人为追加 CRC32 损坏帧（位翻转/断电残行）
	if _, err := st1.UpdateArtifactState("sha256:emb-v1", model.ArtifactActive, nil, nil); err != nil {
		t.Fatal(err)
	}
	f, err := os.OpenFile(filepath.Join(dataDir, embeddedDeltaFile), os.O_APPEND|os.O_WRONLY, 0o644)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = f.WriteString(`{"crc32":12345,"seq":999,"batch":[{"kind":"route","data":{"alias_uri":"evil"}}]}` + "\n")
	_, _ = f.WriteString(`{"crc32":999,"seq":1000`)
	_ = f.Close()

	// 重启恢复：从 snapshot.json + delta.wal 完整还原全部 7 张表并过滤损坏帧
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
	if _, ok := st2.GetRoute("evil"); ok {
		t.Fatal("expected CRC-corrupted delta frame to be rejected")
	}
	if sk, ok := st2.GetSkill("skill:emb"); !ok || sk.ContentHash != "sha256:sk-1" {
		t.Fatalf("expected skill restored from snapshot, got ok=%v sk=%+v", ok, sk)
	}
	if ob, ok := st2.GetOutbox(evt1.ID); !ok || ob.Status != OutboxStatusDispatched {
		t.Fatalf("expected outbox restored as dispatched, got ok=%v ob=%+v", ok, ob)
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

	stReload, err := NewEmbeddedStore(EmbeddedConfig{DataDir: dataDir, DisableFsync: true})
	if err != nil {
		t.Fatal(err)
	}
	if arts := stReload.ListArtifacts(); len(arts) != 8 {
		t.Fatalf("expected 8 artifacts persisted across auto-compaction, got %d", len(arts))
	}
}
