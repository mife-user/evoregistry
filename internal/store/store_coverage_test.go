package store

import (
	"encoding/json"
	"errors"
	"path/filepath"
	"testing"
	"time"

	v1 "github.com/evoregistry/evoregistry/pkg/api/v1"
	"github.com/evoregistry/evoregistry/pkg/cloudevents"
)

func TestCloneAnyValueAllTypesIsolation(t *testing.T) {
	// Exercise every type arm of cloneAnyValue and verify deep copy isolation.
	rawMsg := json.RawMessage(`{"k":1}`)
	var nilRaw json.RawMessage
	bytesVal := []byte("abc")
	strs := []string{"a", "b"}
	ints := []int{1, 2}
	int32s := []int32{3, 4}
	int64s := []int64{5, 6}
	uint64s := []uint64{7, 8}
	f32s := []float32{1.5, 2.5}
	f64s := []float64{3.5, 4.5}
	bools := []bool{true, false}
	s2d := [][]string{{"x"}}
	b2d := [][]byte{[]byte("y")}
	a2d := [][]any{{"z"}}
	ms := []map[string]any{{"m": 1}}
	mss := []map[string]string{{"k": "v"}}
	msls := []map[string][]string{{"k": {"a"}}}
	mpStr := map[string]string{"k": "v"}
	mpInt := map[string]int{"k": 1}
	mpI64 := map[string]int64{"k": 2}
	mpF64 := map[string]float64{"k": 3.14}
	mpBool := map[string]bool{"k": true}
	mpSS := map[string][]string{"k": {"s"}}
	mpSA := map[string][]any{"k": {1}}
	mpMA := map[string]map[string]any{"k": {"inner": 1}}
	mpMS := map[string]map[string]string{"k": {"inner": "v"}}

	input := map[string]any{
		"raw":     rawMsg,
		"nilRaw":  nilRaw,
		"bytes":   bytesVal,
		"strs":    strs,
		"ints":    ints,
		"int32s":  int32s,
		"int64s":  int64s,
		"uint64s": uint64s,
		"f32s":    f32s,
		"f64s":    f64s,
		"bools":   bools,
		"s2d":     s2d,
		"b2d":     b2d,
		"a2d":     a2d,
		"ms":      ms,
		"mss":     mss,
		"msls":    msls,
		"mpStr":   mpStr,
		"mpInt":   mpInt,
		"mpI64":   mpI64,
		"mpF64":   mpF64,
		"mpBool":  mpBool,
		"mpSS":    mpSS,
		"mpSA":    mpSA,
		"mpMA":    mpMA,
		"mpMS":    mpMS,
		"nilS2d":  [][]string(nil),
		"nilB2d":  [][]byte(nil),
		"nilA2d":  [][]any(nil),
		"nilMS":   []map[string]any(nil),
		"nilMSS":  []map[string]string(nil),
		"nilMSLS": []map[string][]string(nil),
		"nilSS":   map[string][]string(nil),
		"nilSA":   map[string][]any(nil),
		"nilMA":   map[string]map[string]any(nil),
		"nilMS2":  map[string]map[string]string(nil),
		"nilMap":  map[string]any(nil),
		"nilSl":   []any(nil),
		"plain":   "hello",
	}

	cp := cloneAnyMap(input)
	bytesVal[0] = 'Z'
	strs[0] = "MUT"
	ints[0] = 999
	mpStr["k"] = "MUT"
	mpMA["k"]["inner"] = 999
	mpMS["k"]["inner"] = "MUT"
	if string(cp["bytes"].([]byte)) != "abc" {
		t.Fatal("bytes slice not isolated")
	}
	if cp["strs"].([]string)[0] != "a" {
		t.Fatal("string slice not isolated")
	}
	if cp["ints"].([]int)[0] != 1 {
		t.Fatal("int slice not isolated")
	}
	if cp["mpStr"].(map[string]string)["k"] != "v" {
		t.Fatal("map[string]string not isolated")
	}
	if cp["mpMA"].(map[string]map[string]any)["k"]["inner"] != 1 {
		t.Fatal("nested map[string]map[string]any not isolated")
	}
	if cp["mpMS"].(map[string]map[string]string)["k"]["inner"] != "v" {
		t.Fatal("nested map[string]map[string]string not isolated")
	}
	if cloneAnyMap(nil) != nil || cloneAnySlice(nil) != nil || cloneSlice[int](nil) != nil || cloneMap[string, int](nil) != nil {
		t.Fatal("expected nil clones to preserve nil")
	}

	// Struct clone helpers
	now := time.Now().UTC()
	snap := cloneSnapshot(v1.ForensicSnapshot{
		IncidentID:   "i1",
		InputPayload: map[string]any{"k": "v"},
		HTTPExchange: &v1.HTTPExchange{RequestHeaders: map[string]string{"h": "1"}},
	})
	if snap.HTTPExchange == nil || snap.HTTPExchange.RequestHeaders["h"] != "1" {
		t.Fatal("cloneSnapshot failed")
	}
	sk := cloneSkillSpec(v1.SkillSpec{
		Name:          "s1",
		OutputMapping: map[string]string{"o": "$.a"},
		Nodes: []v1.SkillNode{{
			ID:             "n1",
			DependsOn:      []string{"n0"},
			InputMapping:   map[string]string{"x": "$.b"},
			FallbackOutput: map[string]any{"ok": false},
		}},
	})
	if sk.Nodes[0].FallbackOutput["ok"] != false {
		t.Fatal("cloneSkillSpec failed")
	}
	ob := cloneOutboxRecord(OutboxRecord{
		Event:         cloudevents.Event{ID: "e1", Data: map[string]any{"a": 1}},
		NextAttemptAt: &now,
		DispatchedAt:  &now,
	})
	if ob.NextAttemptAt == nil || ob.DispatchedAt == nil {
		t.Fatal("cloneOutboxRecord failed")
	}
	vcr := cloneVCRCassette(v1.VCRCassette{
		Key:             "k",
		RequestHeaders:  map[string]string{"a": "b"},
		ResponseHeaders: map[string][]string{"c": {"d"}},
	})
	if vcr.ResponseHeaders["c"][0] != "d" {
		t.Fatal("cloneVCRCassette failed")
	}
	ap := cloneApprovalRequest(v1.ApprovalRequest{ID: "a1", ReviewedAt: &now})
	if ap.ReviewedAt == nil {
		t.Fatal("cloneApprovalRequest failed")
	}
}

func TestMemoryWALAndEmbeddedFullCRUDDeleteReload(t *testing.T) {
	runCRUD := func(t *testing.T, newStore func(dir string) (Store, error)) {
		t.Helper()
		dir := t.TempDir()
		st, err := newStore(dir)
		if err != nil {
			t.Fatalf("newStore failed: %v", err)
		}

		// Artifact + outbox + route + skill + snapshot + evolution run + VCR + approval
		evt := cloudevents.NewEvent(cloudevents.EventArtifactDraftCreated, "test", "sha256:crud1", map[string]any{"k": "v"})
		if err := st.PutArtifact(ArtifactRecord{
			Artifact: v1.ToolArtifact{Name: "tool:crud", ContentHash: "sha256:crud1", ActorRole: v1.ActorHuman, SideEffectLevel: v1.SideEffectReadOnly},
			State:    "draft",
		}, &evt); err != nil {
			t.Fatalf("PutArtifact failed: %v", err)
		}
		if err := st.PutRoute(v1.AliasRoute{AliasURI: "tool:crud@s", ToolName: "tool:crud", PrimaryHash: "sha256:crud1", Mode: "direct"}); err != nil {
			t.Fatalf("PutRoute failed: %v", err)
		}
		if err := st.PutSkill(v1.SkillSpec{Name: "skill:crud", Nodes: []v1.SkillNode{{ID: "n1", ToolRef: "tool:crud@s"}}}); err != nil {
			t.Fatalf("PutSkill failed: %v", err)
		}
		if err := st.PutSnapshot(v1.ForensicSnapshot{IncidentID: "inc-crud", ToolName: "tool:crud", FailedHash: "sha256:crud1", InputPayload: map[string]any{"a": 1}}); err != nil {
			t.Fatalf("PutSnapshot failed: %v", err)
		}
		casSt := st.(EvolutionRunCASStore)
		run, err := casSt.PutEvolutionRunCAS(0, v1.EvolutionRun{RunID: "run-crud", ToolName: "tool:crud", ParentHash: "sha256:crud1", State: "open"})
		if err != nil {
			t.Fatalf("PutEvolutionRunCAS insert failed: %v", err)
		}
		if _, err := casSt.PutEvolutionRunCAS(0, run); !errors.Is(err, ErrEvolutionRunConflict) {
			t.Fatalf("expected ErrEvolutionRunConflict, got %v", err)
		}
		run.State = "mutating"
		if _, err := casSt.PutEvolutionRunCAS(run.Version, run); err != nil {
			t.Fatalf("PutEvolutionRunCAS update failed: %v", err)
		}
		if err := st.PutVCRCassette(v1.VCRCassette{Key: "GET https://x", ToolName: "tool:crud", StatusCode: 200}); err != nil {
			t.Fatalf("PutVCRCassette failed: %v", err)
		}
		if err := st.PutApproval(v1.ApprovalRequest{ID: "apr-crud", ToolName: "tool:crud", Status: "pending"}); err != nil {
			t.Fatalf("PutApproval failed: %v", err)
		}
		ext := st.(ApprovalStoreExt)
		if _, ok, err := ext.GetApprovalErr("apr-crud"); err != nil || !ok {
			t.Fatalf("GetApprovalErr failed: ok=%v err=%v", ok, err)
		}
		if list, err := ext.ListApprovalsErr(); err != nil || len(list) == 0 {
			t.Fatalf("ListApprovalsErr failed: len=%d err=%v", len(list), err)
		}
		if err := ext.UpdateApprovalCAS("pending", v1.ApprovalRequest{ID: "apr-crud", ToolName: "tool:crud", Status: "approved"}); err != nil {
			t.Fatalf("UpdateApprovalCAS failed: %v", err)
		}
		if err := ext.UpdateApprovalCAS("pending", v1.ApprovalRequest{ID: "apr-crud", ToolName: "tool:crud", Status: "rejected"}); !errors.Is(err, ErrApprovalConflict) {
			t.Fatalf("expected ErrApprovalConflict, got %v", err)
		}

		// Outbox owned operations
		fenced := st.(OutboxFencedStore)
		if !fenced.TryClaimOutboxOwned(evt.ID, "tok1", 5*time.Second) {
			t.Fatal("expected TryClaimOutboxOwned success")
		}
		if _, err := fenced.RecordOutboxFailureOwned(evt.ID, "wrong", "e", time.Now().UTC(), 1); !errors.Is(err, ErrOutboxLeaseLost) {
			t.Fatalf("expected ErrOutboxLeaseLost, got %v", err)
		}
		if _, err := fenced.RecordOutboxFailureOwned(evt.ID, "tok1", "e", time.Now().UTC(), 1); err != nil {
			t.Fatalf("RecordOutboxFailureOwned failed: %v", err)
		}
		if _, err := st.RequeueDeadLetter(evt.ID); err != nil {
			t.Fatalf("RequeueDeadLetter failed: %v", err)
		}
		fenced.ReleaseOutboxClaimOwned(evt.ID, "tok1")
		if err := st.MarkOutboxDispatched(evt.ID); err != nil {
			t.Fatalf("MarkOutboxDispatched failed: %v", err)
		}

		// Exercise zero-coverage getters & list methods before deleting
		if _, ok := st.GetSnapshot("inc-crud"); !ok {
			t.Fatal("expected GetSnapshot hit")
		}
		if _, ok := st.LatestSnapshotForHash("sha256:crud1"); !ok {
			t.Fatal("expected LatestSnapshotForHash hit")
		}
		if _, ok := st.GetEvolutionRun("run-crud"); !ok {
			t.Fatal("expected GetEvolutionRun hit")
		}
		if _, ok := st.GetVCRCassette("GET https://x"); !ok {
			t.Fatal("expected GetVCRCassette hit")
		}
		if len(st.ListVCRCassettes()) == 0 {
			t.Fatal("expected non-empty ListVCRCassettes")
		}
		if _, ok := st.GetApproval("apr-crud"); !ok {
			t.Fatal("expected GetApproval hit")
		}
		if len(st.ListOutbox()) == 0 {
			t.Fatal("expected non-empty ListOutbox")
		}
		_ = st.ListPendingOutbox(time.Now().UTC().Add(time.Hour))

		// Deletes
		for _, fn := range []func() error{
			func() error { return st.DeleteVCRCassette("GET https://x") },
			func() error { return st.DeleteApproval("apr-crud") },
			func() error { return st.DeleteEvolutionRun("run-crud") },
			func() error { return st.DeleteSnapshot("inc-crud") },
			func() error { return st.DeleteSkill("skill:crud") },
			func() error { return st.DeleteRoute("tool:crud@s") },
			func() error { return st.DeleteOutbox(evt.ID) },
			func() error { return st.DeleteArtifact("sha256:crud1") },
		} {
			if err := fn(); err != nil {
				t.Fatalf("delete failed: %v", err)
			}
		}

		// Re-add one record so reload verifies persistence across reopen
		_ = st.PutSkill(v1.SkillSpec{Name: "skill:keep", Nodes: []v1.SkillNode{{ID: "n1", ToolRef: "t"}}})
		if c, ok := st.(interface{ Close() error }); ok {
			if err := c.Close(); err != nil {
				t.Fatalf("Close failed: %v", err)
			}
		}
		st2, err := newStore(dir)
		if err != nil {
			t.Fatalf("reopen failed: %v", err)
		}
		defer func() {
			if c, ok := st2.(interface{ Close() error }); ok {
				_ = c.Close()
			}
		}()
		if _, ok := st2.GetSkill("skill:keep"); !ok {
			t.Fatal("expected skill:keep persisted across reload")
		}
		if _, ok := st2.GetArtifact("sha256:crud1"); ok {
			t.Fatal("expected deleted artifact absent after reload")
		}
	}

	t.Run("MemoryWALStore", func(t *testing.T) {
		runCRUD(t, func(dir string) (Store, error) {
			return NewMemoryWALStore(filepath.Join(dir, "wal.jsonl"))
		})
	})
	t.Run("EmbeddedStore", func(t *testing.T) {
		runCRUD(t, func(dir string) (Store, error) {
			return NewEmbeddedStore(EmbeddedConfig{DataDir: filepath.Join(dir, "emb"), DisableFsync: true, AutoCompactOps: 5})
		})
	})
}
