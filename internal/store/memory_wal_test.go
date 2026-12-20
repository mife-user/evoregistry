package store

import (
	"bufio"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/evoregistry/evoregistry/internal/model"
	v1 "github.com/evoregistry/evoregistry/pkg/api/v1"
	"github.com/evoregistry/evoregistry/pkg/cloudevents"
)

func TestMemoryWALReplayFullRecoveryAndImmutableGuard(t *testing.T) {
	walPath := filepath.Join(t.TempDir(), "nested", "evoregistry.wal.jsonl")
	st1, err := NewMemoryWALStore(walPath)
	if err != nil {
		t.Fatalf("init store 1 failed: %v", err)
	}

	evt1 := cloudevents.NewEvent(cloudevents.EventArtifactDraftCreated, "test", "sha256:v1", map[string]any{"n": 1})
	evt2 := cloudevents.NewEvent(cloudevents.EventArtifactAuditPassed, "test", "sha256:v1", map[string]any{"n": 2})

	rec := ArtifactRecord{
		Artifact: v1.ToolArtifact{
			ContentHash:     "sha256:v1",
			Name:            "tool:wal_demo",
			ActorRole:       v1.ActorHuman,
			SideEffectLevel: v1.SideEffectReadOnly,
			CreatedAt:       time.Now().UTC(),
			Payload:         v1.ToolPayload{Entrypoint: "main:execute", SourceCode: "def execute(p): return {}"},
		},
		State: model.ArtifactPendingAudit,
	}
	if err := st1.PutArtifact(rec, &evt1); err != nil {
		t.Fatalf("PutArtifact failed: %v", err)
	}
	// 不可变账本必须拒绝重复 ContentHash 写入
	if err := st1.PutArtifact(rec, nil); err == nil {
		t.Fatal("expected duplicate PutArtifact to fail")
	}

	att := &v1.Attestation{
		ID:          "att-1",
		ContentHash: "sha256:v1",
		Stage:       "security_gateway",
		Verdict:     "passed",
		Summary:     "ok",
		IssuedBy:    "test",
		IssuedAt:    time.Now().UTC(),
	}
	if _, err := st1.UpdateArtifactState("sha256:v1", model.ArtifactTesting, att, &evt2); err != nil {
		t.Fatalf("UpdateArtifactState failed: %v", err)
	}
	if err := st1.MarkOutboxDispatched(evt1.ID); err != nil {
		t.Fatalf("MarkOutboxDispatched failed: %v", err)
	}

	if err := st1.PutRoute(v1.AliasRoute{
		AliasURI:    "tool:wal_demo@stable",
		ToolName:    "tool:wal_demo",
		PrimaryHash: "sha256:v1",
		Mode:        string(model.RouteModeDirect),
	}); err != nil {
		t.Fatal(err)
	}

	if err := st1.PutSnapshot(v1.ForensicSnapshot{
		IncidentID:     "inc-wal-1",
		ToolName:       "tool:wal_demo",
		FailedHash:     "sha256:v1",
		ErrorSignature: "sig-wal",
		ErrorType:      "KeyError",
		CapturedAt:     time.Now().UTC(),
	}); err != nil {
		t.Fatal(err)
	}

	if err := st1.PutEvolutionRun(v1.EvolutionRun{
		RunID:      "run-wal-1",
		LockKey:    "tool:wal_demo|sha256:v1|sig-wal",
		ToolName:   "tool:wal_demo",
		ParentHash: "sha256:v1",
		SnapshotID: "inc-wal-1",
		State:      string(model.RunOpen),
		CreatedAt:  time.Now().UTC(),
	}); err != nil {
		t.Fatal(err)
	}

	// 追加一行损坏的 WAL（模拟进程断电半截行），验证重放容错跳过
	f, err := os.OpenFile(walPath, os.O_APPEND|os.O_WRONLY, 0o644)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = f.WriteString("{corrupted-json-line\n")
	_ = f.Close()

	// 模拟进程重启，从同一 WAL 文件恢复全新实例
	st2, err := NewMemoryWALStore(walPath)
	if err != nil {
		t.Fatalf("replay store 2 failed: %v", err)
	}

	gotArt, ok := st2.GetArtifact("sha256:v1")
	if !ok || gotArt.State != model.ArtifactTesting {
		t.Fatalf("expected restored artifact state testing, got ok=%v rec=%+v", ok, gotArt)
	}
	if atts := st2.ListAttestations("sha256:v1"); len(atts) != 1 || atts[0].ID != "att-1" {
		t.Fatalf("expected 1 attestation restored, got %+v", atts)
	}
	if rt, ok := st2.GetRoute("tool:wal_demo@stable"); !ok || rt.PrimaryHash != "sha256:v1" {
		t.Fatalf("expected route restored, got ok=%v rt=%+v", ok, rt)
	}
	if snap, ok := st2.GetSnapshot("inc-wal-1"); !ok || snap.ErrorType != "KeyError" {
		t.Fatalf("expected snapshot restored, got ok=%v snap=%+v", ok, snap)
	}
	if run, ok := st2.GetEvolutionRun("run-wal-1"); !ok || run.State != string(model.RunOpen) {
		t.Fatalf("expected evolution run restored, got ok=%v run=%+v", ok, run)
	}

	outbox := st2.ListOutbox()
	if len(outbox) != 2 {
		t.Fatalf("expected 2 outbox records restored, got %d", len(outbox))
	}
	statusByID := make(map[string]string, 2)
	for _, ob := range outbox {
		statusByID[ob.Event.ID] = ob.Status
	}
	if statusByID[evt1.ID] != "dispatched" || statusByID[evt2.ID] != "pending" {
		t.Fatalf("unexpected outbox statuses after replay: %+v", statusByID)
	}

	// 在恢复后的 st2 上验证不可变重复写入拦截与状态机持续推进
	if err := st2.PutArtifact(rec, nil); err == nil {
		t.Fatal("expected duplicate PutArtifact to be rejected after WAL replay")
	}
	att2 := &v1.Attestation{
		ID:          "att-2",
		ContentHash: "sha256:v1",
		Stage:       "sandbox_runner",
		Verdict:     "passed",
		Summary:     "replay passed",
		IssuedBy:    "test",
		IssuedAt:    time.Now().UTC(),
	}
	if _, err := st2.UpdateArtifactState("sha256:v1", model.ArtifactActive, att2, nil); err != nil {
		t.Fatalf("expected valid transition testing->active on replayed store: %v", err)
	}
	// 同态重复附带证明提交必须触发幂等冲突保护
	if _, err := st2.UpdateArtifactState("sha256:v1", model.ArtifactActive, att2, nil); err == nil {
		t.Fatal("expected duplicate active transition with attestation to return conflict error")
	}
	// 非法回退 active -> draft 必须拒绝
	if _, err := st2.UpdateArtifactState("sha256:v1", model.ArtifactDraft, nil, nil); err == nil {
		t.Fatal("expected illegal state transition active->draft to fail on replayed store")
	}

	// 验证 WAL 重放对重复 attestation 去重及 outbox dispatched 单调性
	fDup, err := os.OpenFile(walPath, os.O_APPEND|os.O_WRONLY, 0o644)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = fDup.WriteString(`{"kind":"attestation","data":{"id":"att-1","content_hash":"sha256:v1","stage":"security_gateway","verdict":"passed","summary":"dup","issued_by":"test","issued_at":"2026-12-05T00:00:00Z"}}` + "\n")
	_, _ = fDup.WriteString(`{"kind":"outbox","data":{"event":{"specversion":"1.0","id":"` + evt1.ID + `","source":"test","type":"x","time":"2026-12-05T00:00:00Z","datacontenttype":"application/json","data":{}},"status":"pending","created_at":"2026-12-05T00:00:00Z"}}` + "\n")
	_ = fDup.Close()

	st3, err := NewMemoryWALStore(walPath)
	if err != nil {
		t.Fatalf("replay store 3 failed: %v", err)
	}
	if atts := st3.ListAttestations("sha256:v1"); len(atts) != 2 {
		t.Fatalf("expected 2 deduplicated attestations after replay, got %d (%+v)", len(atts), atts)
	}
	for _, ob := range st3.ListOutbox() {
		if ob.Event.ID == evt1.ID && ob.Status != OutboxStatusDispatched {
			t.Fatalf("expected evt1 to stay dispatched monotonically, got %s", ob.Status)
		}
	}

	// 验证 dead_letter -> requeue -> pending -> dispatched 全周期 WAL 重放
	evtDL := cloudevents.NewEvent(cloudevents.EventArtifactDraftCreated, "test", "sha256:dl", nil)
	recDL := ArtifactRecord{
		Artifact: v1.ToolArtifact{
			ContentHash:     "sha256:dl",
			Name:            "tool:wal_dl",
			ActorRole:       v1.ActorHuman,
			SideEffectLevel: v1.SideEffectReadOnly,
			CreatedAt:       time.Now().UTC(),
			Payload:         v1.ToolPayload{Entrypoint: "main:execute", SourceCode: "def execute(p): return {}"},
		},
		State: model.ArtifactPendingAudit,
	}
	if err := st3.PutArtifact(recDL, &evtDL); err != nil {
		t.Fatal(err)
	}
	nextAt := time.Now().UTC().Add(time.Second)
	if ob, err := st3.RecordOutboxFailure(evtDL.ID, "err-1", nextAt, 2); err != nil || ob.Status != OutboxStatusPending {
		t.Fatalf("expected pending after 1st failure, got ob=%+v err=%v", ob, err)
	}
	if ob, err := st3.RecordOutboxFailure(evtDL.ID, "err-2", nextAt, 2); err != nil || ob.Status != OutboxStatusDeadLetter {
		t.Fatalf("expected dead_letter after 2nd failure, got ob=%+v err=%v", ob, err)
	}
	// 非 dead_letter 记录不允许 RequeueDeadLetter
	if _, err := st3.RequeueDeadLetter(evt1.ID); err == nil {
		t.Fatal("expected RequeueDeadLetter to reject dispatched event")
	}

	st4, err := NewMemoryWALStore(walPath)
	if err != nil {
		t.Fatal(err)
	}
	if ob, ok := st4.GetOutbox(evtDL.ID); !ok || ob.Status != OutboxStatusDeadLetter || ob.RetryCount != 2 {
		t.Fatalf("expected dead_letter restored from WAL, got ok=%v ob=%+v", ok, ob)
	}
	if ob, err := st4.RequeueDeadLetter(evtDL.ID); err != nil || ob.Status != OutboxStatusPending || ob.RetryCount != 0 {
		t.Fatalf("expected requeue to reset status=pending retry=0, got ob=%+v err=%v", ob, err)
	}
	// MarkOutboxDispatched 幂等与拒绝直接标记 dead_letter
	if err := st4.MarkOutboxDispatched(evt1.ID); err != nil {
		t.Fatalf("expected idempotent MarkOutboxDispatched on dispatched record: %v", err)
	}
	if _, err := st4.RecordOutboxFailure(evtDL.ID, "fail-again", nextAt, 1); err != nil {
		t.Fatal(err)
	}
	// 再次对已 dead_letter 的记录调用 RecordOutboxFailure 不得覆盖/递增 RetryCount
	if obKeep, err := st4.RecordOutboxFailure(evtDL.ID, "extra-err", nextAt, 0); err != nil || obKeep.Status != OutboxStatusDeadLetter || obKeep.RetryCount != 1 {
		t.Fatalf("expected dead_letter preserved on RecordOutboxFailure, got ob=%+v err=%v", obKeep, err)
	}
	if err := st4.MarkOutboxDispatched(evtDL.ID); err == nil {
		t.Fatal("expected MarkOutboxDispatched to reject dead_letter without RequeueDeadLetter")
	}

	// 模拟末尾半截损坏行截断，再重放并追加写入新记录
	fTail, err := os.OpenFile(walPath, os.O_APPEND|os.O_WRONLY, 0o644)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = fTail.WriteString(`{"kind":"outbox","data":{"truncated":`)
	_ = fTail.Close()

	st5, err := NewMemoryWALStore(walPath)
	if err != nil {
		t.Fatalf("replay with truncated tail failed: %v", err)
	}
	if ob, ok := st5.GetOutbox(evtDL.ID); !ok || ob.Status != OutboxStatusDeadLetter {
		t.Fatalf("expected dead_letter preserved after truncated-tail replay, got ok=%v ob=%+v", ok, ob)
	}

	// Skill 持久化与 WAL 重放验证
	sk := v1.SkillSpec{
		Name:        "skill:wal_demo",
		ContentHash: "sha256:skill-wal-1",
		Nodes: []v1.SkillNode{
			{ID: "step1", ToolRef: "tool:wal_demo@stable"},
		},
	}
	if err := st5.PutSkill(sk); err != nil {
		t.Fatal(err)
	}
	st6, err := NewMemoryWALStore(walPath)
	if err != nil {
		t.Fatal(err)
	}
	if gotSk, ok := st6.GetSkill("skill:wal_demo"); !ok || gotSk.ContentHash != "sha256:skill-wal-1" || len(st6.ListSkills()) != 1 {
		t.Fatalf("expected skill restored from WAL, got ok=%v sk=%+v list=%d", ok, gotSk, len(st6.ListSkills()))
	}
}

func TestMemoryWALFailureDoesNotPolluteMemoryState(t *testing.T) {
	badWALPath := t.TempDir() // 将已存在的目录当作 WAL 文件路径，OpenFile 必然失败
	st, err := NewMemoryWALStore("")
	if err != nil {
		t.Fatal(err)
	}
	st.walPath = badWALPath

	rec := ArtifactRecord{
		Artifact: v1.ToolArtifact{
			ContentHash: "sha256:fail-wal",
			Name:        "tool:fail_wal",
			CreatedAt:   time.Now().UTC(),
		},
		State: model.ArtifactPendingAudit,
	}
	evt := cloudevents.NewEvent(cloudevents.EventArtifactDraftCreated, "test", "sha256:fail-wal", nil)
	if err := st.PutArtifact(rec, &evt); err == nil {
		t.Fatal("expected PutArtifact to fail when walPath is a directory")
	}
	if _, ok := st.GetArtifact("sha256:fail-wal"); ok {
		t.Fatal("memory artifacts map polluted after WAL write failure")
	}
	if len(st.ListOutbox()) != 0 {
		t.Fatal("memory outbox polluted after WAL write failure")
	}
}

func TestMemoryWALDeleteAndReplay(t *testing.T) {
	walPath := filepath.Join(t.TempDir(), "del.wal")
	st, err := NewMemoryWALStore(walPath)
	if err != nil {
		t.Fatal(err)
	}
	evt := cloudevents.NewEvent(cloudevents.EventArtifactDraftCreated, "test", "sha256:d1", nil)
	if err := st.PutArtifact(ArtifactRecord{
		Artifact: v1.ToolArtifact{ContentHash: "sha256:d1", Name: "tool:del", CreatedAt: time.Now().UTC()},
		State:    model.ArtifactPendingAudit,
	}, &evt); err != nil {
		t.Fatal(err)
	}
	_ = st.PutRoute(v1.AliasRoute{AliasURI: "tool:del@stable", ToolName: "tool:del", PrimaryHash: "sha256:d1", Mode: "direct"})
	_ = st.PutSkill(v1.SkillSpec{Name: "skill:del", ContentHash: "sha256:sk1", Nodes: []v1.SkillNode{{ID: "n1", ToolRef: "tool:del@stable"}}})
	_ = st.PutSnapshot(v1.ForensicSnapshot{IncidentID: "inc-del", ToolName: "tool:del", FailedHash: "sha256:d1"})
	_ = st.PutEvolutionRun(v1.EvolutionRun{RunID: "run-del", ToolName: "tool:del", SnapshotID: "inc-del", State: "open"})
	_ = st.PutApproval(v1.ApprovalRequest{ID: "apr-del", ToolName: "tool:del", Status: "pending"})

	if err := st.DeleteArtifact("sha256:d1"); err != nil {
		t.Fatal(err)
	}
	if err := st.DeleteRoute("tool:del@stable"); err != nil {
		t.Fatal(err)
	}
	if err := st.DeleteSkill("skill:del"); err != nil {
		t.Fatal(err)
	}
	if err := st.DeleteSnapshot("inc-del"); err != nil {
		t.Fatal(err)
	}
	if err := st.DeleteEvolutionRun("run-del"); err != nil {
		t.Fatal(err)
	}
	if err := st.DeleteApproval("apr-del"); err != nil {
		t.Fatal(err)
	}
	if err := st.DeleteOutbox(evt.ID); err != nil {
		t.Fatal(err)
	}

	reloaded, err := NewMemoryWALStore(walPath)
	if err != nil {
		t.Fatal(err)
	}
	if len(reloaded.ListArtifacts()) != 0 || len(reloaded.ListRoutes()) != 0 || len(reloaded.ListSkills()) != 0 ||
		len(reloaded.ListSnapshots()) != 0 || len(reloaded.ListEvolutionRuns()) != 0 || len(reloaded.ListApprovals()) != 0 ||
		len(reloaded.ListOutbox()) != 0 {
		t.Fatalf("expected all deleted records absent after WAL replay")
	}
}

func TestMemoryWALH204LargeFrameCorruptionAndDeepCopy(t *testing.T) {
	// 1. 超过旧 4 MiB Scanner 硬限的帧可正常落盘与重放
	walPath := filepath.Join(t.TempDir(), "large.wal")
	st, err := NewMemoryWALStoreWithOptions(walPath, true)
	if err != nil {
		t.Fatal(err)
	}
	bigSrc := strings.Repeat("a", 5<<20)
	art := ArtifactRecord{
		Artifact: v1.ToolArtifact{
			ContentHash: "sha256:big-5mb",
			Name:        "tool:big",
			CreatedAt:   time.Now().UTC(),
			Contract:    v1.ContractSpec{InputSchema: map[string]any{"type": "object"}},
			Payload:     v1.ToolPayload{Entrypoint: "main:execute", SourceCode: bigSrc},
		},
		State: model.ArtifactPendingAudit,
	}
	if err := st.PutArtifact(art, nil); err != nil {
		t.Fatalf("PutArtifact 5MB failed: %v", err)
	}
	stSnap := v1.ForensicSnapshot{IncidentID: "inc-dc", ToolName: "tool:big", FailedHash: "sha256:big-5mb", InputPayload: map[string]any{"k": "v"}}
	if err := st.PutSnapshot(stSnap); err != nil {
		t.Fatal(err)
	}

	// 2. 深拷贝隔离：修改返回值的 map 不污染存储内部
	gotArt, ok := st.GetArtifact("sha256:big-5mb")
	if !ok {
		t.Fatal("expected artifact present")
	}
	gotArt.Artifact.Contract.InputSchema["type"] = "mutated"
	if checkArt, _ := st.GetArtifact("sha256:big-5mb"); checkArt.Artifact.Contract.InputSchema["type"] != "object" {
		t.Fatal("MemoryWALStore GetArtifact leaked mutable map reference")
	}
	gotSnap, _ := st.GetSnapshot("inc-dc")
	gotSnap.InputPayload["k"] = "mutated"
	if checkSnap, _ := st.GetSnapshot("inc-dc"); checkSnap.InputPayload["k"] != "v" {
		t.Fatal("MemoryWALStore GetSnapshot leaked mutable map reference")
	}

	// 重启重放 >4MB 载荷
	reloaded, err := NewMemoryWALStoreWithOptions(walPath, true)
	if err != nil {
		t.Fatalf("expected >4MB WAL replay success, got %v", err)
	}
	if gotBig, ok := reloaded.GetArtifact("sha256:big-5mb"); !ok || len(gotBig.Artifact.Payload.SourceCode) != len(bigSrc) {
		t.Fatalf("expected 5MB source restored intact, ok=%v len=%d", ok, len(gotBig.Artifact.Payload.SourceCode))
	}

	// 3. 文件中间损坏必须拒绝重启（不得静默 continue 吞错）
	midWAL := filepath.Join(t.TempDir(), "mid.wal")
	sm, err := NewMemoryWALStoreWithOptions(midWAL, true)
	if err != nil {
		t.Fatal(err)
	}
	_ = sm.PutRoute(v1.AliasRoute{AliasURI: "tool:m1@stable", ToolName: "m1", PrimaryHash: "h1", Mode: "direct"})
	raw, _ := os.ReadFile(midWAL)
	badMid := append([]byte(`{"crc32":123,"payload":[{"kind":"route","data":{}}]}`+"\n"), raw...)
	if err := os.WriteFile(midWAL, badMid, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := NewMemoryWALStoreWithOptions(midWAL, true); err == nil {
		t.Fatal("expected error when middle WAL batch frame CRC is corrupted")
	}

	// 4. decodeWALLineEntries 禁止损坏新格式帧跌落旧格式分支，并拒绝 null payload
	for _, bad := range []string{
		`{"crc32":0,"payload":null}`,
		`{"crc32":0,"payload":{}}`,
		`{"payload":[{"kind":"route","data":{}}]}`,
		`{"crc32":123,"kind":"route","data":{"alias_uri":"evil"}}`,
	} {
		if _, err := decodeWALLineEntries([]byte(bad)); err == nil {
			t.Fatalf("expected decodeWALLineEntries to reject %s", bad)
		}
	}

	// 5. readLineBounded 边界测试（恰好 maxBytes 与超限 +1）
	rExact := bufio.NewReader(strings.NewReader("1234\n"))
	line, isEOF, err := readLineBounded(rExact, 5)
	if err != nil || isEOF || string(line) != "1234\n" {
		t.Fatalf("unexpected exact readLineBounded: line=%q isEOF=%v err=%v", string(line), isEOF, err)
	}
	rOver := bufio.NewReader(strings.NewReader("12345\n"))
	if _, _, err := readLineBounded(rOver, 5); err == nil {
		t.Fatal("expected readLineBounded to reject line exceeding maxBytes")
	}
}

func TestMemoryWALFencedOutboxAndCloneHardening(t *testing.T) {
	walPath := filepath.Join(t.TempDir(), "fenced.wal")
	st, err := NewMemoryWALStoreWithOptions(walPath, true)
	if err != nil {
		t.Fatal(err)
	}
	evt := cloudevents.NewEvent(cloudevents.EventArtifactDraftCreated, "test", "sha256:fw1", nil)
	art := v1.ToolArtifact{
		Name:            "tool:fw1",
		ContentHash:     "sha256:fw1",
		ActorRole:       v1.ActorHuman,
		CreatedBy:       "human:alice",
		SideEffectLevel: v1.SideEffectReadOnly,
	}
	clk := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	st.SetClock(func() time.Time { return clk })
	defer st.SetClock(nil)
	if err := st.PutArtifactWithOutboxClaim(ArtifactRecord{Artifact: art, State: model.ArtifactDraft}, &evt, "owner-a", 80*time.Millisecond); err != nil {
		t.Fatalf("PutArtifactWithOutboxClaim: %v", err)
	}
	if st.TryClaimOutboxOwned(evt.ID, "owner-b", time.Second) {
		t.Fatal("owner-b must not steal active pre-claim lease")
	}
	st.ReleaseOutboxClaimOwned(evt.ID, "owner-b")
	if st.TryClaimOutboxOwned(evt.ID, "owner-b", time.Second) {
		t.Fatal("owner-b release must not clear owner-a lease")
	}
	clk = clk.Add(100 * time.Millisecond)
	if !st.TryClaimOutboxOwned(evt.ID, "owner-b", time.Second) {
		t.Fatal("owner-b should acquire expired lease")
	}
	st.ReleaseOutboxClaimOwned(evt.ID, "owner-a")
	if st.TryClaimOutboxOwned(evt.ID, "owner-a", time.Second) {
		t.Fatal("stale owner-a must not release owner-b lease")
	}

	// clone.go: 非 nil 空切片保持非 nil，且扩展类型深拷贝隔离
	if got := cloneSlice([]string{}); got == nil || len(got) != 0 {
		t.Fatalf("expected non-nil empty slice preserved, got nil=%v len=%d", got == nil, len(got))
	}
	if got := cloneSlice([]string(nil)); got != nil {
		t.Fatalf("expected nil slice preserved, got %#v", got)
	}
	origBytes := []byte("abc")
	origInts := []int64{1, 2}
	origBools := []bool{true, false}
	origMaps := []map[string]any{{"k": "v"}}
	origStrMaps := []map[string]string{{"sk": "sv"}}
	origMapSlices := map[string][]string{"tags": {"a", "b"}}
	src := map[string]any{
		"bytes":      origBytes,
		"ints":       origInts,
		"bools":      origBools,
		"maps":       origMaps,
		"str_maps":   origStrMaps,
		"map_slices": origMapSlices,
	}
	cloned := cloneAnyMap(src)
	origBytes[0] = 'Z'
	origInts[0] = 99
	origBools[0] = false
	origMaps[0]["k"] = "mut"
	origStrMaps[0]["sk"] = "mut"
	origMapSlices["tags"][0] = "mut"

	if string(cloned["bytes"].([]byte)) != "abc" {
		t.Fatalf("bytes slice mutated: %q", cloned["bytes"].([]byte))
	}
	if cloned["ints"].([]int64)[0] != 1 {
		t.Fatalf("int64 slice mutated: %v", cloned["ints"])
	}
	if cloned["bools"].([]bool)[0] != true {
		t.Fatalf("bool slice mutated: %v", cloned["bools"])
	}
	if cloned["maps"].([]map[string]any)[0]["k"] != "v" {
		t.Fatalf("[]map[string]any mutated: %v", cloned["maps"])
	}
	if cloned["str_maps"].([]map[string]string)[0]["sk"] != "sv" {
		t.Fatalf("[]map[string]string mutated: %v", cloned["str_maps"])
	}
	if cloned["map_slices"].(map[string][]string)["tags"][0] != "a" {
		t.Fatalf("map[string][]string mutated: %v", cloned["map_slices"])
	}

	// 验证 MemoryWALStore RecordOutboxFailureOwned、UpdateArtifactStateWithOutboxClaim 与空/重复 outbox.ID 校验
	if _, err := st.RecordOutboxFailureOwned(evt.ID, "owner-a", "stale", time.Now().UTC(), 3); !errors.Is(err, ErrOutboxLeaseLost) {
		t.Fatalf("expected ErrOutboxLeaseLost on stale owner fail, got %v", err)
	}
	if recFail, err := st.RecordOutboxFailureOwned(evt.ID, "owner-b", "real", time.Now().UTC(), 3); err != nil || recFail.RetryCount != 1 {
		t.Fatalf("expected owner-b RecordOutboxFailureOwned ok, got rec=%+v err=%v", recFail, err)
	}
	// 失败后租约已释放，owner-a 可立即认领
	if !st.TryClaimOutboxOwned(evt.ID, "owner-a", time.Second) {
		t.Fatal("expected lease cleared after RecordOutboxFailureOwned")
	}
	if err := st.MarkOutboxDispatched(evt.ID); err != nil {
		t.Fatal(err)
	}
	if _, leased := st.outboxLeases[evt.ID]; leased {
		t.Fatal("expected lease cleared after MarkOutboxDispatched")
	}
	// 空 ID 与重复 ID 必须拒绝
	emptyEvt := cloudevents.Event{Type: "t"}
	art2 := v1.ToolArtifact{Name: "tool:fw2", ContentHash: "sha256:fw2", ActorRole: v1.ActorHuman, CreatedBy: "human:a"}
	if err := st.PutArtifactWithOutboxClaim(ArtifactRecord{Artifact: art2, State: model.ArtifactDraft}, &emptyEvt, "o", time.Second); err == nil {
		t.Fatal("expected empty outbox.ID rejected")
	}
	if err := st.PutArtifactWithOutboxClaim(ArtifactRecord{Artifact: art2, State: model.ArtifactDraft}, &evt, "o", time.Second); err == nil {
		t.Fatal("expected duplicate outbox.ID rejected")
	}
	// UpdateArtifactStateWithOutboxClaim 原子预占
	evtU := cloudevents.NewEvent(cloudevents.EventArtifactAuditPassed, "test", "sha256:fw1", nil)
	if _, err := st.UpdateArtifactStateWithOutboxClaim(art.ContentHash, model.ArtifactPendingAudit, nil, &evtU, "upd-owner", time.Second); err != nil {
		t.Fatalf("UpdateArtifactStateWithOutboxClaim: %v", err)
	}
	if st.TryClaimOutboxOwned(evtU.ID, "other", time.Second) {
		t.Fatal("other owner must not steal UpdateArtifactStateWithOutboxClaim lease")
	}

	// clone.go 新增可变类型深拷贝验证
	rawMsg := json.RawMessage(`{"a":1}`)
	mInt := map[string]int{"x": 1}
	mNested := map[string]map[string]any{"n": {"k": "v"}}
	sNested := [][]string{{"p"}}
	ext := map[string]any{"raw": rawMsg, "mint": mInt, "mnested": mNested, "snested": sNested}
	extCp := cloneAnyMap(ext)
	rawMsg[0] = '['
	mInt["x"] = 99
	mNested["n"]["k"] = "mut"
	sNested[0][0] = "mut"
	if string(extCp["raw"].(json.RawMessage)) != `{"a":1}` {
		t.Fatalf("json.RawMessage mutated: %s", string(extCp["raw"].(json.RawMessage)))
	}
	if extCp["mint"].(map[string]int)["x"] != 1 {
		t.Fatalf("map[string]int mutated: %v", extCp["mint"])
	}
	if extCp["mnested"].(map[string]map[string]any)["n"]["k"] != "v" {
		t.Fatalf("nested map mutated: %v", extCp["mnested"])
	}
	if extCp["snested"].([][]string)[0][0] != "p" {
		t.Fatalf("[][]string mutated: %v", extCp["snested"])
	}

	// H2-07: ApprovalStoreExt CAS & RecordAttestation on ArtifactTesting
	ap := v1.ApprovalRequest{ID: "mw-apr-1", ToolName: "tool:mw", Action: "promote_write_tool", Status: "pending"}
	if err := st.PutApproval(ap); err != nil {
		t.Fatal(err)
	}
	ap.Status = "approved"
	if err := st.UpdateApprovalCAS("pending", ap); err != nil {
		t.Fatalf("UpdateApprovalCAS failed: %v", err)
	}
	if err := st.UpdateApprovalCAS("pending", ap); !errors.Is(err, ErrApprovalConflict) {
		t.Fatalf("expected ErrApprovalConflict, got %v", err)
	}
	if got, ok, err := st.GetApprovalErr("mw-apr-1"); err != nil || !ok || got.Status != "approved" {
		t.Fatalf("GetApprovalErr mismatch: ok=%v err=%v ap=%+v", ok, err, got)
	}
	if list, err := st.ListApprovalsErr(); err != nil || len(list) != 1 {
		t.Fatalf("ListApprovalsErr mismatch: err=%v len=%d", err, len(list))
	}
	artT := v1.ToolArtifact{Name: "tool:mwt", ContentHash: "sha256:mwt1", ActorRole: v1.ActorHuman, CreatedBy: "h"}
	if err := st.PutArtifact(ArtifactRecord{Artifact: artT, State: model.ArtifactTesting}, nil); err != nil {
		t.Fatal(err)
	}
	if err := st.RecordAttestation(artT.ContentHash, model.ArtifactTesting, v1.Attestation{ID: "mw-att-1", Verdict: "pending_approval"}); err != nil {
		t.Fatalf("RecordAttestation failed: %v", err)
	}
	if err := st.RecordAttestation(artT.ContentHash, model.ArtifactActive, v1.Attestation{ID: "mw-att-2"}); !errors.Is(err, ErrArtifactTransitionConflict) {
		t.Fatalf("expected ErrArtifactTransitionConflict, got %v", err)
	}
	if err := st.RecordAttestation(artT.ContentHash, model.ArtifactTesting, v1.Attestation{ID: "mw-att-1"}); err == nil {
		t.Fatal("expected duplicate attestation ID rejected")
	}
	if err := st.RecordAttestation(artT.ContentHash, model.ArtifactTesting, v1.Attestation{}); err == nil {
		t.Fatal("expected empty attestation ID rejected")
	}
	if err := st.RecordAttestation(artT.ContentHash, model.ArtifactTesting, v1.Attestation{ID: "mw-att-bad", ContentHash: "sha256:other"}); err == nil {
		t.Fatal("expected mismatched attestation content_hash rejected")
	}

	// H3-01: PutRouteCAS & DeleteRouteWithOutbox
	rEvt := cloudevents.NewEvent(cloudevents.EventRouteBound, "router", "tool:mwcas@stable", nil)
	rt1, err := st.PutRouteCAS(0, v1.AliasRoute{AliasURI: "tool:mwcas@stable", ToolName: "tool:mwcas", PrimaryHash: "h1", Mode: "direct"}, &rEvt, "mw-r1", time.Second)
	if err != nil || rt1.Version != 1 {
		t.Fatalf("PutRouteCAS v1 failed: rt=%+v err=%v", rt1, err)
	}
	if _, err := st.PutRouteCAS(0, rt1, nil, "", 0); !errors.Is(err, ErrRouteConflict) {
		t.Fatalf("expected ErrRouteConflict on duplicate insert, got %v", err)
	}
	rt2, err := st.PutRouteCAS(1, v1.AliasRoute{AliasURI: "tool:mwcas@stable", ToolName: "tool:mwcas", PrimaryHash: "h2", Mode: "direct"}, nil, "", 0)
	if err != nil || rt2.Version != 2 {
		t.Fatalf("PutRouteCAS v2 failed: rt=%+v err=%v", rt2, err)
	}
	if _, err := st.PutRouteCAS(1, rt1, nil, "", 0); !errors.Is(err, ErrRouteConflict) {
		t.Fatalf("expected ErrRouteConflict on stale version, got %v", err)
	}
	delEvt := cloudevents.NewEvent(cloudevents.EventRouteRolledBack, "router", "tool:mwcas@stable", nil)
	if err := st.DeleteRouteWithOutbox("tool:mwcas@stable", &delEvt, "mw-del", time.Second); err != nil {
		t.Fatalf("DeleteRouteWithOutbox failed: %v", err)
	}
	if _, ok := st.GetOutbox(delEvt.ID); !ok {
		t.Fatal("expected delete outbox event persisted")
	}

	// H3-01 审查回归：存量无 version 路由回放默认补为 1、旧 PutRoute 禁回退、删除不存在路由不发 outbox
	legacyRaw := json.RawMessage(`{"alias_uri":"tool:legacy@stable","tool_name":"tool:legacy","primary_hash":"h1","mode":"direct"}`)
	st.applyWALEntryLocked(walEntry{Kind: "route", Data: legacyRaw}, map[string]bool{})
	if leg, ok := st.GetRoute("tool:legacy@stable"); !ok || leg.Version != 1 {
		t.Fatalf("expected legacy route version normalized to 1, ok=%v rt=%+v", ok, leg)
	}
	if _, err := st.PutRouteCAS(1, v1.AliasRoute{AliasURI: "tool:legacy@stable", ToolName: "tool:legacy", PrimaryHash: "h2", Mode: "direct"}, nil, "", 0); err != nil {
		t.Fatalf("expected CAS update on legacy route after normalization, got %v", err)
	}
	if err := st.PutRoute(v1.AliasRoute{AliasURI: "tool:legacy@stable", ToolName: "tool:legacy", PrimaryHash: "h3", Mode: "direct", Version: 1}); err != nil {
		t.Fatal(err)
	}
	if afterPut, _ := st.GetRoute("tool:legacy@stable"); afterPut.Version != 3 {
		t.Fatalf("expected PutRoute to increment version to 3 instead of regressing, got %d", afterPut.Version)
	}
	ghostEvt := cloudevents.NewEvent(cloudevents.EventRouteRolledBack, "router", "tool:ghost@stable", nil)
	if err := st.DeleteRouteWithOutbox("tool:ghost@stable", &ghostEvt, "g", time.Second); err != nil {
		t.Fatal(err)
	}
	if _, ok := st.GetOutbox(ghostEvt.ID); ok {
		t.Fatal("expected deleting non-existent route not to emit outbox event")
	}
}
