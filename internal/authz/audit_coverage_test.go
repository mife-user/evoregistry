package authz

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestAuditLogPersistenceTamperExportAndFiltersCoverage(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "audit.ndjson")
	al, err := NewAuditLog(logPath, 50)
	if err != nil {
		t.Fatalf("NewAuditLog failed: %v", err)
	}
	if err := al.CheckWritable(); err != nil {
		t.Fatalf("CheckWritable failed: %v", err)
	}
	if _, err := al.RecordErr(AuditEntry{
		Namespace:  "ns1",
		ActorID:    "alice",
		ActorRoles: []Role{RoleDeveloper},
		Action:     "artifact.submit",
		Resource:   "=CMD|' /C calc'!A0",
		Outcome:    "allowed",
		Details:    map[string]any{"formula": "=CMD|' /C calc'!A0"},
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := al.RecordErr(AuditEntry{
		Namespace:  "ns2",
		ActorID:    "bob",
		ActorRoles: []Role{RoleViewer},
		Action:     "artifact.read",
		Resource:   "sha256:b1",
		Outcome:    "denied",
	}); err != nil {
		t.Fatal(err)
	}

	// Filters
	if got := al.Query(AuditFilter{Namespace: "ns1", ActorID: "alice", Action: "artifact.submit"}); len(got) != 1 {
		t.Fatalf("expected 1 filtered entry, got %d", len(got))
	}
	if got := al.Query(AuditFilter{AllowedNamespaces: []string{"ns2"}}); len(got) != 1 {
		t.Fatalf("expected 1 ns2 entry, got %d", len(got))
	}
	if got := al.Query(AuditFilter{Limit: 1}); len(got) != 1 {
		t.Fatalf("expected limit 1, got %d", len(got))
	}

	// Export CSV & NDJSON
	var csvBuf, ndBuf bytes.Buffer
	csvRec, err := al.ExportCSV(&csvBuf, AuditFilter{})
	if err != nil || csvRec.Count != 2 || !csvRec.Verified {
		t.Fatalf("ExportCSV failed: rec=%+v err=%v", csvRec, err)
	}
	if !strings.Contains(csvBuf.String(), "'=CMD") {
		t.Errorf("expected CSV formula neutralization prefix '=CMD, got: %s", csvBuf.String())
	}
	ndRec, err := al.ExportNDJSON(&ndBuf, AuditFilter{Namespace: "ns1"})
	if err != nil || ndRec.Count != 1 {
		t.Fatalf("ExportNDJSON failed: rec=%+v err=%v", ndRec, err)
	}
	if err := al.Close(); err != nil {
		t.Fatal(err)
	}

	// Closed log fails closed on CheckWritable
	if err := al.CheckWritable(); err == nil {
		t.Error("expected CheckWritable error on closed log")
	}

	// Reload from disk & verify chain
	al2, err := NewAuditLog(logPath, 50)
	if err != nil {
		t.Fatalf("reload NewAuditLog failed: %v", err)
	}
	if ok, seq, err := al2.VerifyChain(); !ok || err != nil {
		t.Fatalf("expected valid reloaded chain, got ok=%v seq=%d err=%v", ok, seq, err)
	}
	_ = al2.Close()

	// Tamper file -> reload rejects broken hash chain
	raw, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatalf("read audit log failed: %v", err)
	}
	tampered := strings.Replace(string(raw), "allowed", "tampered", 1)
	if err := os.WriteFile(logPath, []byte(tampered), 0o600); err != nil {
		t.Fatalf("write tampered audit log failed: %v", err)
	}
	if alBad, err := NewAuditLog(logPath, 50); err == nil {
		_ = alBad.Close()
		t.Fatal("expected NewAuditLog to reject tampered audit hash chain")
	}

	// VerifyChain on valid & tampered slices + computeAuditHash
	e1 := AuditEntry{Seq: 1, PrevHash: genesisAuditHash, Timestamp: al.entries[0].Timestamp, Namespace: "ns1", ActorID: "a", Action: "x", Outcome: "ok"}
	e1.EntryHash = computeAuditHash(e1)
	if ok, _, err := verifyEntriesSlice([]AuditEntry{e1}); !ok || err != nil {
		t.Fatalf("expected valid slice verification, got ok=%v err=%v", ok, err)
	}
	e1Bad := e1
	e1Bad.Action = "tampered"
	if ok, seq, _ := verifyEntriesSlice([]AuditEntry{e1Bad}); ok || seq != 1 {
		t.Fatalf("expected tampered entry rejected at seq 1, got ok=%v seq=%d", ok, seq)
	}
	e2 := AuditEntry{Seq: 2, PrevHash: "wrong-prev", Namespace: "ns1", ActorID: "a", Action: "y", Outcome: "ok"}
	e2.EntryHash = computeAuditHash(e2)
	if ok, seq, _ := verifyEntriesSlice([]AuditEntry{e1, e2}); ok || seq != 2 {
		t.Fatalf("expected broken prev_hash rejected at seq 2, got ok=%v seq=%d", ok, seq)
	}
}
