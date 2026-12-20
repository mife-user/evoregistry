package pgwire

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"database/sql/driver"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestPGWireHelpersAndValidationCoverage(t *testing.T) {
	// ParseDSN error & option variants
	badDSNs := []string{
		"",
		"mysql://u:p@h/db",
		"postgres://u:p@h:99999/db",
		"postgres://u:p@h/db?sslmode=bogus",
	}
	for _, dsn := range badDSNs {
		if _, err := ParseDSN(dsn); err == nil {
			t.Errorf("ParseDSN(%q) expected error, got nil", dsn)
		}
	}
	cfg, err := ParseDSN("postgresql://alice:s3cr3t@db.example.com:5433/evoreg?sslmode=disable&connect_timeout=5&application_name=evo")
	if err != nil {
		t.Fatalf("ParseDSN valid failed: %v", err)
	}
	if cfg.Address() != "db.example.com:5433" {
		t.Errorf("unexpected Address(): %q", cfg.Address())
	}

	// writeCString & parseCStrings
	var buf bytes.Buffer
	if err := writeCString(&buf, "hello"); err != nil || buf.Len() != 6 {
		t.Fatalf("writeCString failed: len=%d err=%v", buf.Len(), err)
	}
	if err := writeCString(&buf, "bad\x00str"); err == nil {
		t.Error("expected NUL byte rejected by writeCString")
	}
	parts := parseCStrings([]byte("a\x00b\x00\x00c\x00"))
	if len(parts) != 3 || parts[0] != "a" || parts[2] != "c" {
		t.Errorf("unexpected parseCStrings: %v", parts)
	}

	// parsePGError
	errPayload := []byte("SERROR\x00C23505\x00Mduplicate key\x00Ddetail here\x00npk_idx\x00\x00")
	pgErr := parsePGError(errPayload)
	if pgErr.Code != "23505" || pgErr.Constraint != "pk_idx" || !strings.Contains(pgErr.Error(), "duplicate key") {
		t.Errorf("unexpected parsePGError: %+v", pgErr)
	}
	if unk := parsePGError([]byte{0}); unk.Message != "unknown server error" {
		t.Errorf("expected unknown server error fallback, got %+v", unk)
	}

	// Conn.CheckNamedValue & IsValid & ResetSession on bad/closed conn
	c := &Conn{cfg: cfg}
	if !c.IsValid() {
		t.Error("expected fresh Conn valid")
	}
	if err := c.CheckNamedValue(&driver.NamedValue{Name: "foo", Value: 1}); err == nil {
		t.Error("expected named parameter rejected")
	}
	for _, v := range []any{nil, true, int64(42), float64(3.14), []byte("b"), "str", time.Now().UTC()} {
		if err := c.CheckNamedValue(&driver.NamedValue{Ordinal: 1, Value: v}); err != nil {
			t.Errorf("CheckNamedValue(%T) failed: %v", v, err)
		}
	}
	c.bad = true
	if c.IsValid() {
		t.Error("expected bad Conn invalid")
	}
	if err := c.ResetSession(context.Background()); err != driver.ErrBadConn {
		t.Errorf("expected ErrBadConn on ResetSession for bad conn, got %v", err)
	}
	if err := c.Close(); err != nil {
		t.Errorf("Close on bad conn failed: %v", err)
	}
	if err := c.Close(); err != nil {
		t.Errorf("idempotent Close failed: %v", err)
	}

	// loadRootCAPool & verifyCertChainOnly
	tmp := t.TempDir()
	if _, err := loadRootCAPool(filepath.Join(tmp, "missing.pem")); err == nil {
		t.Error("expected error loading missing cert")
	}
	badPem := filepath.Join(tmp, "bad.pem")
	_ = os.WriteFile(badPem, []byte("not a pem"), 0o600)
	if _, err := loadRootCAPool(badPem); err == nil {
		t.Error("expected error loading invalid pem")
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "evo-test-ca"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	caPath := filepath.Join(tmp, "ca.pem")
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	if err := os.WriteFile(caPath, caPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	pool, err := loadRootCAPool(caPath)
	if err != nil {
		t.Fatalf("loadRootCAPool valid failed: %v", err)
	}
	if err := verifyCertChainOnly([][]byte{der}, pool); err != nil {
		t.Fatalf("verifyCertChainOnly valid failed: %v", err)
	}
	if err := verifyCertChainOnly(nil, pool); err == nil {
		t.Error("expected error on empty cert chain")
	}
	if err := verifyCertChainOnly([][]byte{[]byte("bad-der")}, pool); err == nil {
		t.Error("expected error on invalid DER")
	}

	// OpenDB / Driver / Connector / Stmt / sanitizeSCRAMErr coverage
	if db, err := OpenDB("postgresql://u:p@127.0.0.1:5432/db?sslmode=disable"); err == nil {
		_ = db.Close()
	}
	if _, err := OpenDB("bad://dsn"); err == nil {
		t.Error("expected OpenDB error on invalid DSN")
	}
	drv := &Driver{}
	if _, err := drv.Open("bad://dsn"); err == nil {
		t.Error("expected Driver.Open error on invalid DSN")
	}
	if _, err := drv.OpenConnector("bad://dsn"); err == nil {
		t.Error("expected Driver.OpenConnector error on invalid DSN")
	}
	connr, err := drv.OpenConnector("postgresql://u:p@127.0.0.1:5432/db?sslmode=disable")
	if err != nil {
		t.Fatalf("OpenConnector valid failed: %v", err)
	}
	if connr.Driver() == nil {
		t.Error("expected non-nil Driver() from connector")
	}
	stObj := &pgStmt{conn: c, query: "SELECT 1"}
	if stObj.NumInput() != -1 {
		t.Errorf("expected NumInput -1, got %d", stObj.NumInput())
	}
	if _, err := stObj.Exec([]driver.Value{int64(1)}); err == nil {
		t.Error("expected Exec error on closed conn")
	}
	if _, err := stObj.Query([]driver.Value{int64(1)}); err == nil {
		t.Error("expected Query error on closed conn")
	}
	if _, err := stObj.ExecContext(context.Background(), nil); err == nil {
		t.Error("expected ExecContext error on closed conn")
	}
	if _, err := stObj.QueryContext(context.Background(), nil); err == nil {
		t.Error("expected QueryContext error on closed conn")
	}
	_ = stObj.Close()
	if _, err := c.Prepare("SELECT 1"); err != nil {
		t.Logf("Prepare returned %v", err)
	}
	if _, err := c.PrepareContext(context.Background(), "SELECT 1"); err != nil {
		t.Logf("PrepareContext returned %v", err)
	}
	if _, err := c.Begin(); err == nil {
		t.Error("expected Begin error on closed conn")
	}
	_ = valuesToNamed([]driver.Value{int64(1), "a"})
	_ = sanitizeSCRAMErr("invalid\r\nerror\x00" + strings.Repeat("x", 300))
	_ = sanitizeSCRAMErr("clean error")
}
