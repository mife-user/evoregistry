package egress

import (
	"net/http"
	"testing"
	"time"

	"github.com/evoregistry/evoregistry/internal/store"
	v1 "github.com/evoregistry/evoregistry/pkg/api/v1"
)

func TestVCRStoreAndProxyOptionsCoverage(t *testing.T) {
	st, err := store.NewMemoryWALStore("")
	if err != nil {
		t.Fatal(err)
	}
	vcr := NewPersistentVCRStore(st)
	vcr.Record("GET https://api.example.com/v1?api_key=secret", v1.HTTPExchange{
		RequestMethod:      "GET",
		RequestURL:         "https://api.example.com/v1?api_key=secret",
		RequestHeaders:     map[string]string{"Authorization": "Bearer tok"},
		ResponseStatus:     200,
		ResponseBodySample: `{"ok":true}`,
	})
	vcr.RecordFull("POST https://api.example.com/v2", v1.HTTPExchange{
		RequestMethod:  "POST",
		RequestURL:     "https://api.example.com/v2",
		ResponseStatus: 201,
	}, http.Header{"Set-Cookie": []string{"sid=1"}, "Content-Type": []string{"application/json"}}, []byte(`{"id":1}`))

	cassettes := vcr.ListCassettes()
	if len(cassettes) != 2 {
		t.Fatalf("expected 2 cassettes, got %d", len(cassettes))
	}
	// Reload from persistent store
	vcr2 := NewPersistentVCRStore(st)
	if len(vcr2.ListCassettes()) != 2 {
		t.Fatalf("expected 2 reloaded cassettes, got %d", len(vcr2.ListCassettes()))
	}
	if err := vcr2.Delete("POST https://api.example.com/v2"); err != nil {
		t.Fatalf("Delete cassette failed: %v", err)
	}

	// Proxy functional options
	p := NewTransparentProxy(vcr2,
		WithMaxBodyCapture(4096),
		WithAllowPrivateIPs(true),
		WithBlockLinkLocal(true),
		WithMaxTunnelDuration(5*time.Second),
	)
	if p == nil {
		t.Fatal("expected non-nil proxy")
	}
	// Invalid bind addr returns error cleanly without opening a listener
	if err := p.Start("999.999.999.999:0"); err == nil {
		t.Fatal("expected Start error on invalid bind address")
	}
}
