package cluster

import (
	"crypto/subtle"
	"encoding/json"
	"net/http"
	"strings"
	"time"

	"github.com/evoregistry/evoregistry/internal/model"
	"github.com/evoregistry/evoregistry/internal/runtime"
	"github.com/evoregistry/evoregistry/internal/store"
	v1 "github.com/evoregistry/evoregistry/pkg/api/v1"
	"github.com/evoregistry/evoregistry/pkg/cloudevents"
)

const maxInternalBodyBytes = 2 << 20 // 2 MiB

// putArtifactReq 是 POST /v1/internal/store/artifacts 的请求体。
type putArtifactReq struct {
	Record     store.ArtifactRecord `json:"record"`
	Outbox     *cloudevents.Event   `json:"outbox,omitempty"`
	ClaimOwner string               `json:"claim_owner,omitempty"`
	ClaimTTLMS int64                `json:"claim_ttl_ms,omitempty"`
}

// updateArtifactStateReq 是 POST /v1/internal/store/artifacts/{hash}/state 的请求体。
type updateArtifactStateReq struct {
	To         model.ArtifactState `json:"to"`
	Att        *v1.Attestation     `json:"attestation,omitempty"`
	Outbox     *cloudevents.Event  `json:"outbox,omitempty"`
	ClaimOwner string              `json:"claim_owner,omitempty"`
	ClaimTTLMS int64               `json:"claim_ttl_ms,omitempty"`
}

// outboxFailureReq 是 POST /v1/internal/store/outbox/{id}/fail 的请求体。
type outboxFailureReq struct {
	LastError   string    `json:"last_error"`
	NextAttempt time.Time `json:"next_attempt"`
	MaxRetries  int       `json:"max_retries"`
	OwnerToken  string    `json:"owner_token,omitempty"`
}

// outboxClaimReq 是 POST /v1/internal/store/outbox/{id}/claim 的请求体。
type outboxClaimReq struct {
	TTLMS      int64  `json:"ttl_ms"`
	OwnerToken string `json:"owner_token,omitempty"`
}

// outboxReleaseReq 是 POST /v1/internal/store/outbox/{id}/release 的请求体。
type outboxReleaseReq struct {
	OwnerToken string `json:"owner_token,omitempty"`
}

// approvalCASReq 是 PUT /v1/internal/store/approvals/{id}/cas 的请求体。
type approvalCASReq struct {
	ExpectedStatus string             `json:"expected_status"`
	Approval       v1.ApprovalRequest `json:"approval"`
}

// recordAttestationReq 是 POST /v1/internal/store/artifacts/{hash}/attestations 的请求体。
type recordAttestationReq struct {
	ExpectedState model.ArtifactState `json:"expected_state,omitempty"`
	Attestation   v1.Attestation      `json:"attestation"`
}

// putRouteCASReq 是 PUT /v1/internal/store/routes/cas 的请求体。
type putRouteCASReq struct {
	ExpectedVersion int64              `json:"expected_version"`
	Route           v1.AliasRoute      `json:"route"`
	Outbox          *cloudevents.Event `json:"outbox,omitempty"`
	ClaimOwner      string             `json:"claim_owner,omitempty"`
	ClaimTTLMS      int64              `json:"claim_ttl_ms,omitempty"`
}

// putEvolutionRunCASReq 是 PUT /v1/internal/store/evolution-runs/cas 的请求体。
type putEvolutionRunCASReq struct {
	ExpectedVersion int64           `json:"expected_version"`
	Run             v1.EvolutionRun `json:"run"`
}

// deleteRouteOutboxReq 是 POST /v1/internal/store/routes/delete 的请求体。
type deleteRouteOutboxReq struct {
	AliasURI   string             `json:"alias_uri"`
	Outbox     *cloudevents.Event `json:"outbox,omitempty"`
	ClaimOwner string             `json:"claim_owner,omitempty"`
	ClaimTTLMS int64              `json:"claim_ttl_ms,omitempty"`
}

// executeToolReq 是 POST /v1/execute 的请求体。
type executeToolReq struct {
	Artifact v1.ToolArtifact `json:"artifact"`
	Input    map[string]any  `json:"input,omitempty"`
}

// recordTelemetryReq 是 POST /v1/telemetry/record 的请求体。
type recordTelemetryReq struct {
	AliasURI    string                  `json:"alias_uri"`
	ToolName    string                  `json:"tool_name"`
	ContentHash string                  `json:"content_hash"`
	IsCandidate bool                    `json:"is_candidate"`
	Input       map[string]any          `json:"input,omitempty"`
	Result      runtime.ExecutionResult `json:"result"`
}

// subscribeWebhookReq 是 POST /v1/internal/events/subscribe 的请求体。
type subscribeWebhookReq struct {
	URL        string   `json:"url"`
	EventTypes []string `json:"event_types,omitempty"`
	TTLSeconds int      `json:"ttl_seconds,omitempty"`
}

func authorizeBearer(w http.ResponseWriter, r *http.Request, expectedToken string, allowInsecure bool) bool {
	expected := strings.TrimSpace(expectedToken)
	if expected == "" {
		if allowInsecure {
			return true
		}
		writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "internal token is not configured (fail-closed)"})
		return false
	}
	auth := strings.TrimSpace(r.Header.Get("Authorization"))
	const prefix = "Bearer "
	if len(auth) <= len(prefix) || !strings.EqualFold(auth[:len(prefix)], prefix) {
		writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "missing bearer internal token"})
		return false
	}
	provided := strings.TrimSpace(auth[len(prefix):])
	if subtle.ConstantTimeCompare([]byte(provided), []byte(expected)) != 1 {
		writeJSON(w, http.StatusForbidden, map[string]any{"error": "invalid internal token"})
		return false
	}
	return true
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}
