package cluster

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/evoregistry/evoregistry/internal/events"
	"github.com/evoregistry/evoregistry/internal/model"
	"github.com/evoregistry/evoregistry/internal/runtime"
	"github.com/evoregistry/evoregistry/internal/store"
	v1 "github.com/evoregistry/evoregistry/pkg/api/v1"
	"github.com/evoregistry/evoregistry/pkg/cloudevents"
)

type httpCaller struct {
	baseURL string
	token   string
	client  *http.Client
}

func newHTTPCaller(baseURL, token string, client *http.Client) httpCaller {
	var safeClient *http.Client
	if client == nil {
		safeClient = &http.Client{Timeout: 15 * time.Second}
	} else {
		cp := *client
		safeClient = &cp
	}
	// 禁止跟随 3xx 重定向，防止 Authorization: Bearer 内部令牌跨跳泄漏
	safeClient.CheckRedirect = func(_ *http.Request, _ []*http.Request) error {
		return http.ErrUseLastResponse
	}
	return httpCaller{
		baseURL: strings.TrimRight(strings.TrimSpace(baseURL), "/"),
		token:   strings.TrimSpace(token),
		client:  safeClient,
	}
}

func (c httpCaller) doJSON(ctx context.Context, method, path string, reqBody any, respBody any) (int, string, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	var bodyReader io.Reader
	if reqBody != nil {
		raw, err := json.Marshal(reqBody)
		if err != nil {
			return 0, "", err
		}
		bodyReader = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.baseURL+path, bodyReader)
	if err != nil {
		return 0, "", err
	}
	if reqBody != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if c.token != "" {
		req.Header.Set("Authorization", "Bearer "+c.token)
	}
	resp, err := c.client.Do(req)
	if err != nil {
		return 0, "", err
	}
	defer resp.Body.Close()

	const maxRespBytes = 16 << 20
	rawResp, err := io.ReadAll(io.LimitReader(resp.Body, maxRespBytes+1))
	if err != nil {
		return resp.StatusCode, "", err
	}
	if len(rawResp) > maxRespBytes {
		return resp.StatusCode, "", fmt.Errorf("response body exceeds %d bytes limit", maxRespBytes)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		var errPayload struct {
			Error string `json:"error"`
		}
		_ = json.Unmarshal(rawResp, &errPayload)
		msg := errPayload.Error
		if msg == "" {
			msg = strings.TrimSpace(string(rawResp))
		}
		return resp.StatusCode, msg, fmt.Errorf("http %d: %s", resp.StatusCode, msg)
	}
	if respBody != nil && len(bytes.TrimSpace(rawResp)) > 0 {
		if err := json.Unmarshal(rawResp, respBody); err != nil {
			return resp.StatusCode, "", err
		}
	}
	return resp.StatusCode, "", nil
}

// RemoteStore 通过 Core 内部 HTTP RPC 接口实现完整 store.Store 契约。
type RemoteStore struct {
	caller httpCaller
}

// NewRemoteStore 创建连接目标 Core 服务的远程存储客户端。
func NewRemoteStore(coreURL, internalToken string, client *http.Client) *RemoteStore {
	return &RemoteStore{caller: newHTTPCaller(coreURL, internalToken, client)}
}

func (s *RemoteStore) PutArtifact(rec store.ArtifactRecord, outbox *cloudevents.Event) error {
	return s.PutArtifactWithOutboxClaim(rec, outbox, "", 0)
}

func durationToClaimTTLMS(ttl time.Duration) int64 {
	if ttl <= 0 {
		return 0
	}
	ms := ttl.Milliseconds()
	if ms == 0 {
		return 1
	}
	return ms
}

func (s *RemoteStore) PutArtifactWithOutboxClaim(rec store.ArtifactRecord, outbox *cloudevents.Event, ownerToken string, ttl time.Duration) error {
	_, _, err := s.caller.doJSON(context.Background(), http.MethodPost, "/v1/internal/store/artifacts", putArtifactReq{
		Record:     rec,
		Outbox:     outbox,
		ClaimOwner: strings.TrimSpace(ownerToken),
		ClaimTTLMS: durationToClaimTTLMS(ttl),
	}, nil)
	return err
}

func (s *RemoteStore) GetArtifact(contentHash string) (store.ArtifactRecord, bool) {
	rec, ok, err := s.GetArtifactErr(contentHash)
	if err != nil || !ok {
		return store.ArtifactRecord{}, false
	}
	return rec, true
}

// GetArtifactErr 查询制品并透传传输/认证/5xx 错误，避免调用方混淆「不存在」与「控制面故障」。
func (s *RemoteStore) GetArtifactErr(contentHash string) (store.ArtifactRecord, bool, error) {
	if strings.TrimSpace(contentHash) == "" {
		return store.ArtifactRecord{}, false, nil
	}
	var rec store.ArtifactRecord
	status, _, err := s.caller.doJSON(context.Background(), http.MethodGet, "/v1/internal/store/artifacts/"+url.PathEscape(contentHash), nil, &rec)
	if status == http.StatusNotFound {
		return store.ArtifactRecord{}, false, nil
	}
	if err != nil {
		return store.ArtifactRecord{}, false, err
	}
	return rec, true, nil
}

func (s *RemoteStore) ListArtifacts() []store.ArtifactRecord {
	var resp struct {
		Artifacts []store.ArtifactRecord `json:"artifacts"`
	}
	if _, _, err := s.caller.doJSON(context.Background(), http.MethodGet, "/v1/internal/store/artifacts", nil, &resp); err != nil {
		return nil
	}
	return resp.Artifacts
}

func (s *RemoteStore) UpdateArtifactState(contentHash string, to model.ArtifactState, att *v1.Attestation, outbox *cloudevents.Event) (store.ArtifactRecord, error) {
	return s.UpdateArtifactStateWithOutboxClaim(contentHash, to, att, outbox, "", 0)
}

func (s *RemoteStore) UpdateArtifactStateWithOutboxClaim(contentHash string, to model.ArtifactState, att *v1.Attestation, outbox *cloudevents.Event, ownerToken string, ttl time.Duration) (store.ArtifactRecord, error) {
	if strings.TrimSpace(contentHash) == "" {
		return store.ArtifactRecord{}, errors.New("content_hash is required")
	}
	var rec store.ArtifactRecord
	status, msg, err := s.caller.doJSON(context.Background(), http.MethodPost, "/v1/internal/store/artifacts/"+url.PathEscape(contentHash)+"/state", updateArtifactStateReq{
		To:         to,
		Att:        att,
		Outbox:     outbox,
		ClaimOwner: strings.TrimSpace(ownerToken),
		ClaimTTLMS: durationToClaimTTLMS(ttl),
	}, &rec)
	if err != nil {
		if status == http.StatusConflict {
			return store.ArtifactRecord{}, fmt.Errorf("%w: %s", store.ErrArtifactTransitionConflict, msg)
		}
		return store.ArtifactRecord{}, err
	}
	return rec, nil
}

func (s *RemoteStore) RecordAttestation(contentHash string, expectedState model.ArtifactState, att v1.Attestation) error {
	if strings.TrimSpace(contentHash) == "" {
		return errors.New("content_hash is required")
	}
	status, msg, err := s.caller.doJSON(context.Background(), http.MethodPost, "/v1/internal/store/artifacts/"+url.PathEscape(contentHash)+"/attestations", recordAttestationReq{
		ExpectedState: expectedState,
		Attestation:   att,
	}, nil)
	if err != nil {
		if status == http.StatusConflict {
			return fmt.Errorf("%w: %s", store.ErrArtifactTransitionConflict, msg)
		}
		return err
	}
	return nil
}

func (s *RemoteStore) ListAttestations(contentHash string) []v1.Attestation {
	if strings.TrimSpace(contentHash) == "" {
		return nil
	}
	var resp struct {
		Attestations []v1.Attestation `json:"attestations"`
	}
	if _, _, err := s.caller.doJSON(context.Background(), http.MethodGet, "/v1/internal/store/artifacts/"+url.PathEscape(contentHash)+"/attestations", nil, &resp); err != nil {
		return nil
	}
	return resp.Attestations
}

func (s *RemoteStore) PutRoute(route v1.AliasRoute) error {
	_, _, err := s.caller.doJSON(context.Background(), http.MethodPut, "/v1/internal/store/routes", route, nil)
	return err
}

func (s *RemoteStore) PutRouteCAS(expectedVersion int64, route v1.AliasRoute, outbox *cloudevents.Event, ownerToken string, ttl time.Duration) (v1.AliasRoute, error) {
	if strings.TrimSpace(route.AliasURI) == "" {
		return v1.AliasRoute{}, errors.New("route alias_uri is required")
	}
	var updated v1.AliasRoute
	status, msg, err := s.caller.doJSON(context.Background(), http.MethodPut, "/v1/internal/store/routes/cas", putRouteCASReq{
		ExpectedVersion: expectedVersion,
		Route:           route,
		Outbox:          outbox,
		ClaimOwner:      strings.TrimSpace(ownerToken),
		ClaimTTLMS:      durationToClaimTTLMS(ttl),
	}, &updated)
	if err != nil {
		if status == http.StatusConflict {
			return v1.AliasRoute{}, fmt.Errorf("%w: %s", store.ErrRouteConflict, msg)
		}
		return v1.AliasRoute{}, err
	}
	return updated, nil
}

func (s *RemoteStore) DeleteRouteWithOutbox(aliasURI string, outbox *cloudevents.Event, ownerToken string, ttl time.Duration) error {
	if strings.TrimSpace(aliasURI) == "" {
		return nil
	}
	_, _, err := s.caller.doJSON(context.Background(), http.MethodPost, "/v1/internal/store/routes/delete", deleteRouteOutboxReq{
		AliasURI:   aliasURI,
		Outbox:     outbox,
		ClaimOwner: strings.TrimSpace(ownerToken),
		ClaimTTLMS: durationToClaimTTLMS(ttl),
	}, nil)
	return err
}

func (s *RemoteStore) GetRoute(aliasURI string) (v1.AliasRoute, bool) {
	rt, ok, err := s.GetRouteErr(aliasURI)
	if err != nil || !ok {
		return v1.AliasRoute{}, false
	}
	return rt, true
}

// GetRouteErr 区分 404 未找到与传输/服务端错误，避免 Router 回退陈旧快照覆盖最新路由。
func (s *RemoteStore) GetRouteErr(aliasURI string) (v1.AliasRoute, bool, error) {
	if strings.TrimSpace(aliasURI) == "" {
		return v1.AliasRoute{}, false, nil
	}
	var rt v1.AliasRoute
	status, _, err := s.caller.doJSON(context.Background(), http.MethodGet, "/v1/internal/store/routes/by-uri?uri="+url.QueryEscape(aliasURI), nil, &rt)
	if status == http.StatusNotFound {
		return v1.AliasRoute{}, false, nil
	}
	if err != nil {
		return v1.AliasRoute{}, false, err
	}
	return rt, true, nil
}

func (s *RemoteStore) ListRoutes() []v1.AliasRoute {
	routes, err := s.ListRoutesErr()
	if err != nil {
		return nil
	}
	return routes
}

// ListRoutesErr 区分空路由与传输/服务端错误，避免 Core 短暂不可达清空 Router 快照。
func (s *RemoteStore) ListRoutesErr() ([]v1.AliasRoute, error) {
	var resp struct {
		Routes []v1.AliasRoute `json:"routes"`
	}
	if _, _, err := s.caller.doJSON(context.Background(), http.MethodGet, "/v1/internal/store/routes", nil, &resp); err != nil {
		return nil, err
	}
	return resp.Routes, nil
}

func (s *RemoteStore) PutSnapshot(snap v1.ForensicSnapshot) error {
	_, _, err := s.caller.doJSON(context.Background(), http.MethodPost, "/v1/internal/store/snapshots", snap, nil)
	return err
}

func (s *RemoteStore) GetSnapshot(incidentID string) (v1.ForensicSnapshot, bool) {
	if strings.TrimSpace(incidentID) == "" {
		return v1.ForensicSnapshot{}, false
	}
	var snap v1.ForensicSnapshot
	status, _, err := s.caller.doJSON(context.Background(), http.MethodGet, "/v1/internal/store/snapshots/"+url.PathEscape(incidentID), nil, &snap)
	if err != nil || status == http.StatusNotFound {
		return v1.ForensicSnapshot{}, false
	}
	return snap, true
}

func (s *RemoteStore) LatestSnapshotForHash(failedHash string) (v1.ForensicSnapshot, bool) {
	if strings.TrimSpace(failedHash) == "" {
		return v1.ForensicSnapshot{}, false
	}
	var snap v1.ForensicSnapshot
	status, _, err := s.caller.doJSON(context.Background(), http.MethodGet, "/v1/internal/store/snapshots/latest?hash="+url.QueryEscape(failedHash), nil, &snap)
	if err != nil || status == http.StatusNotFound {
		return v1.ForensicSnapshot{}, false
	}
	return snap, true
}

func (s *RemoteStore) ListSnapshots() []v1.ForensicSnapshot {
	var resp struct {
		Snapshots []v1.ForensicSnapshot `json:"snapshots"`
	}
	if _, _, err := s.caller.doJSON(context.Background(), http.MethodGet, "/v1/internal/store/snapshots", nil, &resp); err != nil {
		return nil
	}
	return resp.Snapshots
}

func (s *RemoteStore) PutEvolutionRun(run v1.EvolutionRun) error {
	_, _, err := s.caller.doJSON(context.Background(), http.MethodPut, "/v1/internal/store/evolution-runs", run, nil)
	return err
}

func (s *RemoteStore) PutEvolutionRunCAS(expectedVersion int64, run v1.EvolutionRun) (v1.EvolutionRun, error) {
	if strings.TrimSpace(run.RunID) == "" {
		return v1.EvolutionRun{}, errors.New("evolution run_id is required")
	}
	var updated v1.EvolutionRun
	status, msg, err := s.caller.doJSON(context.Background(), http.MethodPut, "/v1/internal/store/evolution-runs/cas", putEvolutionRunCASReq{
		ExpectedVersion: expectedVersion,
		Run:             run,
	}, &updated)
	if err != nil {
		if status == http.StatusConflict {
			return v1.EvolutionRun{}, fmt.Errorf("%w: %s", store.ErrEvolutionRunConflict, msg)
		}
		return v1.EvolutionRun{}, err
	}
	return updated, nil
}

func (s *RemoteStore) GetEvolutionRun(runID string) (v1.EvolutionRun, bool) {
	if strings.TrimSpace(runID) == "" {
		return v1.EvolutionRun{}, false
	}
	var run v1.EvolutionRun
	status, _, err := s.caller.doJSON(context.Background(), http.MethodGet, "/v1/internal/store/evolution-runs/"+url.PathEscape(runID), nil, &run)
	if err != nil || status == http.StatusNotFound {
		return v1.EvolutionRun{}, false
	}
	return run, true
}

func (s *RemoteStore) ListEvolutionRuns() []v1.EvolutionRun {
	var resp struct {
		Runs []v1.EvolutionRun `json:"evolution_runs"`
	}
	if _, _, err := s.caller.doJSON(context.Background(), http.MethodGet, "/v1/internal/store/evolution-runs", nil, &resp); err != nil {
		return nil
	}
	return resp.Runs
}

func (s *RemoteStore) PutSkill(skill v1.SkillSpec) error {
	_, _, err := s.caller.doJSON(context.Background(), http.MethodPut, "/v1/internal/store/skills", skill, nil)
	return err
}

func (s *RemoteStore) GetSkill(name string) (v1.SkillSpec, bool) {
	if strings.TrimSpace(name) == "" {
		return v1.SkillSpec{}, false
	}
	var sk v1.SkillSpec
	status, _, err := s.caller.doJSON(context.Background(), http.MethodGet, "/v1/internal/store/skills/"+url.PathEscape(name), nil, &sk)
	if err != nil || status == http.StatusNotFound {
		return v1.SkillSpec{}, false
	}
	return sk, true
}

func (s *RemoteStore) ListSkills() []v1.SkillSpec {
	var resp struct {
		Skills []v1.SkillSpec `json:"skills"`
	}
	if _, _, err := s.caller.doJSON(context.Background(), http.MethodGet, "/v1/internal/store/skills", nil, &resp); err != nil {
		return nil
	}
	return resp.Skills
}

func (s *RemoteStore) ListOutbox() []store.OutboxRecord {
	var resp struct {
		Records []store.OutboxRecord `json:"records"`
	}
	if _, _, err := s.caller.doJSON(context.Background(), http.MethodGet, "/v1/internal/store/outbox", nil, &resp); err != nil {
		return nil
	}
	return resp.Records
}

func (s *RemoteStore) GetOutbox(eventID string) (store.OutboxRecord, bool) {
	if strings.TrimSpace(eventID) == "" {
		return store.OutboxRecord{}, false
	}
	var rec store.OutboxRecord
	status, _, err := s.caller.doJSON(context.Background(), http.MethodGet, "/v1/internal/store/outbox/"+url.PathEscape(eventID), nil, &rec)
	if err != nil || status == http.StatusNotFound {
		return store.OutboxRecord{}, false
	}
	return rec, true
}

func (s *RemoteStore) ListPendingOutbox(now time.Time) []store.OutboxRecord {
	var resp struct {
		Records []store.OutboxRecord `json:"records"`
	}
	if _, _, err := s.caller.doJSON(context.Background(), http.MethodGet, "/v1/internal/store/outbox/pending?now="+url.QueryEscape(now.UTC().Format(time.RFC3339Nano)), nil, &resp); err != nil {
		return nil
	}
	return resp.Records
}

func (s *RemoteStore) TryClaimOutbox(eventID string, ttl time.Duration) bool {
	return s.TryClaimOutboxOwned(eventID, "", ttl)
}

func (s *RemoteStore) TryClaimOutboxOwned(eventID, ownerToken string, ttl time.Duration) bool {
	var resp struct {
		Claimed bool `json:"claimed"`
	}
	_, _, err := s.caller.doJSON(context.Background(), http.MethodPost, "/v1/internal/store/outbox/"+url.PathEscape(eventID)+"/claim", outboxClaimReq{
		TTLMS:      durationToClaimTTLMS(ttl),
		OwnerToken: strings.TrimSpace(ownerToken),
	}, &resp)
	return err == nil && resp.Claimed
}

func (s *RemoteStore) ReleaseOutboxClaim(eventID string) {
	_, _, _ = s.caller.doJSON(context.Background(), http.MethodPost, "/v1/internal/store/outbox/"+url.PathEscape(eventID)+"/release", nil, nil)
}

func (s *RemoteStore) ReleaseOutboxClaimOwned(eventID, ownerToken string) {
	tok := strings.TrimSpace(ownerToken)
	if eventID == "" || tok == "" {
		return
	}
	_, _, _ = s.caller.doJSON(context.Background(), http.MethodPost, "/v1/internal/store/outbox/"+url.PathEscape(eventID)+"/release", outboxReleaseReq{OwnerToken: tok}, nil)
}

func (s *RemoteStore) MarkOutboxDispatched(eventID string) error {
	_, _, err := s.caller.doJSON(context.Background(), http.MethodPost, "/v1/internal/store/outbox/"+url.PathEscape(eventID)+"/dispatched", nil, nil)
	return err
}

func (s *RemoteStore) RecordOutboxFailure(eventID, lastErr string, nextAttempt time.Time, maxRetries int) (store.OutboxRecord, error) {
	return s.RecordOutboxFailureOwned(eventID, "", lastErr, nextAttempt, maxRetries)
}

func (s *RemoteStore) RecordOutboxFailureOwned(eventID, ownerToken, lastErr string, nextAttempt time.Time, maxRetries int) (store.OutboxRecord, error) {
	var rec store.OutboxRecord
	status, msg, err := s.caller.doJSON(context.Background(), http.MethodPost, "/v1/internal/store/outbox/"+url.PathEscape(eventID)+"/fail", outboxFailureReq{
		LastError:   lastErr,
		NextAttempt: nextAttempt,
		MaxRetries:  maxRetries,
		OwnerToken:  strings.TrimSpace(ownerToken),
	}, &rec)
	if err != nil {
		if status == http.StatusConflict {
			return store.OutboxRecord{}, fmt.Errorf("%w: %s", store.ErrOutboxLeaseLost, msg)
		}
		return store.OutboxRecord{}, err
	}
	return rec, nil
}

func (s *RemoteStore) RequeueDeadLetter(eventID string) (store.OutboxRecord, error) {
	var rec store.OutboxRecord
	_, _, err := s.caller.doJSON(context.Background(), http.MethodPost, "/v1/internal/store/outbox/"+url.PathEscape(eventID)+"/requeue", nil, &rec)
	return rec, err
}

func (s *RemoteStore) PutVCRCassette(c v1.VCRCassette) error {
	_, _, err := s.caller.doJSON(context.Background(), http.MethodPut, "/v1/internal/store/vcr", c, nil)
	return err
}

func (s *RemoteStore) GetVCRCassette(key string) (v1.VCRCassette, bool) {
	if strings.TrimSpace(key) == "" {
		return v1.VCRCassette{}, false
	}
	var c v1.VCRCassette
	status, _, err := s.caller.doJSON(context.Background(), http.MethodGet, "/v1/internal/store/vcr/by-key?key="+url.QueryEscape(key), nil, &c)
	if err != nil || status == http.StatusNotFound {
		return v1.VCRCassette{}, false
	}
	return c, true
}

func (s *RemoteStore) ListVCRCassettes() []v1.VCRCassette {
	var resp struct {
		Cassettes []v1.VCRCassette `json:"cassettes"`
	}
	if _, _, err := s.caller.doJSON(context.Background(), http.MethodGet, "/v1/internal/store/vcr", nil, &resp); err != nil {
		return nil
	}
	return resp.Cassettes
}

func (s *RemoteStore) DeleteVCRCassette(key string) error {
	if strings.TrimSpace(key) == "" {
		return nil
	}
	_, _, err := s.caller.doJSON(context.Background(), http.MethodDelete, "/v1/internal/store/vcr/by-key?key="+url.QueryEscape(key), nil, nil)
	return err
}

func (s *RemoteStore) PutApproval(req v1.ApprovalRequest) error {
	_, _, err := s.caller.doJSON(context.Background(), http.MethodPut, "/v1/internal/store/approvals", req, nil)
	return err
}

func (s *RemoteStore) GetApproval(id string) (v1.ApprovalRequest, bool) {
	ap, ok, err := s.GetApprovalErr(id)
	if err != nil || !ok {
		return v1.ApprovalRequest{}, false
	}
	return ap, true
}

func (s *RemoteStore) GetApprovalErr(id string) (v1.ApprovalRequest, bool, error) {
	if strings.TrimSpace(id) == "" {
		return v1.ApprovalRequest{}, false, nil
	}
	var ap v1.ApprovalRequest
	status, _, err := s.caller.doJSON(context.Background(), http.MethodGet, "/v1/internal/store/approvals/"+url.PathEscape(id), nil, &ap)
	if status == http.StatusNotFound && err != nil && strings.HasPrefix(err.Error(), "http 404") {
		return v1.ApprovalRequest{}, false, nil
	}
	if err != nil {
		return v1.ApprovalRequest{}, false, err
	}
	return ap, true, nil
}

func (s *RemoteStore) ListApprovals() []v1.ApprovalRequest {
	out, err := s.ListApprovalsErr()
	if err != nil {
		return nil
	}
	return out
}

func (s *RemoteStore) ListApprovalsErr() ([]v1.ApprovalRequest, error) {
	var resp struct {
		Approvals []v1.ApprovalRequest `json:"approvals"`
	}
	if _, _, err := s.caller.doJSON(context.Background(), http.MethodGet, "/v1/internal/store/approvals", nil, &resp); err != nil {
		return nil, err
	}
	return resp.Approvals, nil
}

func (s *RemoteStore) UpdateApprovalCAS(expectedStatus string, updated v1.ApprovalRequest) error {
	if strings.TrimSpace(updated.ID) == "" {
		return errors.New("approval id is required")
	}
	if strings.TrimSpace(expectedStatus) == "" {
		return errors.New("expected approval status is required")
	}
	if strings.TrimSpace(updated.Status) == "" {
		return errors.New("approval status is required")
	}
	status, msg, err := s.caller.doJSON(context.Background(), http.MethodPut, "/v1/internal/store/approvals/"+url.PathEscape(updated.ID)+"/cas", approvalCASReq{
		ExpectedStatus: expectedStatus,
		Approval:       updated,
	}, nil)
	if err != nil {
		if status == http.StatusConflict {
			return fmt.Errorf("%w: %s", store.ErrApprovalConflict, msg)
		}
		return err
	}
	return nil
}

func (s *RemoteStore) DeleteArtifact(contentHash string) error {
	if strings.TrimSpace(contentHash) == "" {
		return nil
	}
	_, _, err := s.caller.doJSON(context.Background(), http.MethodDelete, "/v1/internal/store/artifacts/"+url.PathEscape(contentHash), nil, nil)
	return err
}

func (s *RemoteStore) DeleteRoute(aliasURI string) error {
	if strings.TrimSpace(aliasURI) == "" {
		return nil
	}
	_, _, err := s.caller.doJSON(context.Background(), http.MethodDelete, "/v1/internal/store/routes/by-uri?alias_uri="+url.QueryEscape(aliasURI), nil, nil)
	return err
}

func (s *RemoteStore) DeleteSkill(name string) error {
	if strings.TrimSpace(name) == "" {
		return nil
	}
	_, _, err := s.caller.doJSON(context.Background(), http.MethodDelete, "/v1/internal/store/skills/"+url.PathEscape(name), nil, nil)
	return err
}

func (s *RemoteStore) DeleteSnapshot(incidentID string) error {
	if strings.TrimSpace(incidentID) == "" {
		return nil
	}
	_, _, err := s.caller.doJSON(context.Background(), http.MethodDelete, "/v1/internal/store/snapshots/"+url.PathEscape(incidentID), nil, nil)
	return err
}

func (s *RemoteStore) DeleteEvolutionRun(runID string) error {
	if strings.TrimSpace(runID) == "" {
		return nil
	}
	_, _, err := s.caller.doJSON(context.Background(), http.MethodDelete, "/v1/internal/store/runs/"+url.PathEscape(runID), nil, nil)
	return err
}

func (s *RemoteStore) DeleteApproval(id string) error {
	if strings.TrimSpace(id) == "" {
		return nil
	}
	_, _, err := s.caller.doJSON(context.Background(), http.MethodDelete, "/v1/internal/store/approvals/"+url.PathEscape(id), nil, nil)
	return err
}

func (s *RemoteStore) DeleteOutbox(eventID string) error {
	if strings.TrimSpace(eventID) == "" {
		return nil
	}
	_, _, err := s.caller.doJSON(context.Background(), http.MethodDelete, "/v1/internal/store/outbox/"+url.PathEscape(eventID), nil, nil)
	return err
}

// RemoteEventBus 通过 Core Webhook 订阅与远程发布实现微服务间 events.EventBus。
type RemoteEventBus struct {
	caller       httpCaller
	advertiseURL string
	inbound      *events.WebhookBus
}

// NewRemoteEventBus 创建远程事件总线客户端（内置入站 WebhookBus 接收 Core 推送）。
func NewRemoteEventBus(coreURL, advertiseIngestURL, internalToken, webhookSecret, nodeID string, client *http.Client) (*RemoteEventBus, error) {
	return NewRemoteEventBusWithOptions(coreURL, advertiseIngestURL, internalToken, webhookSecret, nodeID, false, true, client)
}

// NewRemoteEventBusWithOptions 支持显式开启 RequireSecret 与 BlockLinkLocal（非 dev 集群模式必须开启）。
func NewRemoteEventBusWithOptions(coreURL, advertiseIngestURL, internalToken, webhookSecret, nodeID string, requireSecret, blockLinkLocal bool, client *http.Client) (*RemoteEventBus, error) {
	wb, err := events.NewWebhookBus(events.WebhookConfig{
		NodeID:         nodeID,
		SigningSecret:  webhookSecret,
		RequireSecret:  requireSecret,
		BlockLinkLocal: blockLinkLocal,
		HTTPClient:     client,
	})
	if err != nil {
		return nil, err
	}
	return &RemoteEventBus{
		caller:       newHTTPCaller(coreURL, internalToken, client),
		advertiseURL: strings.TrimSpace(advertiseIngestURL),
		inbound:      wb,
	}, nil
}

// InboundHandler 返回接收 Core 推送事件的 HTTP Handler（挂载于 POST /v1/events/ingest）。
func (b *RemoteEventBus) InboundHandler() http.Handler {
	return b.inbound
}

// Publish 将事件通过内部 RPC 投递至 Core 事件总线扇出。
func (b *RemoteEventBus) Publish(ctx context.Context, evt cloudevents.Event) error {
	_, _, err := b.caller.doJSON(ctx, http.MethodPost, "/v1/internal/events/publish", evt, nil)
	return err
}

// Subscribe 注册本地事件处理器，并在配置了 advertiseURL 时向 Core 注册远端 Webhook 回调。
func (b *RemoteEventBus) Subscribe(eventType string, handler events.HandlerFunc) {
	b.inbound.Subscribe(eventType, handler)
}

// RegisterWithCore 向 Core 声明本节点订阅的事件类型列表。
func (b *RemoteEventBus) RegisterWithCore(ctx context.Context, eventTypes []string) error {
	if b.advertiseURL == "" {
		return errors.New("advertise_url is required to register webhook subscription")
	}
	_, _, err := b.caller.doJSON(ctx, http.MethodPost, "/v1/internal/events/subscribe", subscribeWebhookReq{
		URL:        b.advertiseURL,
		EventTypes: eventTypes,
	}, nil)
	return err
}

func (b *RemoteEventBus) RecentEvents(limit int) []cloudevents.Event {
	return b.inbound.RecentEvents(limit)
}

func (b *RemoteEventBus) Close() error {
	return b.inbound.Close()
}

// RemoteExecutor 实现 runtime.ToolExecutor，远程委托 Runtime 服务执行工具。
type RemoteExecutor struct {
	caller httpCaller
}

func NewRemoteExecutor(runtimeURL, internalToken string, client *http.Client) *RemoteExecutor {
	return &RemoteExecutor{caller: newHTTPCaller(runtimeURL, internalToken, client)}
}

func (e *RemoteExecutor) Execute(ctx context.Context, artifact v1.ToolArtifact, input map[string]any) runtime.ExecutionResult {
	var res runtime.ExecutionResult
	_, _, err := e.caller.doJSON(ctx, http.MethodPost, "/v1/execute", executeToolReq{
		Artifact: artifact,
		Input:    input,
	}, &res)
	if err != nil {
		return runtime.ExecutionResult{
			Success:      false,
			ErrorType:    "RemoteRuntimeError",
			ErrorMessage: err.Error(),
			DurationMS:   1,
		}
	}
	return res
}

// RemoteTelemetryRecorder 实现 mcp.TelemetryRecorder，远程将执行结果上报至 Telemetry 服务。
type RemoteTelemetryRecorder struct {
	caller httpCaller
}

func NewRemoteTelemetryRecorder(telemetryURL, internalToken string, client *http.Client) *RemoteTelemetryRecorder {
	return &RemoteTelemetryRecorder{caller: newHTTPCaller(telemetryURL, internalToken, client)}
}

func (t *RemoteTelemetryRecorder) RecordExecution(ctx context.Context, aliasURI, toolName, contentHash string, isCandidate bool, input map[string]any, res runtime.ExecutionResult) {
	_, _, _ = t.caller.doJSON(ctx, http.MethodPost, "/v1/telemetry/record", recordTelemetryReq{
		AliasURI:    aliasURI,
		ToolName:    toolName,
		ContentHash: contentHash,
		IsCandidate: isCandidate,
		Input:       input,
		Result:      res,
	}, nil)
}
