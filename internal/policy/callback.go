package policy

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strings"
	"time"
)

const (
	maxPendingCallbacks   = 4096
	maxCallbackBodyBytes  = 1 << 20 // 1 MiB
	defaultCallbackTTL    = 30 * time.Minute
	callbackStatusPending = "pending"
	callbackStatusRunning = "processing"
	callbackStatusDone    = "completed"
	callbackStatusExpired = "expired"
)

var allowedCallbackActions = map[string]bool{
	"audit_pass":   true,
	"audit_reject": true,
	"test_pass":    true,
	"test_fail":    true,
	"approve":      true,
	"reject":       true,
	"ack":          true,
}

// CallbackRequest 定义外部企业 BYO Webhook 系统异步回传给 EvoRegistry 的结果载荷。
type CallbackRequest struct {
	DeliveryID  string         `json:"delivery_id"`
	EventID     string         `json:"event_id,omitempty"`
	ContentHash string         `json:"content_hash,omitempty"`
	Plugin      string         `json:"plugin,omitempty"`
	Action      string         `json:"action"`
	Verdict     string         `json:"verdict,omitempty"`
	Summary     string         `json:"summary,omitempty"`
	Details     map[string]any `json:"details,omitempty"`
}

// CallbackRecord 记录待处理或已完成的双向异步回调凭据与状态。
type CallbackRecord struct {
	DeliveryID    string    `json:"delivery_id"`
	EventID       string    `json:"event_id"`
	EventType     string    `json:"event_type"`
	Subject       string    `json:"subject"`
	Plugin        string    `json:"plugin"`
	Secret        string    `json:"-"` // 严禁在 API 输出中泄露密钥
	Status        string    `json:"status"`
	CreatedAt     time.Time `json:"created_at"`
	ExpiresAt     time.Time `json:"expires_at"`
	CompletedAt   time.Time `json:"completed_at,omitempty"`
	ResultAction  string    `json:"result_action,omitempty"`
	ResultSummary string    `json:"result_summary,omitempty"`
}

// CallbackHandler 定义回调验签通过后的业务消费钩子。
type CallbackHandler func(ctx context.Context, cb CallbackRequest, rec CallbackRecord) error

// SetCallbackHandler 注册已验签异步回调的处理函数。
func (e *Engine) SetCallbackHandler(fn CallbackHandler) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.onCallback = fn
}

// RegisterPendingCallback 显式登记一条等待外部回调的投递记录（便于联调或测试）。
func (e *Engine) RegisterPendingCallback(rec CallbackRecord) {
	now := e.nowUTC()
	if rec.CreatedAt.IsZero() {
		rec.CreatedAt = now
	}
	if rec.ExpiresAt.IsZero() {
		ttl := e.deliveryCfg.CallbackTTL
		if ttl <= 0 {
			ttl = defaultCallbackTTL
		}
		rec.ExpiresAt = rec.CreatedAt.Add(ttl)
	}
	if rec.Status == "" {
		rec.Status = callbackStatusPending
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	e.registerCallbackLocked(rec, now)
}

func (e *Engine) registerCallbackLocked(rec CallbackRecord, now time.Time) {
	if len(e.callbacks) >= maxPendingCallbacks {
		for k, existing := range e.callbacks {
			if existing.Status == callbackStatusDone || existing.Status == callbackStatusExpired || (!existing.ExpiresAt.IsZero() && now.After(existing.ExpiresAt)) {
				delete(e.callbacks, k)
			}
		}
		if len(e.callbacks) >= maxPendingCallbacks {
			// 按 CreatedAt 升序（FIFO）优先驱逐最老记录，避免 Go map 随机驱逐刚发出的合法回调
			type kv struct {
				id string
				ts time.Time
			}
			items := make([]kv, 0, len(e.callbacks))
			for k, existing := range e.callbacks {
				items = append(items, kv{id: k, ts: existing.CreatedAt})
			}
			sort.Slice(items, func(i, j int) bool {
				return items[i].ts.Before(items[j].ts)
			})
			evictCount := len(e.callbacks) - maxPendingCallbacks/2 + 1
			if evictCount > len(items) {
				evictCount = len(items)
			}
			for i := 0; i < evictCount; i++ {
				delete(e.callbacks, items[i].id)
			}
		}
	}
	e.callbacks[rec.DeliveryID] = rec
}

// PendingCallbacks 返回当前记录的全部回调快照（按创建时间升序，不包含密钥）。
func (e *Engine) PendingCallbacks() []CallbackRecord {
	now := e.nowUTC()
	e.mu.RLock()
	defer e.mu.RUnlock()
	out := make([]CallbackRecord, 0, len(e.callbacks))
	for _, rec := range e.callbacks {
		cp := rec
		cp.Secret = ""
		if cp.Status == callbackStatusPending && !cp.ExpiresAt.IsZero() && now.After(cp.ExpiresAt) {
			cp.Status = callbackStatusExpired
		}
		out = append(out, cp)
	}
	sort.Slice(out, func(i, j int) bool {
		if !out[i].CreatedAt.Equal(out[j].CreatedAt) {
			return out[i].CreatedAt.Before(out[j].CreatedAt)
		}
		return out[i].DeliveryID < out[j].DeliveryID
	})
	return out
}

// ServeCallbackHTTP 处理 POST /v1/policy/callback 双向异步回调请求（HMAC Fail-Closed 验签 + 防重放）。
func (e *Engine) ServeCallbackHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writePolicyJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxCallbackBodyBytes)
	rawBody, err := io.ReadAll(r.Body)
	if err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			writePolicyJSON(w, http.StatusRequestEntityTooLarge, map[string]any{"error": "callback body exceeds 1MB limit"})
			return
		}
		writePolicyJSON(w, http.StatusBadRequest, map[string]any{"error": fmt.Sprintf("read body: %v", err)})
		return
	}

	var cb CallbackRequest
	if err := json.Unmarshal(rawBody, &cb); err != nil {
		writePolicyJSON(w, http.StatusBadRequest, map[string]any{"error": fmt.Sprintf("invalid callback JSON: %v", err)})
		return
	}
	cb.DeliveryID = strings.TrimSpace(cb.DeliveryID)
	cb.Action = strings.ToLower(strings.TrimSpace(cb.Action))
	if cb.DeliveryID == "" {
		writePolicyJSON(w, http.StatusBadRequest, map[string]any{"error": "delivery_id is required"})
		return
	}
	if !allowedCallbackActions[cb.Action] {
		writePolicyJSON(w, http.StatusBadRequest, map[string]any{"error": fmt.Sprintf("unsupported callback action %q", cb.Action)})
		return
	}

	now := e.nowUTC()
	// 1. 短读锁获取验签密钥与偏斜阈值，解锁后计算 HMAC（避免大包阻塞全局写锁 & 防止通过状态码差异枚举 delivery_id）
	e.mu.RLock()
	secret := strings.TrimSpace(e.deliveryCfg.SigningSecret)
	if rec, ok := e.callbacks[cb.DeliveryID]; ok && strings.TrimSpace(rec.Secret) != "" {
		secret = strings.TrimSpace(rec.Secret)
	}
	maxSkew := e.deliveryCfg.MaxSignatureSkew
	e.mu.RUnlock()

	if err := VerifyPayload(secret, r.Header.Get(HeaderTimestamp), r.Header.Get(HeaderSignature), rawBody, now, maxSkew); err != nil {
		e.mu.Lock()
		e.callbacksRejectedTotal++
		e.mu.Unlock()
		writePolicyJSON(w, http.StatusUnauthorized, map[string]any{"error": err.Error()})
		return
	}

	// 2. 验签通过后再加写锁检查存在性、过期状态并原子抢占 callbackStatusRunning
	e.mu.Lock()
	rec, ok := e.callbacks[cb.DeliveryID]
	if !ok {
		e.callbacksRejectedTotal++
		e.mu.Unlock()
		writePolicyJSON(w, http.StatusNotFound, map[string]any{"error": "unknown delivery_id"})
		return
	}
	cbEventID := strings.TrimSpace(cb.EventID)
	if rec.EventID != "" && cbEventID != rec.EventID {
		e.callbacksRejectedTotal++
		e.mu.Unlock()
		writePolicyJSON(w, http.StatusBadRequest, map[string]any{"error": "callback event_id mismatch"})
		return
	}
	if cbPlugin := strings.TrimSpace(cb.Plugin); cbPlugin != "" && rec.Plugin != "" && !strings.EqualFold(cbPlugin, rec.Plugin) {
		e.callbacksRejectedTotal++
		e.mu.Unlock()
		writePolicyJSON(w, http.StatusBadRequest, map[string]any{"error": "callback plugin mismatch"})
		return
	}
	cbHash := strings.TrimSpace(cb.ContentHash)
	recSubject := strings.TrimSpace(rec.Subject)
	if cbHash != "" && recSubject != "" && !strings.EqualFold(cbHash, recSubject) {
		e.callbacksRejectedTotal++
		e.mu.Unlock()
		writePolicyJSON(w, http.StatusBadRequest, map[string]any{"error": "callback content_hash does not match delivery subject"})
		return
	}
	lowerSubject := strings.ToLower(recSubject)
	if (strings.HasPrefix(lowerSubject, "sha256:") || strings.HasPrefix(lowerSubject, "sha512:")) && cb.Action != "ack" && cbHash == "" {
		e.callbacksRejectedTotal++
		e.mu.Unlock()
		writePolicyJSON(w, http.StatusBadRequest, map[string]any{"error": "callback content_hash is required for hash-bound delivery"})
		return
	}
	if !rec.ExpiresAt.IsZero() && now.After(rec.ExpiresAt) {
		rec.Status = callbackStatusExpired
		e.callbacks[cb.DeliveryID] = rec
		e.callbacksRejectedTotal++
		e.mu.Unlock()
		writePolicyJSON(w, http.StatusGone, map[string]any{"error": "callback delivery_id expired"})
		return
	}
	if rec.Status == callbackStatusDone || rec.Status == callbackStatusRunning {
		e.callbacksRejectedTotal++
		e.mu.Unlock()
		writePolicyJSON(w, http.StatusConflict, map[string]any{"error": "callback already consumed"})
		return
	}
	handler := e.onCallback
	// 原子抢占处理状态，防止并发重放竞态（TOCTOU）
	rec.Status = callbackStatusRunning
	e.callbacks[cb.DeliveryID] = rec
	e.mu.Unlock()

	if handler != nil {
		recCopy := rec
		recCopy.Secret = ""
		if err := handler(r.Context(), cb, recCopy); err != nil {
			e.mu.Lock()
			if cur, exists := e.callbacks[cb.DeliveryID]; exists && cur.Status == callbackStatusRunning {
				cur.Status = callbackStatusPending
				e.callbacks[cb.DeliveryID] = cur
			}
			e.callbacksRejectedTotal++
			e.mu.Unlock()
			writePolicyJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
			return
		}
	}

	e.mu.Lock()
	if cur, exists := e.callbacks[cb.DeliveryID]; exists && cur.Status == callbackStatusRunning {
		cur.Status = callbackStatusDone
		cur.CompletedAt = e.nowUTC()
		cur.ResultAction = cb.Action
		cur.ResultSummary = cb.Summary
		e.callbacks[cb.DeliveryID] = cur
	}
	e.callbacksReceivedTotal++
	e.mu.Unlock()

	writePolicyJSON(w, http.StatusOK, map[string]any{
		"status":      "accepted",
		"delivery_id": cb.DeliveryID,
		"action":      cb.Action,
	})
}

func writePolicyJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
