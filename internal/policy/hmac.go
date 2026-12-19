package policy

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"
)

const (
	HeaderTimestamp         = "X-EvoRegistry-Timestamp"
	HeaderSignature         = "X-EvoRegistry-Signature"
	HeaderEventID           = "X-EvoRegistry-Event-ID"
	HeaderEventType         = "X-EvoRegistry-Event-Type"
	HeaderDeliveryID        = "X-EvoRegistry-Delivery-ID"
	HeaderCallbackURL       = "X-EvoRegistry-Callback-URL"
	signaturePrefix         = "sha256="
	DefaultMaxSignatureSkew = 5 * time.Minute
)

// SignPayload 使用 HMAC-SHA256 对 "<timestamp>.<body>" 生成标准签名头值（sha256=<hex>）。
// 调用方必须确保 secret 非空（VerifyPayload 与 dispatchWebhook 均强制执行空密钥 Fail-Closed）。
func SignPayload(secret, timestamp string, body []byte) string {
	mac := hmac.New(sha256.New, []byte(secret))
	_, _ = mac.Write([]byte(timestamp))
	_, _ = mac.Write([]byte("."))
	_, _ = mac.Write(body)
	return signaturePrefix + hex.EncodeToString(mac.Sum(nil))
}

// VerifyPayload 执行 Fail-Closed HMAC-SHA256 双向签名校验与防重放时间戳偏斜检查。
func VerifyPayload(secret, timestamp, signature string, body []byte, now time.Time, maxSkew time.Duration) error {
	secret = strings.TrimSpace(secret)
	if secret == "" {
		return errors.New("webhook signing secret is empty (fail-closed)")
	}
	timestamp = strings.TrimSpace(timestamp)
	if timestamp == "" {
		return fmt.Errorf("missing %s header", HeaderTimestamp)
	}
	signature = strings.TrimSpace(signature)
	if signature == "" {
		return fmt.Errorf("missing %s header", HeaderSignature)
	}
	if !strings.HasPrefix(signature, signaturePrefix) {
		return fmt.Errorf("invalid signature format: expected %q prefix", signaturePrefix)
	}
	tsSec, err := strconv.ParseInt(timestamp, 10, 64)
	if err != nil {
		return fmt.Errorf("invalid %s header: %w", HeaderTimestamp, err)
	}
	if maxSkew <= 0 {
		maxSkew = DefaultMaxSignatureSkew
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	diff := now.Sub(time.Unix(tsSec, 0))
	if diff < 0 {
		diff = -diff
	}
	if diff > maxSkew {
		return fmt.Errorf("signature timestamp skew %s exceeds max allowed %s", diff.Round(time.Second), maxSkew)
	}

	gotHex := strings.TrimPrefix(signature, signaturePrefix)
	gotBytes, err := hex.DecodeString(gotHex)
	if err != nil {
		return fmt.Errorf("invalid signature hex encoding: %w", err)
	}
	expected := SignPayload(secret, timestamp, body)
	expectedBytes, err := hex.DecodeString(strings.TrimPrefix(expected, signaturePrefix))
	if err != nil {
		return err
	}
	if !hmac.Equal(gotBytes, expectedBytes) {
		return errors.New("signature verification failed")
	}
	return nil
}
