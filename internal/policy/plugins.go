package policy

import (
	"encoding/json"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/evoregistry/evoregistry/pkg/cloudevents"
)

// PluginFormatter 定义官方内置及可扩展 BYO 通知/回调插件的载荷格式化接口。
type PluginFormatter interface {
	Name() string
	Format(rule Rule, evt cloudevents.Event, deliveryID, callbackURL string) (body []byte, contentType string, extraHeaders map[string]string, err error)
}

// BYOWebhookPayload 定义通用企业 BYO Webhook 出向投递信封载荷。
type BYOWebhookPayload struct {
	DeliveryID       string            `json:"delivery_id"`
	Plugin           string            `json:"plugin"`
	NamespacePattern string            `json:"namespace_pattern"`
	CallbackURL      string            `json:"callback_url,omitempty"`
	Async            bool              `json:"async,omitempty"`
	Event            cloudevents.Event `json:"event"`
	DispatchedAt     time.Time         `json:"dispatched_at"`
}

var (
	pluginRegistryMu sync.RWMutex
	pluginRegistry   = map[string]PluginFormatter{}
)

func init() {
	RegisterPlugin(wecomPlugin{})
	RegisterPlugin(slackPlugin{})
	RegisterPlugin(pagerDutyPlugin{})
	RegisterPlugin(customWebhookPlugin{})
}

// RegisterPlugin 注册或覆盖自定义插件格式化器（按小写名称索引）。
func RegisterPlugin(p PluginFormatter) {
	if p == nil || strings.TrimSpace(p.Name()) == "" {
		return
	}
	pluginRegistryMu.Lock()
	defer pluginRegistryMu.Unlock()
	pluginRegistry[strings.ToLower(strings.TrimSpace(p.Name()))] = p
}

func resolvePluginFormatter(pluginName string) PluginFormatter {
	key := strings.ToLower(strings.TrimSpace(pluginName))
	pluginRegistryMu.RLock()
	defer pluginRegistryMu.RUnlock()

	if p, ok := pluginRegistry[key]; ok {
		return p
	}
	switch key {
	case "wecom", "wecom_bot", "wecom_alert", "qywx":
		return pluginRegistry["wecom"]
	case "slack", "slack_webhook", "slack_alert":
		return pluginRegistry["slack"]
	case "pagerduty", "pagerduty_alert", "pagerduty_v2":
		return pluginRegistry["pagerduty"]
	default:
		return pluginRegistry["custom_webhook"]
	}
}

// FormatPluginPayload 按规则插件名称生成对应格式的 HTTP 请求体与内容类型。
func FormatPluginPayload(rule Rule, evt cloudevents.Event, deliveryID, callbackURL string) ([]byte, string, map[string]string, error) {
	f := resolvePluginFormatter(rule.Plugin)
	return f.Format(rule, evt, deliveryID, callbackURL)
}

type customWebhookPlugin struct{}

func (customWebhookPlugin) Name() string { return "custom_webhook" }

func (customWebhookPlugin) Format(rule Rule, evt cloudevents.Event, deliveryID, callbackURL string) ([]byte, string, map[string]string, error) {
	plug := strings.TrimSpace(rule.Plugin)
	if plug == "" {
		plug = "custom_webhook"
	}
	payload := BYOWebhookPayload{
		DeliveryID:       deliveryID,
		Plugin:           plug,
		NamespacePattern: rule.NamespacePattern,
		CallbackURL:      callbackURL,
		Async:            rule.Async,
		Event:            evt,
		DispatchedAt:     time.Now().UTC(),
	}
	b, err := json.Marshal(payload)
	return b, "application/json", nil, err
}

func escapeWeComMarkdown(s string) string {
	r := strings.NewReplacer(
		"\\", "\\\\",
		"\r\n", " ",
		"\r", " ",
		"\n", " ",
		"`", "'",
		"<", "&lt;",
		">", "&gt;",
		"[", "\\[",
		"]", "\\]",
		"(", "\\(",
		")", "\\)",
		"*", "\\*",
		"_", "\\_",
		"~", "\\~",
	)
	return r.Replace(s)
}

func sanitizeMentionID(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '_' || r == '-' || r == '.' {
			b.WriteRune(r)
		}
	}
	return b.String()
}

func sanitizeSlackChannel(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" || hasControlChar(s) {
		return ""
	}
	for _, r := range s {
		if !((r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '_' || r == '-' || r == '#' || r == '@' || r == '.') {
			return ""
		}
	}
	return s
}

func escapeSlackMrkdwn(s string) string {
	r := strings.NewReplacer(
		"\r\n", " ",
		"\r", " ",
		"\n", " ",
		"&", "&amp;",
		"<", "&lt;",
		">", "&gt;",
		"`", "'",
	)
	return r.Replace(s)
}

type wecomPlugin struct{}

func (wecomPlugin) Name() string { return "wecom" }

func (wecomPlugin) Format(rule Rule, evt cloudevents.Event, deliveryID, callbackURL string) ([]byte, string, map[string]string, error) {
	level := resolveAlertSeverity(rule, evt)
	icon := "ℹ️"
	if level == "critical" || level == "error" {
		icon = "🚨"
	} else if level == "warning" {
		icon = "⚠️"
	}
	var sb strings.Builder
	fmt.Fprintf(&sb, "%s **EvoRegistry 自治策略告警 [%s]**\n", icon, strings.ToUpper(level))
	fmt.Fprintf(&sb, "> 事件类型：`%s`\n", escapeWeComMarkdown(evt.Type))
	fmt.Fprintf(&sb, "> 命名空间：`%s`\n", escapeWeComMarkdown(rule.NamespacePattern))
	fmt.Fprintf(&sb, "> 目标主体：`%s`\n", escapeWeComMarkdown(evt.Subject))
	fmt.Fprintf(&sb, "> 事件 ID：`%s`\n", escapeWeComMarkdown(evt.ID))
	fmt.Fprintf(&sb, "> 投递 ID：`%s`\n", escapeWeComMarkdown(deliveryID))
	if summary := extractEventSummary(evt); summary != "" {
		fmt.Fprintf(&sb, "> 摘要：%s\n", escapeWeComMarkdown(summary))
	}
	if callbackURL != "" {
		fmt.Fprintf(&sb, "> 异步回调：%s\n", escapeWeComMarkdown(callbackURL))
	}
	if len(rule.MentionedList) > 0 {
		mentions := make([]string, 0, len(rule.MentionedList))
		for _, m := range rule.MentionedList {
			if mm := sanitizeMentionID(m); mm != "" {
				mentions = append(mentions, "<@"+mm+">")
			}
		}
		if len(mentions) > 0 {
			fmt.Fprintf(&sb, "> 通知：%s\n", strings.Join(mentions, " "))
		}
	}
	msg := map[string]any{
		"msgtype": "markdown",
		"markdown": map[string]any{
			"content": truncateUTF8Bytes(sb.String(), 4096),
		},
	}
	b, err := json.Marshal(msg)
	return b, "application/json", nil, err
}

type slackPlugin struct{}

func (slackPlugin) Name() string { return "slack" }

func (slackPlugin) Format(rule Rule, evt cloudevents.Event, deliveryID, callbackURL string) ([]byte, string, map[string]string, error) {
	level := resolveAlertSeverity(rule, evt)
	headerText := fmt.Sprintf("EvoRegistry Alert (%s)", strings.ToUpper(level))
	fallbackText := fmt.Sprintf("[%s] %s on %s (delivery=%s)", strings.ToUpper(level), escapeSlackMrkdwn(evt.Type), escapeSlackMrkdwn(evt.Subject), escapeSlackMrkdwn(deliveryID))

	fields := []map[string]any{
		{"type": "mrkdwn", "text": fmt.Sprintf("*Event Type:*\n`%s`", escapeSlackMrkdwn(evt.Type))},
		{"type": "mrkdwn", "text": fmt.Sprintf("*Subject:*\n`%s`", escapeSlackMrkdwn(evt.Subject))},
		{"type": "mrkdwn", "text": fmt.Sprintf("*Namespace:*\n`%s`", escapeSlackMrkdwn(rule.NamespacePattern))},
		{"type": "mrkdwn", "text": fmt.Sprintf("*Delivery ID:*\n`%s`", escapeSlackMrkdwn(deliveryID))},
	}
	if callbackURL != "" {
		fields = append(fields, map[string]any{"type": "mrkdwn", "text": fmt.Sprintf("*Callback:*\n%s", escapeSlackMrkdwn(callbackURL))})
	}
	blocks := []map[string]any{
		{
			"type": "header",
			"text": map[string]any{"type": "plain_text", "text": truncateRunes(headerText, 150)},
		},
		{
			"type":   "section",
			"fields": fields,
		},
		{
			"type": "context",
			"elements": []map[string]any{
				{"type": "mrkdwn", "text": truncateRunes(fmt.Sprintf("Event ID: `%s` | %s", escapeSlackMrkdwn(evt.ID), time.Now().UTC().Format(time.RFC3339)), 2000)},
			},
		},
	}
	if summary := extractEventSummary(evt); summary != "" {
		blocks = append(blocks, map[string]any{
			"type": "section",
			"text": map[string]any{"type": "mrkdwn", "text": truncateRunes("*Summary:* "+escapeSlackMrkdwn(summary), 3000)},
		})
	}

	payload := map[string]any{
		"text":   fallbackText,
		"blocks": blocks,
	}
	if ch := sanitizeSlackChannel(rule.Channel); ch != "" {
		payload["channel"] = ch
	}
	b, err := json.Marshal(payload)
	return b, "application/json", nil, err
}

type pagerDutyPlugin struct{}

func (pagerDutyPlugin) Name() string { return "pagerduty" }

func (pagerDutyPlugin) Format(rule Rule, evt cloudevents.Event, deliveryID, callbackURL string) ([]byte, string, map[string]string, error) {
	action := "trigger"
	lowerType := strings.ToLower(evt.Type)
	if strings.Contains(lowerType, "route.promoted") || strings.Contains(lowerType, "route.unquarantined") {
		action = "resolve"
	}
	severity := normalizePagerDutySeverity(resolveAlertSeverity(rule, evt))
	summary := fmt.Sprintf("[EvoRegistry] %s for %s", evt.Type, evt.Subject)
	if extra := extractEventSummary(evt); extra != "" {
		summary += " - " + extra
	}
	summary = truncateRunes(summary, 1024)
	source := strings.TrimSpace(evt.Source)
	if source == "" {
		source = "evoregistry"
	}
	dedupKey := truncateRunes(fmt.Sprintf("evoregistry|%s|%s", rule.NamespacePattern, evt.Subject), 255)

	customDetails := map[string]any{
		"event_id":          evt.ID,
		"event_type":        evt.Type,
		"delivery_id":       deliveryID,
		"namespace_pattern": rule.NamespacePattern,
		"data":              evt.Data,
	}
	if callbackURL != "" {
		customDetails["callback_url"] = callbackURL
	}
	if rule.EscalationPolicy != "" {
		customDetails["escalation_policy"] = rule.EscalationPolicy
	}
	if len(rule.NotifyChannels) > 0 {
		customDetails["notify_channels"] = rule.NotifyChannels
	}

	payload := map[string]any{
		"routing_key":  rule.RoutingKey,
		"event_action": action,
		"dedup_key":    dedupKey,
		"payload": map[string]any{
			"summary":        summary,
			"source":         source,
			"severity":       severity,
			"timestamp":      time.Now().UTC().Format(time.RFC3339),
			"custom_details": customDetails,
		},
	}
	b, err := json.Marshal(payload)
	return b, "application/json", nil, err
}

func resolveAlertSeverity(rule Rule, evt cloudevents.Event) string {
	if s := strings.ToLower(strings.TrimSpace(rule.Severity)); s != "" {
		return normalizePagerDutySeverity(s)
	}
	if strings.Contains(strings.ToLower(evt.Type), "quarantined") {
		return "critical"
	}
	if strings.Contains(strings.ToLower(evt.Type), "failed") || strings.Contains(strings.ToLower(evt.Type), "rejected") {
		return "error"
	}
	return "info"
}

func normalizePagerDutySeverity(s string) string {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "critical", "error", "warning", "info":
		return strings.ToLower(strings.TrimSpace(s))
	case "high", "p1", "p2", "sev1", "sev2":
		return "error"
	case "warn", "medium", "p3":
		return "warning"
	default:
		return "info"
	}
}

func truncateRunes(s string, maxRunes int) string {
	if maxRunes <= 0 || len(s) <= maxRunes {
		return s
	}
	r := []rune(s)
	if len(r) <= maxRunes {
		return s
	}
	return string(r[:maxRunes])
}

func truncateUTF8Bytes(s string, maxBytes int) string {
	if maxBytes <= 0 || len(s) <= maxBytes {
		return s
	}
	cut := maxBytes
	for cut > 0 && (s[cut]&0xC0) == 0x80 {
		cut--
	}
	return s[:cut]
}

func extractEventSummary(evt cloudevents.Event) string {
	if evt.Data == nil {
		return ""
	}
	for _, k := range []string{"summary", "reason", "error", "message"} {
		if v, ok := evt.Data[k].(string); ok && strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}
