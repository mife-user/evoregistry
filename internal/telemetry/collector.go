package telemetry

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"sync"
	"sync/atomic"
	"time"

	"github.com/evoregistry/evoregistry/internal/alias"
	"github.com/evoregistry/evoregistry/internal/events"
	"github.com/evoregistry/evoregistry/internal/hash"
	"github.com/evoregistry/evoregistry/internal/ledger"
	"github.com/evoregistry/evoregistry/internal/model"
	"github.com/evoregistry/evoregistry/internal/runtime"
	"github.com/evoregistry/evoregistry/internal/store"
	v1 "github.com/evoregistry/evoregistry/pkg/api/v1"
	"github.com/evoregistry/evoregistry/pkg/cloudevents"
)

// Config 控制滑动窗口统计与观察期晋升/熔断参数。
type Config struct {
	WindowSize                    int
	MinSamples                    int
	SLASuccessRate                float64
	ProbationPromoteSuccesses     int
	ProbationMaxConsecutiveErrors int
	DisablePIIRedaction           bool
}

func DefaultConfig() Config {
	return Config{
		WindowSize:                    20,
		MinSamples:                    3,
		SLASuccessRate:                0.85,
		ProbationPromoteSuccesses:     3,
		ProbationMaxConsecutiveErrors: 2,
	}
}

type windowStats struct {
	outcomes           []bool
	consecutiveSuccess int
	consecutiveErrors  int
	degradedNotified   bool
}

func (w *windowStats) add(ok bool, capSize int) {
	w.outcomes = append(w.outcomes, ok)
	if len(w.outcomes) > capSize {
		w.outcomes = w.outcomes[len(w.outcomes)-capSize:]
	}
	if ok {
		w.consecutiveSuccess++
		w.consecutiveErrors = 0
	} else {
		w.consecutiveErrors++
		w.consecutiveSuccess = 0
	}
}

func (w *windowStats) successRate() float64 {
	if len(w.outcomes) == 0 {
		return 1.0
	}
	okCount := 0
	for _, b := range w.outcomes {
		if b {
			okCount++
		}
	}
	return float64(okCount) / float64(len(w.outcomes))
}

// Collector 是“监工与法医”，负责脱敏采集崩溃现场、计算滑动窗口 SLA、执行观察期极敏熔断与自动晋升。
type Collector struct {
	mu           sync.Mutex
	cfg          Config
	redactor     *Redactor
	store        store.Store
	ledger       *ledger.Service
	router       *alias.Router
	bus          events.EventBus
	windows      map[string]*windowStats
	piiDisabled  atomic.Bool
}

func NewCollector(cfg Config, st store.Store, led *ledger.Service, rt *alias.Router, bus events.EventBus) *Collector {
	if cfg.WindowSize <= 0 {
		cfg = DefaultConfig()
	}
	c := &Collector{
		cfg:      cfg,
		redactor: NewRedactor(),
		store:    st,
		ledger:   led,
		router:   rt,
		bus:      bus,
		windows:  make(map[string]*windowStats),
	}
	c.piiDisabled.Store(cfg.DisablePIIRedaction)
	return c
}

// SetPIIRedactionEnabled 运行时热切换遥测 PII 与凭证递归脱敏开关。
func (c *Collector) SetPIIRedactionEnabled(enabled bool) {
	c.piiDisabled.Store(!enabled)
}

// PIIRedactionEnabled 返回当前是否启用 PII 递归脱敏。
func (c *Collector) PIIRedactionEnabled() bool {
	return !c.piiDisabled.Load()
}

// RecordExecution 接收每次工具调用结果，驱动脱敏落盘、SLA 降级或灰度/观察期晋升与秒崩回滚。
func (c *Collector) RecordExecution(
	ctx context.Context,
	aliasURI string,
	toolName string,
	contentHash string,
	isCandidate bool,
	input map[string]any,
	res runtime.ExecutionResult,
) {
	var snap *v1.ForensicSnapshot
	if !res.Success {
		errSig := hash.ComputeErrorSignature(res.ErrorType, res.ErrorMessage)
		inPayload := input
		stack := res.StackTrace
		ex := res.HTTPExchange
		if c.PIIRedactionEnabled() {
			inPayload = c.redactor.RedactMap(input)
			stack = c.redactor.RedactString(res.StackTrace)
			ex = c.redactor.RedactHTTPExchange(res.HTTPExchange)
		}
		s := v1.ForensicSnapshot{
			IncidentID:     newIncidentID(),
			ToolName:       toolName,
			FailedHash:     contentHash,
			ErrorSignature: errSig,
			InputPayload:   inPayload,
			ErrorType:      res.ErrorType,
			StackTrace:     stack,
			HTTPExchange:   ex,
			CapturedAt:     time.Now().UTC(),
		}
		_ = c.store.PutSnapshot(s)
		snap = &s
	}

	c.mu.Lock()
	ws, ok := c.windows[contentHash]
	if !ok {
		ws = &windowStats{}
		c.windows[contentHash] = ws
	}
	ws.add(res.Success, c.cfg.WindowSize)
	sampleCount := len(ws.outcomes)
	rate := ws.successRate()
	consecSucc := ws.consecutiveSuccess
	consecErr := ws.consecutiveErrors
	shouldDegrade := !isCandidate && !res.Success && sampleCount >= c.cfg.MinSamples && rate < c.cfg.SLASuccessRate && !ws.degradedNotified
	if shouldDegrade {
		ws.degradedNotified = true
	}
	c.mu.Unlock()

	// 1. 候选版本（probation / canary_split / shadow_mirror）观察期治理
	if isCandidate {
		if consecErr >= c.cfg.ProbationMaxConsecutiveErrors {
			// 熔断红线 2：新版本上线后秒级连续崩溃 -> 毫秒级回滚并转入 quarantined
			_, _ = c.router.InstantRollback(ctx, aliasURI, "candidate instant crash during observation")
			_, _ = c.ledger.TransitionWithAttestation(ctx, contentHash, model.ArtifactQuarantined, nil, nil)
			return
		}
		if consecSucc >= c.cfg.ProbationPromoteSuccesses {
			// 观察期达标 -> 原子晋升为主指针 @stable
			_, _ = c.router.PromoteCandidate(ctx, aliasURI)
			return
		}
		return
	}

	// 2. 主版本运行期 SLA 滑动窗口监控
	if shouldDegrade {
		_, _ = c.ledger.TransitionWithAttestation(ctx, contentHash, model.ArtifactDeprecated, nil, nil)
		if c.bus != nil && snap != nil {
			_ = c.bus.Publish(ctx, cloudevents.NewEvent(
				cloudevents.EventTelemetrySLABreached,
				"evoregistry://autonomy/telemetry",
				contentHash,
				map[string]any{
					"tool_name":       toolName,
					"alias_uri":       aliasURI,
					"failed_hash":     contentHash,
					"error_signature": snap.ErrorSignature,
					"snapshot_id":     snap.IncidentID,
					"success_rate":    rate,
				},
			))
		}
	}
}

func newIncidentID() string {
	var b [4]byte
	if _, err := rand.Read(b[:]); err != nil {
		return fmt.Sprintf("inc-%d", time.Now().UnixNano())
	}
	return fmt.Sprintf("inc-%s-%s", time.Now().UTC().Format("20060102"), hex.EncodeToString(b[:]))
}
