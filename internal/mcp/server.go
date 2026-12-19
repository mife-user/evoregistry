package mcp

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/evoregistry/evoregistry/internal/alias"
	"github.com/evoregistry/evoregistry/internal/events"
	"github.com/evoregistry/evoregistry/internal/model"
	"github.com/evoregistry/evoregistry/internal/runtime"
	"github.com/evoregistry/evoregistry/internal/schema"
	"github.com/evoregistry/evoregistry/internal/store"
	v1 "github.com/evoregistry/evoregistry/pkg/api/v1"
	"github.com/evoregistry/evoregistry/pkg/cloudevents"
)

// TelemetryRecorder 抽象执行遥测上报器（兼容本地 Collector 与远程 Telemetry 服务）。
type TelemetryRecorder interface {
	RecordExecution(ctx context.Context, aliasURI, toolName, contentHash string, isCandidate bool, input map[string]any, res runtime.ExecutionResult)
}

var (
	errInvalidToolParams = errors.New("invalid tool arguments")
	errSchemaContract    = errors.New("invalid stored tool input schema")
)

const (
	defaultSSEHeartbeatInterval = 25 * time.Second
	maxShadowMirrorConcurrency  = 16
)

// RPCRequest 标准 JSON-RPC 2.0 请求信封。
type RPCRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      any             `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

// RPCResponse 标准 JSON-RPC 2.0 响应信封。
type RPCResponse struct {
	JSONRPC string    `json:"jsonrpc"`
	ID      any       `json:"id,omitempty"`
	Result  any       `json:"result,omitempty"`
	Error   *RPCError `json:"error,omitempty"`
}

// RPCNotification 标准 JSON-RPC 2.0 服务端主动推送通知信封（无 ID）。
type RPCNotification struct {
	JSONRPC string `json:"jsonrpc"`
	Method  string `json:"method"`
	Params  any    `json:"params,omitempty"`
}

type RPCError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

// Server 提供原生 Model Context Protocol 透明调用代理（支持 Streamable HTTP / SSE 长连接与 Stdio）。
type Server struct {
	store       store.Store
	router      *alias.Router
	executor    runtime.ToolExecutor
	telemetry   TelemetryRecorder
	schemaCache *schema.Cache

	mu                sync.RWMutex
	namespaceFilter   func(ctx context.Context, toolName string) bool
	closedFlag        bool
	sessions          map[string]*mcpSession
	streams           map[string]*sseSubscriber
	eventSeq          atomic.Uint64
	heartbeatInterval time.Duration
	closed            chan struct{}
	closeOnce         sync.Once

	baseCtx        context.Context
	baseCancel     context.CancelFunc
	mirrorWG       sync.WaitGroup
	mirrorSem      chan struct{}
	droppedMirrors atomic.Int64
	maxSessions    int
	allowedHosts   map[string]struct{}
	requireHTTPS   bool
}

func NewServer(st store.Store, rt *alias.Router, exec runtime.ToolExecutor, tel TelemetryRecorder) *Server {
	if tel != nil {
		rv := reflect.ValueOf(tel)
		if rv.Kind() == reflect.Ptr && rv.IsNil() {
			tel = nil
		}
	}
	baseCtx, baseCancel := context.WithCancel(context.Background())
	return &Server{
		store:             st,
		router:            rt,
		executor:          exec,
		telemetry:         tel,
		schemaCache:       schema.NewCache(1024),
		sessions:          make(map[string]*mcpSession),
		streams:           make(map[string]*sseSubscriber),
		heartbeatInterval: defaultSSEHeartbeatInterval,
		closed:            make(chan struct{}),
		baseCtx:           baseCtx,
		baseCancel:        baseCancel,
		mirrorSem:         make(chan struct{}, maxShadowMirrorConcurrency),
		maxSessions:       defaultMaxMCPSessions,
	}
}

// SetMaxSessions 设置 MCP 活跃会话最大容量（<=0 时忽略），用于运行期调优或测试 LRU 淘汰。
func (s *Server) SetMaxSessions(n int) {
	if n <= 0 {
		return
	}
	if n < maxSSEStreams {
		slog.Warn("mcp maxSessions set below maxSSEStreams", "max_sessions", n, "max_sse_streams", maxSSEStreams)
	}
	s.mu.Lock()
	s.maxSessions = n
	s.mu.Unlock()
}

// SetAllowedHosts 配置允许的 Host / Origin 主机名白名单（防御 DNS Rebinding）。
// 传入空切片清空限制（回退至严格同源 Origin==Host 校验）。
func (s *Server) SetAllowedHosts(hosts []string) {
	var m map[string]struct{}
	if len(hosts) > 0 {
		m = make(map[string]struct{}, len(hosts))
		for _, raw := range hosts {
			h, _, ok := parseHostAndPort(strings.TrimSpace(raw), "80")
			if !ok {
				continue
			}
			m[h] = struct{}{}
		}
	}
	s.mu.Lock()
	s.allowedHosts = m
	s.mu.Unlock()
}

// SetRequireHTTPS 强制 Origin 使用 https 协议并默认按 443 端口归一化（适用于 TLS 终止反向代理后）。
func (s *Server) SetRequireHTTPS(require bool) {
	s.mu.Lock()
	s.requireHTTPS = require
	s.mu.Unlock()
}

// DroppedMirrorCount 返回因影子镜像并发槽位饱和而被非阻塞丢弃的请求累计次数。
func (s *Server) DroppedMirrorCount() int64 {
	return s.droppedMirrors.Load()
}

// SetHeartbeatInterval 设置 SSE 保活心跳周期（用于测试加速或生产调优）。
func (s *Server) SetHeartbeatInterval(d time.Duration) {
	if d <= 0 {
		return
	}
	s.mu.Lock()
	s.heartbeatInterval = d
	s.mu.Unlock()
}

// RegisterSubscriptions 订阅路由绑定、晋升与回滚事件，实时向所有活跃 MCP 客户端推送 tools/list_changed。
func (s *Server) RegisterSubscriptions(bus events.EventBus) {
	if bus == nil {
		return
	}
	notify := func(ctx context.Context, _ cloudevents.Event) error {
		s.NotifyToolsListChanged(ctx)
		return nil
	}
	bus.Subscribe(cloudevents.EventRouteBound, notify)
	bus.Subscribe(cloudevents.EventRoutePromoted, notify)
	bus.Subscribe(cloudevents.EventRouteRolledBack, notify)
}

// Close 优雅关闭所有活跃 SSE 长连接、注销订阅并等待在途影子镜像协程退出。
func (s *Server) Close() error {
	s.closeOnce.Do(func() {
		s.mu.Lock()
		s.closedFlag = true
		close(s.closed)
		s.baseCancel()
		subs := make([]*sseSubscriber, 0, len(s.streams))
		for _, sub := range s.streams {
			subs = append(subs, sub)
		}
		clear(s.streams)
		clear(s.sessions)
		s.mu.Unlock()

		for _, sub := range subs {
			sub.close()
		}
	})
	s.mirrorWG.Wait()
	return nil
}

// ServeStdio 以行分隔 JSON-RPC 模式运行标准 MCP Stdio 传输层，支持并发安全推送 tools/list_changed。
func (s *Server) ServeStdio(ctx context.Context, in io.Reader, out io.Writer) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if s.isClosed() {
		return fmt.Errorf("mcp server closed")
	}
	var outMu sync.Mutex
	enc := json.NewEncoder(out)
	writeLine := func(v any) error {
		outMu.Lock()
		defer outMu.Unlock()
		return enc.Encode(v)
	}

	sub, err := s.addSubscriber("", false)
	if err != nil {
		return err
	}
	defer s.removeSubscriber(sub.id)

	fwdDone := make(chan struct{})
	go func() {
		defer close(fwdDone)
		for {
			select {
			case <-ctx.Done():
				s.removeSubscriber(sub.id)
				return
			case <-s.closed:
				return
			case <-sub.done:
				return
			case msg := <-sub.ch:
				_ = writeLine(msg.payload)
			}
		}
	}()

	scanner := bufio.NewScanner(in)
	scanner.Buffer(make([]byte, 64*1024), 4*1024*1024)
	var readErr error
	for scanner.Scan() {
		if ctx.Err() != nil || s.isClosed() {
			break
		}
		line := scanner.Bytes()
		if len(line) == 0 {
			continue
		}
		req, hasID, parseErr := decodeRPCRequestBytes(line)
		if parseErr != nil {
			_ = writeLine(RPCResponse{JSONRPC: "2.0", Error: &RPCError{Code: -32700, Message: parseErr.Error()}})
			continue
		}
		if req.JSONRPC != "2.0" || req.Method == "" {
			_ = writeLine(RPCResponse{JSONRPC: "2.0", ID: req.ID, Error: &RPCError{Code: -32600, Message: "invalid json-rpc 2.0 request"}})
			continue
		}
		if !hasID {
			continue
		}
		resp := s.HandleRequest(ctx, req)
		if err := writeLine(resp); err != nil {
			readErr = err
			break
		}
	}
	if readErr == nil {
		readErr = scanner.Err()
	}
	sub.close()
	<-fwdDone
	return readErr
}

// HandleRequest 执行 MCP 核心方法分发：initialize / ping / tools/list / tools/call。
func (s *Server) HandleRequest(ctx context.Context, req RPCRequest) RPCResponse {
	resp := RPCResponse{JSONRPC: "2.0", ID: req.ID}
	switch req.Method {
	case "initialize":
		protoVersion := "2024-11-05"
		if len(req.Params) > 0 {
			var initParams struct {
				ProtocolVersion string `json:"protocolVersion"`
			}
			if json.Unmarshal(req.Params, &initParams) == nil && initParams.ProtocolVersion == "2025-03-26" {
				protoVersion = "2025-03-26"
			}
		}
		resp.Result = map[string]any{
			"protocolVersion": protoVersion,
			"capabilities": map[string]any{
				"tools": map[string]any{"listChanged": true},
			},
			"serverInfo": map[string]any{
				"name":    "evoregistry",
				"version": "0.1.0-mvp",
			},
		}
	case "ping":
		resp.Result = map[string]any{}
	case "tools/list":
		routes := s.router.ListRoutes()
		tools := make([]map[string]any, 0, len(routes))
		for _, rt := range routes {
			// 已熔断打开的工具不再作为可用工具暴露给外部智能体
			if rt.Mode == string(model.RouteModeQuarantinedOpen) {
				continue
			}
			var inputSchema map[string]any
			desc := "Managed by EvoRegistry"
			if rec, ok := s.store.GetArtifact(rt.PrimaryHash); ok {
				if !s.allowToolAccess(ctx, rec.Artifact.Name) {
					continue
				}
				inputSchema = rec.Artifact.Contract.InputSchema
				if rec.Artifact.Description != "" {
					desc = rec.Artifact.Description
				}
			} else if !s.allowToolAccess(ctx, rt.AliasURI) {
				continue
			}
			tools = append(tools, map[string]any{
				"name":        rt.AliasURI,
				"description": desc,
				"inputSchema": inputSchema,
			})
		}
		resp.Result = map[string]any{"tools": tools}
	case "tools/call":
		var p struct {
			Name      string         `json:"name"`
			Arguments map[string]any `json:"arguments"`
		}
		if err := json.Unmarshal(req.Params, &p); err != nil {
			resp.Error = &RPCError{Code: -32602, Message: "invalid tools/call params: " + err.Error()}
			return resp
		}
		res, isErr, err := s.callTool(ctx, p.Name, p.Arguments)
		if err != nil {
			code := -32000
			switch {
			case errors.Is(err, errInvalidToolParams):
				code = -32602
			case errors.Is(err, errSchemaContract):
				code = -32603
			}
			resp.Error = &RPCError{Code: code, Message: err.Error()}
			return resp
		}
		textBytes, _ := json.Marshal(res)
		resp.Result = map[string]any{
			"isError": isErr,
			"content": []map[string]any{
				{"type": "text", "text": string(textBytes)},
			},
		}
	default:
		resp.Error = &RPCError{Code: -32601, Message: fmt.Sprintf("method %q not found", req.Method)}
	}
	return resp
}

// SetNamespaceFilter 注册多租户命名空间过滤回调，在 tools/list 与 tools/call 中按调用主体强制隔离。
func (s *Server) SetNamespaceFilter(fn func(ctx context.Context, toolName string) bool) {
	s.mu.Lock()
	s.namespaceFilter = fn
	s.mu.Unlock()
}

func (s *Server) allowToolAccess(ctx context.Context, toolName string) bool {
	s.mu.RLock()
	fn := s.namespaceFilter
	s.mu.RUnlock()
	if fn == nil {
		return true
	}
	return fn(ctx, toolName)
}

func (s *Server) callTool(ctx context.Context, aliasURI string, args map[string]any) (any, bool, error) {
	dec, err := s.router.Resolve(aliasURI)
	if err != nil {
		return nil, true, err
	}
	rec, ok := s.store.GetArtifact(dec.TargetHash)
	if !ok {
		return nil, true, fmt.Errorf("resolved hash %s not found in ledger", dec.TargetHash)
	}
	if !s.allowToolAccess(ctx, rec.Artifact.Name) {
		return nil, true, fmt.Errorf("forbidden: principal has no access to tool %q", rec.Artifact.Name)
	}
	if len(rec.Artifact.Contract.InputSchema) > 0 {
		validateArgs := args
		if validateArgs == nil {
			validateArgs = map[string]any{}
		}
		cacheKey := rec.Artifact.ContentHash + ":input:" + rec.Artifact.Contract.SchemaFingerprint
		vErrs, cErr := s.schemaCache.Validate(cacheKey, rec.Artifact.Contract.InputSchema, validateArgs)
		if cErr != nil {
			return nil, true, fmt.Errorf("%w: %v", errSchemaContract, cErr)
		}
		if len(vErrs) > 0 {
			return nil, true, fmt.Errorf("%w: %s", errInvalidToolParams, schema.FormatErrors(vErrs))
		}
	}

	var mirrorArt v1.ToolArtifact
	var mirrorArgs map[string]any
	hasMirror := false
	if dec.MirrorHash != "" && rec.Artifact.SideEffectLevel == v1.SideEffectReadOnly {
		if mirrorRec, ok := s.store.GetArtifact(dec.MirrorHash); ok && mirrorRec.Artifact.SideEffectLevel == v1.SideEffectReadOnly {
			// 快速路径：服务已关闭或信号量已满时避免对大入参执行无谓深拷贝
			if !s.isClosed() && len(s.mirrorSem) < cap(s.mirrorSem) {
				copied, cloneErr := cloneMCPMap(args)
				if cloneErr != nil {
					s.droppedMirrors.Add(1)
					slog.Warn("mcp shadow_mirror dropped: failed to deep-copy arguments", "alias", dec.AliasURI, "mirror_hash", mirrorRec.Artifact.ContentHash, "error", cloneErr)
				} else {
					mirrorArt = mirrorRec.Artifact
					mirrorArgs = copied
					hasMirror = true
				}
			} else if !s.isClosed() {
				s.droppedMirrors.Add(1)
				slog.Warn("mcp shadow_mirror dropped: concurrency semaphore saturated", "alias", dec.AliasURI, "mirror_hash", mirrorRec.Artifact.ContentHash)
			}
		}
	}

	execRes := s.executor.Execute(ctx, rec.Artifact, args)
	if s.telemetry != nil {
		s.telemetry.RecordExecution(ctx, dec.AliasURI, rec.Artifact.Name, rec.Artifact.ContentHash, dec.IsCandidate, args, execRes)
	}

	// 若命中 read_only 影子镜像策略，先非阻塞抢占信号量再派生 goroutine，并使用深拷贝 args 防并发竞态
	if hasMirror {
		dropped := false
		s.mu.RLock()
		closed := s.closedFlag
		if !closed {
			select {
			case s.mirrorSem <- struct{}{}:
				s.mirrorWG.Add(1)
				go func(art v1.ToolArtifact, copiedArgs map[string]any) {
					defer s.mirrorWG.Done()
					defer func() { <-s.mirrorSem }()
					defer func() {
						if r := recover(); r != nil {
							slog.Error("mcp shadow_mirror panic recovered", "alias", dec.AliasURI, "mirror_hash", art.ContentHash, "panic", r)
						}
					}()
					if s.baseCtx.Err() != nil {
						return
					}
					mCtx, cancel := context.WithTimeout(s.baseCtx, 15*time.Second)
					defer cancel()
					mRes := s.executor.Execute(mCtx, art, copiedArgs)
					if s.telemetry != nil && s.baseCtx.Err() == nil {
						s.telemetry.RecordExecution(mCtx, dec.AliasURI, art.Name, art.ContentHash, true, copiedArgs, mRes)
					}
				}(mirrorArt, mirrorArgs)
			default:
				dropped = true
			}
		}
		s.mu.RUnlock()
		if dropped {
			s.droppedMirrors.Add(1)
			slog.Warn("mcp shadow_mirror dropped: concurrency semaphore saturated", "alias", dec.AliasURI, "mirror_hash", mirrorArt.ContentHash)
		}
	}

	if !execRes.Success {
		return map[string]any{
			"error_type": execRes.ErrorType,
			"message":    execRes.ErrorMessage,
			"hash":       rec.Artifact.ContentHash,
		}, true, nil
	}
	return execRes.Output, false, nil
}

func writeRPCStatus(w http.ResponseWriter, status int, resp RPCResponse) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(resp)
}
