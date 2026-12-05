package mcp

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"

	"github.com/evoregistry/evoregistry/internal/alias"
	"github.com/evoregistry/evoregistry/internal/runtime"
	"github.com/evoregistry/evoregistry/internal/store"
	"github.com/evoregistry/evoregistry/internal/telemetry"
	v1 "github.com/evoregistry/evoregistry/pkg/api/v1"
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

type RPCError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

// Server 提供原生 Model Context Protocol 透明调用代理（支持 Streamable HTTP 与 Stdio）。
type Server struct {
	store     store.Store
	router    *alias.Router
	executor  runtime.ToolExecutor
	telemetry *telemetry.Collector
}

func NewServer(st store.Store, rt *alias.Router, exec runtime.ToolExecutor, tel *telemetry.Collector) *Server {
	return &Server{
		store:     st,
		router:    rt,
		executor:  exec,
		telemetry: tel,
	}
}

// ServeHTTP 处理 Streamable HTTP 模式的 POST /mcp JSON-RPC 2.0 请求。
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req RPCRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeRPC(w, RPCResponse{JSONRPC: "2.0", Error: &RPCError{Code: -32700, Message: "invalid json: " + err.Error()}})
		return
	}
	resp := s.HandleRequest(r.Context(), req)
	writeRPC(w, resp)
}

// ServeStdio 以行分隔 JSON-RPC 模式运行标准 MCP Stdio 传输层，可直接挂载至任意支持 MCP 的桌面/CLI 智能体客户端。
func (s *Server) ServeStdio(ctx context.Context, in io.Reader, out io.Writer) error {
	scanner := bufio.NewScanner(in)
	scanner.Buffer(make([]byte, 64*1024), 4*1024*1024)
	enc := json.NewEncoder(out)
	for scanner.Scan() {
		line := scanner.Bytes()
		if len(line) == 0 {
			continue
		}
		var req RPCRequest
		if err := json.Unmarshal(line, &req); err != nil {
			_ = enc.Encode(RPCResponse{JSONRPC: "2.0", Error: &RPCError{Code: -32700, Message: err.Error()}})
			continue
		}
		if req.Method == "notifications/initialized" {
			continue
		}
		resp := s.HandleRequest(ctx, req)
		if err := enc.Encode(resp); err != nil {
			return err
		}
	}
	return scanner.Err()
}

// HandleRequest 执行 MCP 核心方法分发：initialize / ping / tools/list / tools/call。
func (s *Server) HandleRequest(ctx context.Context, req RPCRequest) RPCResponse {
	resp := RPCResponse{JSONRPC: "2.0", ID: req.ID}
	switch req.Method {
	case "initialize":
		resp.Result = map[string]any{
			"protocolVersion": "2024-11-05",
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
			var inputSchema map[string]any
			desc := "Managed by EvoRegistry"
			if rec, ok := s.store.GetArtifact(rt.PrimaryHash); ok {
				inputSchema = rec.Artifact.Contract.InputSchema
				if rec.Artifact.Description != "" {
					desc = rec.Artifact.Description
				}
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
			resp.Error = &RPCError{Code: -32000, Message: err.Error()}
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

func (s *Server) callTool(ctx context.Context, aliasURI string, args map[string]any) (any, bool, error) {
	dec, err := s.router.Resolve(aliasURI)
	if err != nil {
		return nil, true, err
	}
	rec, ok := s.store.GetArtifact(dec.TargetHash)
	if !ok {
		return nil, true, fmt.Errorf("resolved hash %s not found in ledger", dec.TargetHash)
	}

	execRes := s.executor.Execute(ctx, rec.Artifact, args)
	if s.telemetry != nil {
		s.telemetry.RecordExecution(ctx, dec.AliasURI, rec.Artifact.Name, rec.Artifact.ContentHash, dec.IsCandidate, args, execRes)
	}

	// 若命中 read_only 影子镜像策略，在后台异步执行候选版并将结果单独上报遥测，不阻塞主链路返回
	if dec.MirrorHash != "" && rec.Artifact.SideEffectLevel == v1.SideEffectReadOnly {
		if mirrorRec, ok := s.store.GetArtifact(dec.MirrorHash); ok {
			go func(art v1.ToolArtifact) {
				mRes := s.executor.Execute(context.Background(), art, args)
				if s.telemetry != nil {
					s.telemetry.RecordExecution(context.Background(), dec.AliasURI, art.Name, art.ContentHash, true, args, mRes)
				}
			}(mirrorRec.Artifact)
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

func writeRPC(w http.ResponseWriter, resp RPCResponse) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(resp)
}
