package mcp

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"
)

const (
	mcpSessionHeader       = "Mcp-Session-Id"
	subscriberChannelDepth = 32
)

type sseFrame struct {
	id      uint64
	event   string
	payload any
}

type sseSubscriber struct {
	id        string
	sessionID string
	legacy    bool
	ch        chan sseFrame
	done      chan struct{}
	closeOnce sync.Once
}

func (sub *sseSubscriber) close() {
	sub.closeOnce.Do(func() {
		close(sub.done)
	})
}

type mcpSession struct {
	id        string
	legacy    bool
	createdAt time.Time
}

func (s *Server) isClosed() bool {
	select {
	case <-s.closed:
		return true
	default:
		return false
	}
}

func (s *Server) createSession(legacy bool) *mcpSession {
	sess := &mcpSession{
		id:        newSessionID(),
		legacy:    legacy,
		createdAt: time.Now().UTC(),
	}
	s.mu.Lock()
	if !s.isClosed() {
		s.sessions[sess.id] = sess
	}
	s.mu.Unlock()
	return sess
}

func (s *Server) getSession(id string) (*mcpSession, bool) {
	if id == "" {
		return nil, false
	}
	s.mu.RLock()
	sess, ok := s.sessions[id]
	s.mu.RUnlock()
	return sess, ok
}

func (s *Server) deleteSession(id string) bool {
	if id == "" {
		return false
	}
	s.mu.Lock()
	_, existed := s.sessions[id]
	if existed {
		delete(s.sessions, id)
	}
	var toClose []*sseSubscriber
	for subID, sub := range s.streams {
		if sub.sessionID == id {
			toClose = append(toClose, sub)
			delete(s.streams, subID)
		}
	}
	s.mu.Unlock()

	for _, sub := range toClose {
		sub.close()
	}
	return existed
}

func (s *Server) addSubscriber(sessionID string, legacy bool) *sseSubscriber {
	sub := &sseSubscriber{
		id:        newStreamID(),
		sessionID: sessionID,
		legacy:    legacy,
		ch:        make(chan sseFrame, subscriberChannelDepth),
		done:      make(chan struct{}),
	}
	s.mu.Lock()
	if s.isClosed() {
		s.mu.Unlock()
		sub.close()
		return sub
	}
	s.streams[sub.id] = sub
	s.mu.Unlock()
	return sub
}

func (s *Server) removeSubscriber(subID string) {
	s.mu.Lock()
	sub, ok := s.streams[subID]
	if ok {
		delete(s.streams, subID)
	}
	s.mu.Unlock()
	if ok {
		sub.close()
	}
}

func (s *Server) sendToSession(sessionID string, eventName string, payload any) bool {
	if sessionID == "" {
		return false
	}
	s.mu.RLock()
	var targets []*sseSubscriber
	for _, sub := range s.streams {
		if sub.sessionID == sessionID {
			targets = append(targets, sub)
		}
	}
	s.mu.RUnlock()
	if len(targets) == 0 {
		return false
	}
	frame := sseFrame{
		id:      s.eventSeq.Add(1),
		event:   eventName,
		payload: payload,
	}
	delivered := false
	for _, sub := range targets {
		select {
		case <-sub.done:
		case sub.ch <- frame:
			delivered = true
		default:
			// 通道满时不阻塞呼叫方
		}
	}
	return delivered
}

// NotifyToolsListChanged 非阻塞向全部活跃 SSE / Stdio 订阅者广播 notifications/tools/list_changed。
func (s *Server) NotifyToolsListChanged(_ context.Context) {
	if s.isClosed() {
		return
	}
	notif := RPCNotification{
		JSONRPC: "2.0",
		Method:  "notifications/tools/list_changed",
	}
	s.mu.RLock()
	subs := make([]*sseSubscriber, 0, len(s.streams))
	for _, sub := range s.streams {
		subs = append(subs, sub)
	}
	s.mu.RUnlock()

	if len(subs) == 0 {
		return
	}
	frame := sseFrame{
		id:      s.eventSeq.Add(1),
		event:   "message",
		payload: notif,
	}
	for _, sub := range subs {
		select {
		case <-sub.done:
		case sub.ch <- frame:
		default:
			// 慢客户端背压保护：通道满时合并跳过，绝不阻塞路由热路径
		}
	}
}

// ServeHTTP 实现 MCP Streamable HTTP 规范：支持 POST /mcp、GET /mcp (SSE 推送流) 与 DELETE /mcp (关闭会话)。
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodPost:
		s.handlePostMCP(w, r)
	case http.MethodGet:
		s.handleGetMCP(w, r)
	case http.MethodDelete:
		s.handleDeleteMCP(w, r)
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

// ServeLegacySSE 提供传统 MCP HTTP+SSE 接入端点（GET /mcp/sse），首帧发送 endpoint 事件并维持推送通道。
func (s *Server) ServeLegacySSE(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	flusher, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "streaming unsupported", http.StatusInternalServerError)
		return
	}

	sess := s.createSession(true)
	sub := s.addSubscriber(sess.id, true)
	defer func() {
		s.removeSubscriber(sub.id)
		s.deleteSession(sess.id)
	}()

	setSSEHeaders(w)
	w.WriteHeader(http.StatusOK)
	_, _ = fmt.Fprintf(w, "event: endpoint\ndata: /mcp?sessionId=%s\n\n", sess.id)
	flusher.Flush()

	s.streamSubscriber(w, flusher, r, sub)
}

func (s *Server) handlePostMCP(w http.ResponseWriter, r *http.Request) {
	sessionIDHeader := strings.TrimSpace(r.Header.Get(mcpSessionHeader))
	if sessionIDHeader != "" {
		if _, ok := s.getSession(sessionIDHeader); !ok {
			http.Error(w, "session not found", http.StatusNotFound)
			return
		}
	}

	legacySessionID := strings.TrimSpace(r.URL.Query().Get("sessionId"))
	if legacySessionID != "" {
		if _, ok := s.getSession(legacySessionID); !ok {
			http.Error(w, "legacy sse session not found", http.StatusNotFound)
			return
		}
	}

	r.Body = http.MaxBytesReader(w, r.Body, 4<<20)
	var req RPCRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeRPC(w, RPCResponse{JSONRPC: "2.0", Error: &RPCError{Code: -32700, Message: "invalid json: " + err.Error()}})
		return
	}

	if legacySessionID != "" {
		if isNotificationMethod(req) {
			w.WriteHeader(http.StatusAccepted)
			return
		}
		resp := s.HandleRequest(r.Context(), req)
		s.sendToSession(legacySessionID, "message", resp)
		w.WriteHeader(http.StatusAccepted)
		return
	}

	if isNotificationMethod(req) {
		w.WriteHeader(http.StatusAccepted)
		return
	}

	resp := s.HandleRequest(r.Context(), req)
	if req.Method == "initialize" && resp.Error == nil {
		sess := s.createSession(false)
		w.Header().Set(mcpSessionHeader, sess.id)
	}

	if prefersSSEOnly(r.Header.Get("Accept")) {
		flusher, ok := w.(http.Flusher)
		if ok {
			setSSEHeaders(w)
			w.WriteHeader(http.StatusOK)
			raw, _ := json.Marshal(resp)
			seq := s.eventSeq.Add(1)
			_, _ = fmt.Fprintf(w, "id: %d\nevent: message\ndata: %s\n\n", seq, raw)
			flusher.Flush()
			return
		}
	}
	writeRPC(w, resp)
}

func (s *Server) handleGetMCP(w http.ResponseWriter, r *http.Request) {
	if !acceptsSSE(r.Header.Get("Accept")) {
		http.Error(w, "Accept header must include text/event-stream", http.StatusNotAcceptable)
		return
	}
	sessionID := strings.TrimSpace(r.Header.Get(mcpSessionHeader))
	if sessionID != "" {
		if _, ok := s.getSession(sessionID); !ok {
			http.Error(w, "session not found", http.StatusNotFound)
			return
		}
	}
	flusher, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "streaming unsupported", http.StatusInternalServerError)
		return
	}

	sub := s.addSubscriber(sessionID, false)
	defer s.removeSubscriber(sub.id)

	setSSEHeaders(w)
	w.WriteHeader(http.StatusOK)
	_, _ = fmt.Fprint(w, ": connected\n\n")
	flusher.Flush()

	s.streamSubscriber(w, flusher, r, sub)
}

func (s *Server) handleDeleteMCP(w http.ResponseWriter, r *http.Request) {
	sessionID := strings.TrimSpace(r.Header.Get(mcpSessionHeader))
	if sessionID == "" {
		http.Error(w, "missing Mcp-Session-Id header", http.StatusBadRequest)
		return
	}
	if !s.deleteSession(sessionID) {
		http.Error(w, "session not found", http.StatusNotFound)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) streamSubscriber(w http.ResponseWriter, flusher http.Flusher, r *http.Request, sub *sseSubscriber) {
	s.mu.RLock()
	hb := s.heartbeatInterval
	s.mu.RUnlock()
	if hb <= 0 {
		hb = defaultSSEHeartbeatInterval
	}

	ticker := time.NewTicker(hb)
	defer ticker.Stop()

	for {
		select {
		case <-r.Context().Done():
			return
		case <-s.closed:
			return
		case <-sub.done:
			return
		case frame := <-sub.ch:
			raw, err := json.Marshal(frame.payload)
			if err != nil {
				continue
			}
			evt := frame.event
			if evt == "" {
				evt = "message"
			}
			if _, err := fmt.Fprintf(w, "id: %d\nevent: %s\ndata: %s\n\n", frame.id, evt, raw); err != nil {
				return
			}
			flusher.Flush()
		case <-ticker.C:
			if _, err := fmt.Fprint(w, ": ping\n\n"); err != nil {
				return
			}
			flusher.Flush()
		}
	}
}

func setSSEHeaders(w http.ResponseWriter) {
	w.Header().Set("Content-Type", "text/event-stream; charset=utf-8")
	w.Header().Set("Cache-Control", "no-cache, no-transform")
	w.Header().Set("X-Accel-Buffering", "no")
}

func acceptsSSE(accept string) bool {
	a := strings.ToLower(strings.TrimSpace(accept))
	if a == "" {
		return true
	}
	return strings.Contains(a, "text/event-stream") || strings.Contains(a, "*/*")
}

func prefersSSEOnly(accept string) bool {
	a := strings.ToLower(strings.TrimSpace(accept))
	if a == "" {
		return false
	}
	return strings.Contains(a, "text/event-stream") &&
		!strings.Contains(a, "application/json") &&
		!strings.Contains(a, "*/*")
}

func isNotificationMethod(req RPCRequest) bool {
	return strings.HasPrefix(req.Method, "notifications/") && req.ID == nil
}

func newSessionID() string {
	var b [12]byte
	if _, err := rand.Read(b[:]); err != nil {
		return fmt.Sprintf("mcp-sess-%d", time.Now().UnixNano())
	}
	return "mcp-" + hex.EncodeToString(b[:])
}

func newStreamID() string {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return fmt.Sprintf("stream-%d", time.Now().UnixNano())
	}
	return "sse-" + hex.EncodeToString(b[:])
}
