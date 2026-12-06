package mcp

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	mcpSessionHeader       = "Mcp-Session-Id"
	subscriberChannelDepth = 32
	maxSSEStreams          = 256
	defaultSessionTTL      = 30 * time.Minute
	sseWriteDeadline       = 10 * time.Second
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
	id       string
	legacy   bool
	lastSeen time.Time
}

func (s *Server) isClosed() bool {
	s.mu.RLock()
	closed := s.closedFlag
	s.mu.RUnlock()
	return closed
}

func (s *Server) createSession(legacy bool) *mcpSession {
	now := time.Now().UTC()
	sess := &mcpSession{
		id:       newSessionID(),
		legacy:   legacy,
		lastSeen: now,
	}
	s.mu.Lock()
	if !s.closedFlag {
		// 惰性淘汰过期会话，防止长期运行内存泄漏
		for id, cur := range s.sessions {
			if !cur.legacy && now.Sub(cur.lastSeen) > defaultSessionTTL {
				delete(s.sessions, id)
			}
		}
		s.sessions[sess.id] = sess
	}
	s.mu.Unlock()
	return sess
}

func (s *Server) getSessionForMode(id string, wantLegacy bool) (*mcpSession, bool) {
	if id == "" {
		return nil, false
	}
	now := time.Now().UTC()
	s.mu.Lock()
	defer s.mu.Unlock()
	sess, ok := s.sessions[id]
	if !ok || sess.legacy != wantLegacy {
		return nil, false
	}
	if !sess.legacy && now.Sub(sess.lastSeen) > defaultSessionTTL {
		delete(s.sessions, id)
		return nil, false
	}
	sess.lastSeen = now
	return sess, true
}

func (s *Server) deleteSessionForMode(id string, wantLegacy bool) bool {
	if id == "" {
		return false
	}
	s.mu.Lock()
	sess, existed := s.sessions[id]
	if !existed || sess.legacy != wantLegacy {
		s.mu.Unlock()
		return false
	}
	delete(s.sessions, id)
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
	return true
}

func (s *Server) addSubscriber(sessionID string, legacy bool) (*sseSubscriber, error) {
	sub := &sseSubscriber{
		id:        newStreamID(),
		sessionID: sessionID,
		legacy:    legacy,
		ch:        make(chan sseFrame, subscriberChannelDepth),
		done:      make(chan struct{}),
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closedFlag {
		sub.close()
		return nil, errors.New("mcp server closed")
	}
	if len(s.streams) >= maxSSEStreams {
		sub.close()
		return nil, errors.New("too many active SSE subscribers")
	}
	s.streams[sub.id] = sub
	return sub, nil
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

func (s *Server) sendToSession(sessionID string, eventName string, payload any) (delivered bool, active bool) {
	if sessionID == "" {
		return false, false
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
		return false, false
	}
	frame := sseFrame{
		id:      s.eventSeq.Add(1),
		event:   eventName,
		payload: payload,
	}
	for _, sub := range targets {
		select {
		case <-sub.done:
			continue
		default:
			active = true
		}
		select {
		case <-sub.done:
		case sub.ch <- frame:
			delivered = true
		case <-time.After(50 * time.Millisecond):
			// 目标流队列持续满载
		}
	}
	return delivered, active
}

// NotifyToolsListChanged 非阻塞向全部活跃 SSE / Stdio 订阅者广播 notifications/tools/list_changed。
func (s *Server) NotifyToolsListChanged(_ context.Context) {
	s.mu.RLock()
	if s.closedFlag || len(s.streams) == 0 {
		s.mu.RUnlock()
		return
	}
	subs := make([]*sseSubscriber, 0, len(s.streams))
	for _, sub := range s.streams {
		subs = append(subs, sub)
	}
	s.mu.RUnlock()

	notif := RPCNotification{
		JSONRPC: "2.0",
		Method:  "notifications/tools/list_changed",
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
	if s.isClosed() {
		http.Error(w, "mcp server closed", http.StatusServiceUnavailable)
		return
	}
	if !validateMCPOrigin(r) {
		http.Error(w, "forbidden origin", http.StatusForbidden)
		return
	}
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
	if s.isClosed() {
		http.Error(w, "mcp server closed", http.StatusServiceUnavailable)
		return
	}
	if !validateMCPOrigin(r) {
		http.Error(w, "forbidden origin", http.StatusForbidden)
		return
	}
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
	sub, err := s.addSubscriber(sess.id, true)
	if err != nil {
		s.deleteSessionForMode(sess.id, true)
		http.Error(w, err.Error(), http.StatusServiceUnavailable)
		return
	}
	defer func() {
		s.removeSubscriber(sub.id)
		s.deleteSessionForMode(sess.id, true)
	}()

	setSSEHeaders(w)
	w.WriteHeader(http.StatusOK)
	if err := writeSSEFrameWithDeadline(w, flusher, fmt.Sprintf("event: endpoint\ndata: /mcp?sessionId=%s\n\n", sess.id)); err != nil {
		return
	}

	s.streamSubscriber(w, flusher, r, sub)
}

func (s *Server) handlePostMCP(w http.ResponseWriter, r *http.Request) {
	if !isJSONContentType(r.Header.Get("Content-Type")) {
		http.Error(w, "Content-Type must be application/json", http.StatusUnsupportedMediaType)
		return
	}

	sessionIDHeader := strings.TrimSpace(r.Header.Get(mcpSessionHeader))
	legacySessionID := strings.TrimSpace(r.URL.Query().Get("sessionId"))
	if sessionIDHeader != "" && legacySessionID != "" {
		http.Error(w, "cannot combine Mcp-Session-Id header with legacy sessionId query", http.StatusBadRequest)
		return
	}

	if sessionIDHeader != "" {
		if _, ok := s.getSessionForMode(sessionIDHeader, false); !ok {
			http.Error(w, "session not found", http.StatusNotFound)
			return
		}
	}
	if legacySessionID != "" {
		if _, ok := s.getSessionForMode(legacySessionID, true); !ok {
			http.Error(w, "legacy sse session not found", http.StatusNotFound)
			return
		}
	}

	r.Body = http.MaxBytesReader(w, r.Body, 4<<20)
	bodyBytes, err := io.ReadAll(r.Body)
	if err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			http.Error(w, "request entity too large", http.StatusRequestEntityTooLarge)
			return
		}
		writeRPCStatus(w, http.StatusBadRequest, RPCResponse{JSONRPC: "2.0", Error: &RPCError{Code: -32700, Message: "read body error: " + err.Error()}})
		return
	}

	req, hasID, parseErr := decodeRPCRequestBytes(bodyBytes)
	if parseErr != nil {
		writeRPCStatus(w, http.StatusBadRequest, RPCResponse{JSONRPC: "2.0", Error: &RPCError{Code: -32700, Message: "invalid json: " + parseErr.Error()}})
		return
	}
	if req.JSONRPC != "2.0" || req.Method == "" {
		writeRPCStatus(w, http.StatusBadRequest, RPCResponse{JSONRPC: "2.0", ID: req.ID, Error: &RPCError{Code: -32600, Message: "invalid json-rpc 2.0 request"}})
		return
	}

	if legacySessionID != "" {
		if !hasID {
			w.WriteHeader(http.StatusAccepted)
			return
		}
		resp := s.HandleRequest(r.Context(), req)
		delivered, active := s.sendToSession(legacySessionID, "message", resp)
		if !active {
			http.Error(w, "legacy sse stream disconnected", http.StatusGone)
			return
		}
		if !delivered {
			http.Error(w, "legacy sse stream backpressure full", http.StatusServiceUnavailable)
			return
		}
		w.WriteHeader(http.StatusAccepted)
		return
	}

	if !hasID {
		w.WriteHeader(http.StatusAccepted)
		return
	}

	acceptHdr := r.Header.Get("Accept")
	if !acceptsJSON(acceptHdr) && !acceptsSSE(acceptHdr) {
		http.Error(w, "Accept header must include application/json or text/event-stream", http.StatusNotAcceptable)
		return
	}

	wantSSE := prefersSSEOnly(acceptHdr)
	var flusher http.Flusher
	if wantSSE {
		var ok bool
		flusher, ok = w.(http.Flusher)
		if !ok {
			http.Error(w, "streaming unsupported", http.StatusNotAcceptable)
			return
		}
	}

	resp := s.HandleRequest(r.Context(), req)
	if req.Method == "initialize" && resp.Error == nil {
		sess := s.createSession(false)
		w.Header().Set(mcpSessionHeader, sess.id)
	}

	if wantSSE {
		raw, err := json.Marshal(resp)
		if err != nil {
			writeRPCStatus(w, http.StatusInternalServerError, RPCResponse{JSONRPC: "2.0", ID: req.ID, Error: &RPCError{Code: -32603, Message: err.Error()}})
			return
		}
		setSSEHeaders(w)
		w.WriteHeader(http.StatusOK)
		seq := s.eventSeq.Add(1)
		_ = writeSSEFrameWithDeadline(w, flusher, fmt.Sprintf("id: %d\nevent: message\ndata: %s\n\n", seq, raw))
		return
	}
	writeRPCStatus(w, http.StatusOK, resp)
}

func (s *Server) handleGetMCP(w http.ResponseWriter, r *http.Request) {
	if !acceptsSSE(r.Header.Get("Accept")) {
		http.Error(w, "Accept header must include text/event-stream", http.StatusNotAcceptable)
		return
	}
	sessionID := strings.TrimSpace(r.Header.Get(mcpSessionHeader))
	if sessionID != "" {
		if _, ok := s.getSessionForMode(sessionID, false); !ok {
			http.Error(w, "session not found", http.StatusNotFound)
			return
		}
	}
	flusher, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "streaming unsupported", http.StatusInternalServerError)
		return
	}

	sub, err := s.addSubscriber(sessionID, false)
	if err != nil {
		http.Error(w, err.Error(), http.StatusServiceUnavailable)
		return
	}
	defer s.removeSubscriber(sub.id)

	setSSEHeaders(w)
	w.WriteHeader(http.StatusOK)
	if err := writeSSEFrameWithDeadline(w, flusher, ": connected\n\n"); err != nil {
		return
	}

	s.streamSubscriber(w, flusher, r, sub)
}

func (s *Server) handleDeleteMCP(w http.ResponseWriter, r *http.Request) {
	sessionID := strings.TrimSpace(r.Header.Get(mcpSessionHeader))
	if sessionID == "" {
		http.Error(w, "missing Mcp-Session-Id header", http.StatusBadRequest)
		return
	}
	if !s.deleteSessionForMode(sessionID, false) {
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
			msg := fmt.Sprintf("id: %d\nevent: %s\ndata: %s\n\n", frame.id, evt, raw)
			if err := writeSSEFrameWithDeadline(w, flusher, msg); err != nil {
				return
			}
		case <-ticker.C:
			if err := writeSSEFrameWithDeadline(w, flusher, ": ping\n\n"); err != nil {
				return
			}
		}
	}
}

func writeSSEFrameWithDeadline(w http.ResponseWriter, flusher http.Flusher, payload string) error {
	rc := http.NewResponseController(w)
	_ = rc.SetWriteDeadline(time.Now().Add(sseWriteDeadline))
	_, err := io.WriteString(w, payload)
	if err == nil {
		flusher.Flush()
	}
	_ = rc.SetWriteDeadline(time.Time{})
	return err
}

func setSSEHeaders(w http.ResponseWriter) {
	w.Header().Set("Content-Type", "text/event-stream; charset=utf-8")
	w.Header().Set("Cache-Control", "no-cache, no-transform")
	w.Header().Set("X-Accel-Buffering", "no")
}

func validateMCPOrigin(r *http.Request) bool {
	origin := strings.TrimSpace(r.Header.Get("Origin"))
	if origin == "" {
		return true
	}
	u, err := url.Parse(origin)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return false
	}
	originHost := strings.ToLower(u.Hostname())
	if originHost == "127.0.0.1" || originHost == "localhost" || originHost == "::1" {
		return true
	}
	reqHost := r.Host
	if h, _, splitErr := net.SplitHostPort(reqHost); splitErr == nil {
		reqHost = h
	}
	return strings.EqualFold(originHost, strings.Trim(reqHost, "[]"))
}

func isJSONContentType(ct string) bool {
	if strings.TrimSpace(ct) == "" {
		return false
	}
	mediaType, _, err := mime.ParseMediaType(ct)
	if err != nil {
		return false
	}
	return strings.EqualFold(mediaType, "application/json")
}

func decodeRPCRequestBytes(data []byte) (req RPCRequest, hasID bool, err error) {
	type rawRPC struct {
		JSONRPC string           `json:"jsonrpc"`
		ID      *json.RawMessage `json:"id"`
		Method  string           `json:"method"`
		Params  json.RawMessage  `json:"params,omitempty"`
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	var raw rawRPC
	if err := dec.Decode(&raw); err != nil {
		return RPCRequest{}, false, err
	}
	var trailing any
	if err2 := dec.Decode(&trailing); !errors.Is(err2, io.EOF) {
		return RPCRequest{}, false, errors.New("unexpected trailing JSON content")
	}
	req = RPCRequest{
		JSONRPC: raw.JSONRPC,
		Method:  raw.Method,
		Params:  raw.Params,
	}
	if raw.ID != nil {
		hasID = true
		var idVal any
		if err := json.Unmarshal(*raw.ID, &idVal); err != nil {
			return RPCRequest{}, false, err
		}
		req.ID = idVal
	}
	return req, hasID, nil
}

func mediaQValue(accept, target string) (matched bool, q float64) {
	a := strings.TrimSpace(accept)
	if a == "" {
		return true, 1.0
	}
	bestQ := -1.0
	for _, part := range strings.Split(a, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		mediaType, params, err := mime.ParseMediaType(part)
		if err != nil {
			continue
		}
		mediaType = strings.ToLower(mediaType)
		if mediaType != target && mediaType != "*/*" {
			continue
		}
		qv := 1.0
		if rawQ, ok := params["q"]; ok {
			parsedQ, err := strconv.ParseFloat(rawQ, 64)
			if err != nil || parsedQ < 0 || parsedQ > 1 {
				continue
			}
			qv = parsedQ
		}
		if qv > bestQ {
			bestQ = qv
		}
	}
	if bestQ <= 0 {
		return false, 0
	}
	return true, bestQ
}

func acceptsJSON(accept string) bool {
	ok, _ := mediaQValue(accept, "application/json")
	return ok
}

func acceptsSSE(accept string) bool {
	ok, _ := mediaQValue(accept, "text/event-stream")
	return ok
}

func prefersSSEOnly(accept string) bool {
	if strings.TrimSpace(accept) == "" {
		return false
	}
	sseOK, sseQ := mediaQValue(accept, "text/event-stream")
	jsonOK, jsonQ := mediaQValue(accept, "application/json")
	return sseOK && (!jsonOK || sseQ > jsonQ)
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
