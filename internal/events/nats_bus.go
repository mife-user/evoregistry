package events

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/evoregistry/evoregistry/pkg/cloudevents"
)

const (
	defaultNATSSubjectPrefix = "evoregistry.events"
	defaultNATSConnectTO     = 5 * time.Second
	defaultNATSPublishTO     = 5 * time.Second
	defaultNATSReconnectWait = 300 * time.Millisecond
	maxNATSPayloadBytes      = 8 << 20 // 8 MiB 单消息上限防 OOM
)

// NATSConfig 配置纯 Go MIT NATS Core / JetStream 事件总线。
type NATSConfig struct {
	URL            string
	Stream         string
	SubjectPrefix  string
	QueueGroup     string
	UseJetStream   bool
	EnsureStream   bool
	DisableEcho    bool
	TLSConfig      *tls.Config
	MaxKeep        int
	ConnectTimeout time.Duration
	PublishTimeout time.Duration
	ReconnectWait  time.Duration
	DialContext    func(ctx context.Context, network, addr string) (net.Conn, error)
}

type natsSubscription struct {
	sid        string
	eventType  string
	subject    string
	queueGroup string
	handler    HandlerFunc
}

type natsServerInfo struct {
	TLSRequired bool `json:"tls_required"`
	Auth        bool `json:"auth_required"`
}

type jsPubAck struct {
	Stream    string `json:"stream,omitempty"`
	Seq       uint64 `json:"seq,omitempty"`
	Duplicate bool   `json:"duplicate,omitempty"`
	Error     *struct {
		Code        int    `json:"code"`
		ErrCode     int    `json:"err_code"`
		Description string `json:"description"`
	} `json:"error,omitempty"`
}

// NATSBus 基于 Go 标准库实现 NATS Core 与 JetStream 线协议，满足 EventBus 与 io.Closer 接口。
type NATSBus struct {
	cfg           NATSConfig
	hostPort      string
	user          string
	pass          string
	token         string
	useTLS        bool
	subjectPrefix string

	mu         sync.RWMutex
	subs       []natsSubscription
	recent     []cloudevents.Event
	maxKeep    int
	inboxes    map[string]chan []byte
	nextSID    atomic.Int64
	closed      bool
	closeCtx    context.Context
	closeCancel context.CancelFunc
	closeOnce   sync.Once
	dispatchCh  chan natsIncoming

	connMu sync.Mutex
	nc     net.Conn
	bw     *bufio.Writer

	wg sync.WaitGroup
}

type natsIncoming struct {
	event cloudevents.Event
}

// NewNATSBus 连接 NATS 服务器并启动后台读循环、重连与异步派发协程。
func NewNATSBus(cfg NATSConfig) (*NATSBus, error) {
	if strings.TrimSpace(cfg.URL) == "" {
		return nil, errors.New("nats url is required")
	}
	u, err := url.Parse(cfg.URL)
	if err != nil {
		return nil, fmt.Errorf("invalid nats url: %w", err)
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "nats" && scheme != "tls" {
		return nil, fmt.Errorf("unsupported nats scheme %q", u.Scheme)
	}
	host := u.Hostname()
	if host == "" {
		host = "127.0.0.1"
	}
	port := u.Port()
	if port == "" {
		port = "4222"
	}
	prefix := strings.TrimSpace(cfg.SubjectPrefix)
	if prefix == "" {
		prefix = defaultNATSSubjectPrefix
	}
	if strings.ContainsAny(prefix, " \t\r\n") {
		return nil, errors.New("invalid nats subject_prefix: whitespace not allowed")
	}
	if strings.ContainsAny(cfg.QueueGroup, " \t\r\n") {
		return nil, errors.New("invalid nats queue_group: whitespace not allowed")
	}
	if cfg.MaxKeep <= 0 {
		cfg.MaxKeep = 200
	}
	if cfg.ConnectTimeout <= 0 {
		cfg.ConnectTimeout = defaultNATSConnectTO
	}
	if cfg.PublishTimeout <= 0 {
		cfg.PublishTimeout = defaultNATSPublishTO
	}
	if cfg.ReconnectWait <= 0 {
		cfg.ReconnectWait = defaultNATSReconnectWait
	}

	closeCtx, closeCancel := context.WithCancel(context.Background())
	b := &NATSBus{
		cfg:           cfg,
		hostPort:      net.JoinHostPort(host, port),
		useTLS:        scheme == "tls",
		subjectPrefix: prefix,
		maxKeep:       cfg.MaxKeep,
		inboxes:       make(map[string]chan []byte),
		closeCtx:      closeCtx,
		closeCancel:   closeCancel,
		dispatchCh:    make(chan natsIncoming, 512),
	}
	if u.User != nil {
		username := u.User.Username()
		if pw, hasPW := u.User.Password(); hasPW {
			b.user = username
			b.pass = pw
		} else {
			b.token = username
		}
	}

	nc, br, bw, err := b.dialAndHandshake(context.Background())
	if err != nil {
		return nil, err
	}
	b.connMu.Lock()
	b.nc = nc
	b.bw = bw
	b.connMu.Unlock()

	b.wg.Add(2)
	go b.dispatchLoop()
	go b.ioLoop(nc, br)

	if cfg.UseJetStream && cfg.EnsureStream && strings.TrimSpace(cfg.Stream) != "" {
		if err := b.ensureStream(context.Background()); err != nil {
			_ = b.Close()
			return nil, fmt.Errorf("ensure jetstream %q: %w", cfg.Stream, err)
		}
	}
	return b, nil
}

func (b *NATSBus) dialAndHandshake(ctx context.Context) (net.Conn, *bufio.Reader, *bufio.Writer, error) {
	dialCtx, cancel := context.WithTimeout(ctx, b.cfg.ConnectTimeout)
	defer cancel()

	dialFn := b.cfg.DialContext
	if dialFn == nil {
		d := &net.Dialer{Timeout: b.cfg.ConnectTimeout}
		dialFn = d.DialContext
	}
	nc, err := dialFn(dialCtx, "tcp", b.hostPort)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("dial nats %s: %w", b.hostPort, err)
	}
	cleanup := func() { _ = nc.Close() }

	_ = nc.SetDeadline(time.Now().Add(b.cfg.ConnectTimeout))
	defer func() { _ = nc.SetDeadline(time.Time{}) }()

	br := bufio.NewReaderSize(nc, 16*1024)
	line, err := br.ReadString('\n')
	if err != nil {
		cleanup()
		return nil, nil, nil, fmt.Errorf("nats read INFO: %w", err)
	}
	if !strings.HasPrefix(line, "INFO ") {
		cleanup()
		return nil, nil, nil, fmt.Errorf("nats expected INFO, got %q", strings.TrimSpace(line))
	}
	var info natsServerInfo
	if err := json.Unmarshal([]byte(strings.TrimSpace(strings.TrimPrefix(line, "INFO "))), &info); err != nil {
		cleanup()
		return nil, nil, nil, fmt.Errorf("nats parse INFO: %w", err)
	}

	if b.useTLS || info.TLSRequired {
		host, _, _ := net.SplitHostPort(b.hostPort)
		tlsCfg := &tls.Config{MinVersion: tls.VersionTLS12, ServerName: host}
		if b.cfg.TLSConfig != nil {
			tlsCfg = b.cfg.TLSConfig.Clone()
			if tlsCfg.ServerName == "" {
				tlsCfg.ServerName = host
			}
		}
		tconn := tls.Client(nc, tlsCfg)
		if err := tconn.Handshake(); err != nil {
			cleanup()
			return nil, nil, nil, fmt.Errorf("nats TLS handshake: %w", err)
		}
		nc = tconn
		br = bufio.NewReaderSize(nc, 16*1024)
	}
	bw := bufio.NewWriterSize(nc, 16*1024)

	connectPayload := map[string]any{
		"verbose":  false,
		"pedantic": false,
		"headers":  true,
		"echo":     !b.cfg.DisableEcho,
		"lang":     "go",
		"version":  "evoregistry-nats-1.0",
		"protocol": 1,
	}
	if b.user != "" {
		connectPayload["user"] = b.user
		connectPayload["pass"] = b.pass
	}
	if b.token != "" {
		connectPayload["auth_token"] = b.token
	}
	cBytes, _ := json.Marshal(connectPayload)
	if _, err := fmt.Fprintf(bw, "CONNECT %s\r\nPING\r\n", cBytes); err != nil {
		cleanup()
		return nil, nil, nil, err
	}
	if err := bw.Flush(); err != nil {
		cleanup()
		return nil, nil, nil, err
	}

	for {
		resp, err := br.ReadString('\n')
		if err != nil {
			cleanup()
			return nil, nil, nil, fmt.Errorf("nats handshake wait PONG: %w", err)
		}
		trimmed := strings.TrimSpace(resp)
		if trimmed == "PONG" {
			break
		}
		if trimmed == "+OK" {
			continue
		}
		if strings.HasPrefix(trimmed, "-ERR") {
			cleanup()
			return nil, nil, nil, fmt.Errorf("nats server error: %s", trimmed)
		}
	}
	return nc, br, bw, nil
}

func (b *NATSBus) ensureStream(ctx context.Context) error {
	streamName := strings.TrimSpace(b.cfg.Stream)
	if streamName == "" || strings.ContainsAny(streamName, " \t\r\n.*>") {
		return fmt.Errorf("invalid jetstream name %q", b.cfg.Stream)
	}
	reqBody, _ := json.Marshal(map[string]any{
		"name":     streamName,
		"subjects": []string{b.subjectPrefix + ".>"},
	})
	respBytes, err := b.requestRaw(ctx, "$JS.API.STREAM.CREATE."+streamName, reqBody)
	if err != nil {
		return err
	}
	var ack struct {
		Error *struct {
			Code        int    `json:"code"`
			Description string `json:"description"`
		} `json:"error,omitempty"`
	}
	if json.Unmarshal(respBytes, &ack) == nil && ack.Error != nil && ack.Error.Code != 0 {
		return fmt.Errorf("jetstream error (%d): %s", ack.Error.Code, ack.Error.Description)
	}
	return nil
}

func (b *NATSBus) subjectForEvent(eventType string) (string, error) {
	if strings.TrimSpace(eventType) == "" || strings.ContainsAny(eventType, " \t\r\n") {
		return "", fmt.Errorf("invalid event type for nats subject: %q", eventType)
	}
	if eventType == "*" {
		return b.subjectPrefix + ".>", nil
	}
	return b.subjectPrefix + "." + eventType, nil
}

// Subscribe 注册事件订阅并向 NATS 发送 SUB 指令（支持通配符 "*"）。
func (b *NATSBus) Subscribe(eventType string, handler HandlerFunc) {
	if handler == nil {
		return
	}
	subj, err := b.subjectForEvent(eventType)
	if err != nil {
		return
	}
	sid := strconv.FormatInt(b.nextSID.Add(1), 10)
	sub := natsSubscription{
		sid:        sid,
		eventType:  eventType,
		subject:    subj,
		queueGroup: strings.TrimSpace(b.cfg.QueueGroup),
		handler:    handler,
	}

	b.mu.Lock()
	if b.closed {
		b.mu.Unlock()
		return
	}
	b.subs = append(b.subs, sub)
	b.mu.Unlock()

	_ = b.sendSub(sub)
}

func (b *NATSBus) sendSub(sub natsSubscription) error {
	b.connMu.Lock()
	defer b.connMu.Unlock()
	if b.bw == nil {
		return errors.New("nats connection not ready")
	}
	var line string
	if sub.queueGroup != "" {
		line = fmt.Sprintf("SUB %s %s %s\r\n", sub.subject, sub.queueGroup, sub.sid)
	} else {
		line = fmt.Sprintf("SUB %s %s\r\n", sub.subject, sub.sid)
	}
	if _, err := b.bw.WriteString(line); err != nil {
		return err
	}
	return b.bw.Flush()
}

// Publish 将 CloudEvent 发布到 NATS（JetStream 模式等待 PubAck，确保 Outbox 可靠投递）。
func (b *NATSBus) Publish(ctx context.Context, evt cloudevents.Event) error {
	if ctx == nil {
		ctx = context.Background()
	}
	b.mu.RLock()
	closed := b.closed
	b.mu.RUnlock()
	if closed {
		return errors.New("nats bus closed")
	}

	subj, err := b.subjectForEvent(evt.Type)
	if err != nil {
		return err
	}
	payload, err := json.Marshal(evt)
	if err != nil {
		return err
	}
	if len(payload) > maxNATSPayloadBytes {
		return fmt.Errorf("nats payload %d exceeds limit %d", len(payload), maxNATSPayloadBytes)
	}

	hdr := "NATS/1.0\r\nNats-Msg-Id: " + sanitizeHeaderValue(evt.ID) + "\r\n\r\n"
	if b.cfg.UseJetStream {
		ackBytes, err := b.requestWithHeaders(ctx, subj, hdr, payload)
		if err != nil {
			return err
		}
		var ack jsPubAck
		if err := json.Unmarshal(ackBytes, &ack); err != nil {
			return fmt.Errorf("nats jetstream invalid puback: %w", err)
		}
		if ack.Error != nil {
			return fmt.Errorf("nats jetstream puback error (%d): %s", ack.Error.Code, ack.Error.Description)
		}
		b.appendRecent(evt)
		return nil
	}

	if err := b.writeHPUB(subj, "", hdr, payload); err != nil {
		return err
	}
	b.appendRecent(evt)
	return nil
}

func sanitizeHeaderValue(s string) string {
	return strings.NewReplacer("\r", "", "\n", "").Replace(s)
}

func (b *NATSBus) writeHPUB(subject, replyTo, hdr string, payload []byte) error {
	b.connMu.Lock()
	defer b.connMu.Unlock()
	if b.bw == nil {
		return errors.New("nats disconnected")
	}
	hdrLen := len(hdr)
	totalLen := hdrLen + len(payload)
	var cmd string
	if replyTo != "" {
		cmd = fmt.Sprintf("HPUB %s %s %d %d\r\n", subject, replyTo, hdrLen, totalLen)
	} else {
		cmd = fmt.Sprintf("HPUB %s %d %d\r\n", subject, hdrLen, totalLen)
	}
	if _, err := b.bw.WriteString(cmd); err != nil {
		return err
	}
	if _, err := b.bw.WriteString(hdr); err != nil {
		return err
	}
	if _, err := b.bw.Write(payload); err != nil {
		return err
	}
	if _, err := b.bw.WriteString("\r\n"); err != nil {
		return err
	}
	return b.bw.Flush()
}

func (b *NATSBus) requestRaw(ctx context.Context, subject string, payload []byte) ([]byte, error) {
	return b.requestWithHeaders(ctx, subject, "", payload)
}

func (b *NATSBus) requestWithHeaders(ctx context.Context, subject, hdr string, payload []byte) ([]byte, error) {
	inbox := newInboxSubject()
	sid := "inbox-" + strconv.FormatInt(b.nextSID.Add(1), 10)
	ch := make(chan []byte, 1)

	b.mu.Lock()
	if b.closed {
		b.mu.Unlock()
		return nil, errors.New("nats bus closed")
	}
	b.inboxes[inbox] = ch
	b.mu.Unlock()

	defer func() {
		b.mu.Lock()
		delete(b.inboxes, inbox)
		b.mu.Unlock()
		b.connMu.Lock()
		if b.bw != nil {
			_, _ = fmt.Fprintf(b.bw, "UNSUB %s\r\n", sid)
			_ = b.bw.Flush()
		}
		b.connMu.Unlock()
	}()

	b.connMu.Lock()
	if b.bw == nil {
		b.connMu.Unlock()
		return nil, errors.New("nats disconnected")
	}
	_, err := fmt.Fprintf(b.bw, "SUB %s %s\r\n", inbox, sid)
	if err == nil {
		err = b.bw.Flush()
	}
	b.connMu.Unlock()
	if err != nil {
		return nil, err
	}

	if hdr != "" {
		err = b.writeHPUB(subject, inbox, hdr, payload)
	} else {
		b.connMu.Lock()
		if b.bw == nil {
			b.connMu.Unlock()
			return nil, errors.New("nats disconnected")
		}
		_, err = fmt.Fprintf(b.bw, "PUB %s %s %d\r\n", subject, inbox, len(payload))
		if err == nil {
			_, err = b.bw.Write(payload)
		}
		if err == nil {
			_, err = b.bw.WriteString("\r\n")
		}
		if err == nil {
			err = b.bw.Flush()
		}
		b.connMu.Unlock()
	}
	if err != nil {
		return nil, err
	}

	to := b.cfg.PublishTimeout
	timer := time.NewTimer(to)
	defer timer.Stop()

	select {
	case resp := <-ch:
		return resp, nil
	case <-timer.C:
		return nil, fmt.Errorf("nats request timeout on %s", subject)
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-b.closeCtx.Done():
		return nil, errors.New("nats bus closed")
	}
}

func (b *NATSBus) ioLoop(nc net.Conn, br *bufio.Reader) {
	defer b.wg.Done()
	for {
		err := b.readLoop(br)
		if err == nil {
			return
		}
		_ = nc.Close()
		b.connMu.Lock()
		if b.nc == nc {
			b.nc = nil
			b.bw = nil
		}
		b.connMu.Unlock()

		for {
			select {
			case <-b.closeCtx.Done():
				return
			case <-time.After(b.cfg.ReconnectWait):
			}
			newNC, newBR, newBW, dialErr := b.dialAndHandshake(b.closeCtx)
			if dialErr != nil {
				continue
			}

			b.mu.RLock()
			closed := b.closed
			subsCopy := append([]natsSubscription(nil), b.subs...)
			b.mu.RUnlock()
			if closed {
				_ = newNC.Close()
				return
			}

			b.connMu.Lock()
			if b.closeCtx.Err() != nil {
				b.connMu.Unlock()
				_ = newNC.Close()
				return
			}
			for _, sub := range subsCopy {
				var line string
				if sub.queueGroup != "" {
					line = fmt.Sprintf("SUB %s %s %s\r\n", sub.subject, sub.queueGroup, sub.sid)
				} else {
					line = fmt.Sprintf("SUB %s %s\r\n", sub.subject, sub.sid)
				}
				_, _ = newBW.WriteString(line)
			}
			_ = newBW.Flush()
			b.nc = newNC
			b.bw = newBW
			b.connMu.Unlock()
			nc = newNC
			br = newBR
			break
		}
	}
}

func (b *NATSBus) readLoop(br *bufio.Reader) error {
	for {
		select {
		case <-b.closeCtx.Done():
			return nil
		default:
		}
		line, err := br.ReadString('\n')
		if err != nil {
			return err
		}
		trimmed := strings.TrimRight(line, "\r\n")
		switch {
		case trimmed == "PING":
			b.connMu.Lock()
			if b.bw != nil {
				_, _ = b.bw.WriteString("PONG\r\n")
				_ = b.bw.Flush()
			}
			b.connMu.Unlock()
		case trimmed == "PONG" || trimmed == "+OK" || strings.HasPrefix(trimmed, "INFO "):
		case strings.HasPrefix(trimmed, "-ERR"):
			// 服务端报错不断开除非连接中断
		case strings.HasPrefix(trimmed, "MSG "):
			if err := b.handleMSG(br, strings.TrimPrefix(trimmed, "MSG "), false); err != nil {
				return err
			}
		case strings.HasPrefix(trimmed, "HMSG "):
			if err := b.handleMSG(br, strings.TrimPrefix(trimmed, "HMSG "), true); err != nil {
				return err
			}
		}
	}
}

func (b *NATSBus) handleMSG(br *bufio.Reader, argsLine string, hasHeaders bool) error {
	fields := strings.Fields(argsLine)
	if (!hasHeaders && len(fields) < 3) || (hasHeaders && len(fields) < 4) {
		return fmt.Errorf("nats malformed MSG header: %q", argsLine)
	}
	subject := fields[0]
	var hdrLen, totalLen int
	var err error
	if hasHeaders {
		hdrLen, err = strconv.Atoi(fields[len(fields)-2])
		if err != nil || hdrLen < 0 {
			return fmt.Errorf("nats invalid HMSG header len")
		}
		totalLen, err = strconv.Atoi(fields[len(fields)-1])
		if err != nil || totalLen < hdrLen || totalLen > maxNATSPayloadBytes {
			return fmt.Errorf("nats invalid HMSG total len %d", totalLen)
		}
	} else {
		totalLen, err = strconv.Atoi(fields[len(fields)-1])
		if err != nil || totalLen < 0 || totalLen > maxNATSPayloadBytes {
			return fmt.Errorf("nats invalid MSG total len %d", totalLen)
		}
	}

	buf := make([]byte, totalLen+2)
	if _, err := io.ReadFull(br, buf); err != nil {
		return err
	}
	payload := buf[hdrLen:totalLen]

	// 1. 优先路由到请求-响应 inbox
	b.mu.RLock()
	inboxCh, isInbox := b.inboxes[subject]
	b.mu.RUnlock()
	if isInbox {
		cp := make([]byte, len(payload))
		copy(cp, payload)
		select {
		case inboxCh <- cp:
		default:
		}
		return nil
	}

	// 2. 反序列化 CloudEvent 并投入异步派发队列
	var evt cloudevents.Event
	if err := json.Unmarshal(bytes.TrimSpace(payload), &evt); err != nil {
		return nil
	}
	b.appendRecent(evt)
	select {
	case b.dispatchCh <- natsIncoming{event: evt}:
	case <-b.closeCtx.Done():
	default:
		// 慢消费者保护：避免 dispatchCh 满载阻塞 readLoop 导致 PING/PONG 心跳超时
	}
	return nil
}

func (b *NATSBus) dispatchLoop() {
	defer b.wg.Done()
	for {
		select {
		case <-b.closeCtx.Done():
			return
		case item := <-b.dispatchCh:
			b.mu.RLock()
			var matched []HandlerFunc
			for _, sub := range b.subs {
				if sub.eventType == "*" || sub.eventType == item.event.Type {
					matched = append(matched, sub.handler)
				}
			}
			b.mu.RUnlock()
			for _, h := range matched {
				if b.closeCtx.Err() != nil {
					return
				}
				_ = h(b.closeCtx, item.event)
			}
		}
	}
}

func (b *NATSBus) appendRecent(evt cloudevents.Event) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if len(b.recent) > 0 && b.recent[len(b.recent)-1].ID == evt.ID && evt.ID != "" {
		return
	}
	b.recent = append(b.recent, evt)
	if len(b.recent) > b.maxKeep {
		b.recent = b.recent[len(b.recent)-b.maxKeep:]
	}
}

// RecentEvents 按时间倒序返回最近事件快照。
func (b *NATSBus) RecentEvents(limit int) []cloudevents.Event {
	b.mu.RLock()
	defer b.mu.RUnlock()
	if limit <= 0 || limit > len(b.recent) {
		limit = len(b.recent)
	}
	out := make([]cloudevents.Event, limit)
	for i := 0; i < limit; i++ {
		out[i] = b.recent[len(b.recent)-1-i]
	}
	return out
}

// Close 幂等关闭 NATS 连接并等待后台协程全部退出。
func (b *NATSBus) Close() error {
	b.closeOnce.Do(func() {
		b.mu.Lock()
		b.closed = true
		b.mu.Unlock()
		b.closeCancel()

		b.connMu.Lock()
		if b.nc != nil {
			_ = b.nc.Close()
		}
		b.connMu.Unlock()
	})
	b.wg.Wait()
	return nil
}

func newInboxSubject() string {
	var raw [8]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return fmt.Sprintf("_INBOX.%d", time.Now().UnixNano())
	}
	return "_INBOX." + hex.EncodeToString(raw[:])
}
