package transport

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/gorilla/websocket"
	"github.com/liudf0716/clawwrt/internal/config"
	"github.com/liudf0716/clawwrt/internal/sysutil"
)

type Dispatcher interface {
	Dispatch(op, reqID string, raw json.RawMessage) ([]byte, error)
	GetHeartbeatPayload() map[string]interface{}
}

type WSClient struct {
	cfg                       *config.Config
	conn                      *websocket.Conn
	mu                        sync.Mutex
	hostapdMu                 sync.Mutex
	hostapdWirelessMu         sync.RWMutex
	dispatcher                Dispatcher
	startTime                 time.Time
	stopCh                    chan struct{}
	hostapdConnectStarted     map[string]time.Time
	hostapdDisconnectStarted  map[string]time.Time
	hostapdDisconnectReported map[string]time.Time
	hostapdWirelessByIface    map[string]hostapdWirelessInfo
}

func NewWSClient(cfg *config.Config, d Dispatcher) *WSClient {
	return &WSClient{
		cfg:                       cfg,
		dispatcher:                d,
		startTime:                 time.Now(),
		stopCh:                    make(chan struct{}),
		hostapdConnectStarted:     make(map[string]time.Time),
		hostapdDisconnectStarted:  make(map[string]time.Time),
		hostapdDisconnectReported: make(map[string]time.Time),
		hostapdWirelessByIface:    make(map[string]hostapdWirelessInfo),
	}
}

func (c *WSClient) Run(ctx context.Context) error {
	backoff := 2 * time.Second
	go c.runHostapdEventWatchers(ctx)

	for {
		err := c.connect(ctx)
		if err != nil {
			log.Printf("Connect error: %v, retrying in %v...", err, backoff)
			select {
			case <-time.After(backoff):
				backoff *= 2
				if backoff > 60*time.Second {
					backoff = 60 * time.Second
				}
				continue
			case <-ctx.Done():
				return ctx.Err()
			}
		}

		// Reset backoff on success
		backoff = 2 * time.Second

		// Successfully connected, start read loop and heartbeat
		errCh := make(chan error, 2)
		go func() { errCh <- c.readLoop(ctx) }()
		go func() { errCh <- c.heartbeatLoop(ctx) }()

		select {
		case err := <-errCh:
			log.Printf("Connection lost: %v", err)
			c.close()
		case <-ctx.Done():
			c.close()
			return ctx.Err()
		}
	}
}

func (c *WSClient) connect(ctx context.Context) error {
	scheme := "ws"
	if c.cfg.UseSSL {
		scheme = "wss"
	}

	u := url.URL{
		Scheme: scheme,
		Host:   fmt.Sprintf("%s:%d", c.cfg.ServerAddr, c.cfg.ServerPort),
		Path:   c.cfg.WSPath,
	}

	log.Printf(
		"Connecting to %s (protocol=%s tls_skip_verify=%t tls_server_name=%q tls_ca_file_set=%t)...",
		u.String(),
		c.cfg.Protocol,
		c.cfg.TLSSkipVerify,
		c.cfg.TLSServerName,
		strings.TrimSpace(c.cfg.TLSCAFile) != "",
	)

	dialer, err := newWebSocketDialer(c.cfg)
	if err != nil {
		return err
	}

	conn, resp, err := dialer.DialContext(ctx, u.String(), nil)
	if err != nil {
		return fmt.Errorf("dial websocket %s failed: %w%s", u.String(), err, formatHandshakeResponse(resp))
	}

	c.conn = conn

	// Send connect message
	msg := c.dispatcher.GetHeartbeatPayload()
	msg["op"] = "connect"
	msg["device_id"] = c.cfg.DeviceID
	msg["token"] = c.cfg.Token
	msg["req_id"] = fmt.Sprintf("%016x", time.Now().UnixNano())

	return c.SendJSON(msg)
}

func formatHandshakeResponse(resp *http.Response) string {
	if resp == nil {
		return ""
	}
	defer resp.Body.Close()

	bodySnippet := ""
	if resp.Body != nil {
		body, err := io.ReadAll(io.LimitReader(resp.Body, 512))
		if err == nil {
			bodySnippet = strings.TrimSpace(string(body))
			if bodySnippet != "" {
				bodySnippet = strings.ReplaceAll(bodySnippet, "\n", " ")
			}
		}
	}

	if bodySnippet != "" {
		return fmt.Sprintf(" (http_status=%d body=%q)", resp.StatusCode, bodySnippet)
	}
	return fmt.Sprintf(" (http_status=%d)", resp.StatusCode)
}

func (c *WSClient) SendJSON(v interface{}) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.conn == nil {
		return fmt.Errorf("connection closed")
	}
	return c.conn.WriteJSON(v)
}

// SendEvent sends an unsolicited push event to the openclaw-wrt server.
// The server will emit it as a DeviceEvent so registered channel handlers
// (e.g. Feishu, WeChat) can be notified.
func (c *WSClient) SendEvent(op string, data interface{}) error {
	msg := map[string]interface{}{
		"op":        op,
		"device_id": c.cfg.DeviceID,
		"req_id":    fmt.Sprintf("ev_%016x", time.Now().UnixNano()),
		"data":      data,
	}
	return c.SendJSON(msg)
}

func (c *WSClient) readLoop(ctx context.Context) error {
	for {
		_, message, err := c.conn.ReadMessage()
		if err != nil {
			if websocket.IsCloseError(err, 1008) {
				log.Fatalf("FATAL: Auth failed (1008). Check token.")
			}
			return err
		}

		var raw map[string]json.RawMessage
		if err := json.Unmarshal(message, &raw); err != nil {
			log.Printf("Unmarshal error: %v", err)
			continue
		}

		// Check for op
		if opRaw, ok := raw["op"]; ok {
			var op string
			var reqID string
			json.Unmarshal(opRaw, &op)
			if rid, ok := raw["req_id"]; ok {
				json.Unmarshal(rid, &reqID)
			}

			go c.handleOp(op, reqID, message)
		} else if _, ok := raw["response"]; ok {
			// Ignore server responses to connect/heartbeat
			log.Printf("Received response: %s", string(message))
		}
	}
}

func (c *WSClient) handleOp(op, reqID string, raw json.RawMessage) {
	resp, err := c.dispatcher.Dispatch(op, reqID, raw)
	if err != nil {
		log.Printf("Dispatch error: %v", err)
		return
	}
	if resp != nil {
		c.mu.Lock()
		defer c.mu.Unlock()
		if c.conn != nil {
			c.conn.WriteMessage(websocket.TextMessage, resp)
		}
	}
}

func (c *WSClient) heartbeatLoop(ctx context.Context) error {
	ticker := time.NewTicker(time.Duration(c.cfg.HeartbeatInterval) * time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-ticker.C:
			// Add sys_info and other reports
			msg := c.dispatcher.GetHeartbeatPayload()
			msg["op"] = "heartbeat"
			msg["device_id"] = c.cfg.DeviceID
			msg["req_id"] = fmt.Sprintf("%016x", time.Now().UnixNano())
			msg["sys_info"] = sysutil.CollectSysInfo(c.startTime)

			if err := c.SendJSON(msg); err != nil {
				return err
			}
		case <-ctx.Done():
			return nil
		}
	}
}

func (c *WSClient) close() {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.conn != nil {
		c.conn.Close()
		c.conn = nil
	}
}
