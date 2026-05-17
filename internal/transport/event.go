package transport

import (
	"context"
	"fmt"
	"net/url"
	"time"

	"github.com/liudf0716/clawwrt/internal/config"
)

// SendEventOnce opens a one-shot WebSocket connection to openclaw-wrt,
// sends a single push event message, and closes the connection.
// This is intended for CLI callers (e.g. wifidogx hotplug scripts) that
// report client_connected / client_disconnected events without running
// the full long-lived daemon.
func SendEventOnce(cfg *config.Config, op string, data interface{}) error {
	scheme := "ws"
	if cfg.UseSSL {
		scheme = "wss"
	}

	u := url.URL{
		Scheme: scheme,
		Host:   fmt.Sprintf("%s:%d", cfg.ServerAddr, cfg.ServerPort),
		Path:   cfg.WSPath,
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	dialer, err := newWebSocketDialer(cfg)
	if err != nil {
		return err
	}

	conn, _, err := dialer.DialContext(ctx, u.String(), nil)
	if err != nil {
		return fmt.Errorf("connect to %s: %w", u.String(), err)
	}
	defer conn.Close()

	// First, send the connect/identify message so openclaw-wrt recognises
	// this connection and associates it with the device_id.
	connectMsg := map[string]interface{}{
		"op":        "connect",
		"device_id": cfg.DeviceID,
		"req_id":    fmt.Sprintf("cli_%016x", time.Now().UnixNano()),
	}
	if cfg.Token != "" {
		connectMsg["token"] = cfg.Token
	}
	if err := conn.WriteJSON(connectMsg); err != nil {
		return fmt.Errorf("send connect: %w", err)
	}

	// Then send the event.
	eventMsg := map[string]interface{}{
		"op":        op,
		"device_id": cfg.DeviceID,
		"req_id":    fmt.Sprintf("ev_%016x", time.Now().UnixNano()),
		"data":      data,
	}
	if err := conn.WriteJSON(eventMsg); err != nil {
		return fmt.Errorf("send event: %w", err)
	}

	return nil
}
