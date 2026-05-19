package transport

import (
	"context"
	"fmt"
	"log"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

const hostapdSocketGlob = "/var/run/hostapd/phy*-ap*"

type hostapdEvent struct {
	op         string
	data       map[string]interface{}
	socketPath string
}

func (c *WSClient) runHostapdEventWatchers(ctx context.Context) {
	for {
		sockets, err := discoverHostapdSockets()
		if err != nil {
			log.Printf("openclaw-wrt: hostapd watcher discovery failed: %v", err)
		} else if len(sockets) > 0 {
			log.Printf("openclaw-wrt: starting hostapd event watchers sockets=%v", sockets)

			var wg sync.WaitGroup
			for _, socketPath := range sockets {
				socketPath := socketPath
				wg.Add(1)
				go func() {
					defer wg.Done()
					c.watchHostapdSocket(ctx, socketPath)
				}()
			}

			wg.Wait()
			return
		}

		log.Printf("openclaw-wrt: no hostapd control sockets found under %s, retrying", hostapdSocketGlob)
		select {
		case <-time.After(5 * time.Second):
		case <-ctx.Done():
			return
		}
	}
}

func discoverHostapdSockets() ([]string, error) {
	matches, err := filepath.Glob(hostapdSocketGlob)
	if err != nil {
		return nil, err
	}

	sockets := make([]string, 0, len(matches))
	for _, match := range matches {
		info, statErr := os.Stat(match)
		if statErr != nil || info.Mode()&os.ModeSocket == 0 {
			continue
		}
		sockets = append(sockets, match)
	}

	return sockets, nil
}

func (c *WSClient) watchHostapdSocket(ctx context.Context, socketPath string) {
	backoff := time.Second
	for {
		if ctx.Err() != nil {
			return
		}

		err := c.consumeHostapdSocket(ctx, socketPath)
		if ctx.Err() != nil {
			return
		}

		log.Printf("openclaw-wrt: hostapd watcher disconnected socket=%s err=%v, retrying in %v", socketPath, err, backoff)
		select {
		case <-time.After(backoff):
		case <-ctx.Done():
			return
		}

		backoff *= 2
		if backoff > 30*time.Second {
			backoff = 30 * time.Second
		}
	}
}

func (c *WSClient) consumeHostapdSocket(ctx context.Context, socketPath string) error {
	localPath, cleanup, err := createUnixgramLocalSocket()
	if err != nil {
		return err
	}
	defer cleanup()

	laddr := &net.UnixAddr{Name: localPath, Net: "unixgram"}
	raddr := &net.UnixAddr{Name: socketPath, Net: "unixgram"}

	conn, err := net.DialUnix("unixgram", laddr, raddr)
	if err != nil {
		return fmt.Errorf("dial hostapd socket %s: %w", socketPath, err)
	}
	defer conn.Close()

	go func() {
		<-ctx.Done()
		_ = conn.Close()
	}()

	if _, err := conn.Write([]byte("ATTACH")); err != nil {
		return fmt.Errorf("attach hostapd socket %s: %w", socketPath, err)
	}

	buf := make([]byte, 4096)
	if _, err := conn.Read(buf); err != nil {
		return fmt.Errorf("read hostapd attach reply from %s: %w", socketPath, err)
	}

	for {
		n, err := conn.Read(buf)
		if err != nil {
			return err
		}

		msg := strings.TrimSpace(string(buf[:n]))
		if msg == "" {
			continue
		}

		if event, ok := parseHostapdEvent(socketPath, msg); ok {
			log.Printf("openclaw-wrt: hostapd event socket=%s op=%s mac=%s", socketPath, event.op, event.data["mac"])
			go c.forwardHostapdEvent(ctx, event)
		}
	}
}

func parseHostapdEvent(socketPath, msg string) (hostapdEvent, bool) {
	trimmed := strings.TrimSpace(msg)
	iface := filepath.Base(socketPath)

	switch {
	case strings.Contains(trimmed, "AP-STA-CONNECTED"):
		mac := lastField(trimmed)
		if mac == "" {
			return hostapdEvent{}, false
		}
		return hostapdEvent{
			op: "client_connected",
			data: map[string]interface{}{
				"mac":       strings.ToLower(mac),
				"interface": iface,
				"source":    "hostapd",
				"raw":       trimmed,
			},
			socketPath: socketPath,
		}, true
	case strings.Contains(trimmed, "AP-STA-DISCONNECTED"):
		mac := lastField(trimmed)
		if mac == "" {
			return hostapdEvent{}, false
		}
		return hostapdEvent{
			op: "client_disconnected",
			data: map[string]interface{}{
				"mac":       strings.ToLower(mac),
				"interface": iface,
				"source":    "hostapd",
				"raw":       trimmed,
			},
			socketPath: socketPath,
		}, true
	default:
		return hostapdEvent{}, false
	}
}

func (c *WSClient) forwardHostapdEvent(ctx context.Context, event hostapdEvent) {
	const attempts = 5
	for i := 0; i < attempts; i++ {
		if ctx.Err() != nil {
			return
		}
		if err := c.SendEvent(event.op, event.data); err == nil {
			return
		} else {
			log.Printf("openclaw-wrt: failed to forward hostapd event socket=%s op=%s attempt=%d/%d err=%v", event.socketPath, event.op, i+1, attempts, err)
		}
		select {
		case <-time.After(1 * time.Second):
		case <-ctx.Done():
			return
		}
	}
	log.Printf("openclaw-wrt: dropping hostapd event socket=%s op=%s after retries", event.socketPath, event.op)
}

func lastField(s string) string {
	f := strings.Fields(s)
	if len(f) == 0 {
		return ""
	}
	return f[len(f)-1]
}

func createUnixgramLocalSocket() (string, func(), error) {
	tmp, err := os.CreateTemp("", "clawwrt-hostapd-*.sock")
	if err != nil {
		return "", func() {}, err
	}
	path := tmp.Name()
	if err := tmp.Close(); err != nil {
		_ = os.Remove(path)
		return "", func() {}, err
	}
	if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
		return "", func() {}, err
	}
	cleanup := func() {
		_ = os.Remove(path)
	}
	return path, cleanup, nil
}
