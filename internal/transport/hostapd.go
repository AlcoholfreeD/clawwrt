package transport

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"
)

const hostapdSocketGlob = "/var/run/hostapd/phy*"
const hostapdGlobalSocket = "/var/run/hostapd/global"

const hostapdConnectTrackTTL = 2 * time.Minute
const hostapdWirelessStatusTimeout = 5 * time.Second

var iwFrequencyPattern = regexp.MustCompile(`\(([0-9]+) MHz\)`)

type hostapdEvent struct {
	op         string
	data       map[string]interface{}
	socketPath string
}

type hostapdWirelessInfo struct {
	SSID      string
	Band      string
	Radio     string
	Frequency int
	Channel   string
}

func (c *WSClient) runHostapdEventWatchers(ctx context.Context) {
	c.refreshHostapdWirelessInfoCache(ctx)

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

	sockets := make([]string, 0, len(matches)+1)
	for _, match := range matches {
		info, statErr := os.Stat(match)
		if statErr != nil || info.Mode()&os.ModeSocket == 0 {
			continue
		}
		sockets = append(sockets, match)
	}

	// Prefer per-BSS sockets when they exist. hostapd also mirrors the same
	// STA events to the global socket, which would otherwise duplicate
	// client_connected/client_disconnected notifications.
	if len(sockets) == 0 {
		if info, statErr := os.Stat(hostapdGlobalSocket); statErr == nil && info.Mode()&os.ModeSocket != 0 {
			sockets = append(sockets, hostapdGlobalSocket)
		}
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
	localPath, cleanup, err := createUnixgramLocalSocket(filepath.Dir(socketPath))
	if err != nil {
		return err
	}
	defer cleanup()

	raddr := &net.UnixAddr{Name: socketPath, Net: "unixgram"}

	// Use ListenUnixgram to allow receiving replies from potentially different source paths
	conn, err := net.ListenUnixgram("unixgram", &net.UnixAddr{Name: localPath, Net: "unixgram"})
	if err != nil {
		return fmt.Errorf("listen on local socket %s: %w", localPath, err)
	}
	defer conn.Close()

	// Ensure the socket is accessible by hostapd (running as root/group wifi)
	_ = os.Chmod(localPath, 0666)

	go func() {
		<-ctx.Done()
		_ = conn.Close()
	}()

	// Send ATTACH command
	if _, err := conn.WriteToUnix([]byte("ATTACH"), raddr); err != nil {
		return fmt.Errorf("attach hostapd socket %s: %w", socketPath, err)
	}

	buf := make([]byte, 4096)
	if err := conn.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
		return fmt.Errorf("set hostapd attach deadline for %s: %w", socketPath, err)
	}

	attached := false
	for {
		n, from, err := conn.ReadFromUnix(buf)
		if err != nil {
			if ne, ok := err.(net.Error); ok && ne.Timeout() {
				log.Printf("openclaw-wrt: hostapd attach reply timed out socket=%s, continuing to watch for raw events", socketPath)
				attached = true
				break
			}
			return fmt.Errorf("read hostapd attach reply from %s: %w", socketPath, err)
		}

		attachReply := strings.TrimSpace(string(buf[:n]))
		if attachReply == "" {
			continue
		}

		if from != nil && from.Name != socketPath {
			log.Printf("openclaw-wrt: hostapd reply from different path: %s (expected %s)", from.Name, socketPath)
		}

		if strings.EqualFold(attachReply, "OK") {
			attached = true
			break
		}
		if strings.HasPrefix(attachReply, "<") {
			log.Printf("openclaw-wrt: hostapd unsolicited message during attach socket=%s msg=%q", socketPath, attachReply)
			continue
		}
		return fmt.Errorf("unexpected hostapd attach reply from %s: %q", socketPath, attachReply)
	}

	if !attached {
		return fmt.Errorf("hostapd attach failed for %s", socketPath)
	}

	if err := conn.SetReadDeadline(time.Time{}); err != nil {
		return fmt.Errorf("clear hostapd attach deadline for %s: %w", socketPath, err)
	}

	for {
		if err := conn.SetReadDeadline(time.Now().Add(30 * time.Second)); err != nil {
			return fmt.Errorf("set hostapd read deadline for %s: %w", socketPath, err)
		}
		n, _, err := conn.ReadFromUnix(buf)
		if err != nil {
			if ne, ok := err.(net.Error); ok && ne.Timeout() {
				// Keep-alive check: send a PING to ensure the connection is still alive
				if _, pingErr := conn.WriteToUnix([]byte("PING"), raddr); pingErr != nil {
					return fmt.Errorf("hostapd keepalive ping failed on %s: %w", socketPath, pingErr)
				}
				continue
			}
			return err
		}

		msg := strings.TrimSpace(string(buf[:n]))
		if msg == "" {
			continue
		}

		if event, ok := c.parseHostapdEvent(socketPath, msg); ok {
			logHostapdEvent(event)
			go c.forwardHostapdEvent(ctx, event)
		}
	}
}

func (c *WSClient) parseHostapdEvent(socketPath, msg string) (hostapdEvent, bool) {
	trimmed := stripHostapdEventPrefix(strings.TrimSpace(msg))
	iface := hostapdEventInterface(filepath.Base(socketPath), trimmed)
	now := time.Now()

	switch {
	case strings.Contains(trimmed, "IEEE 802.11: authenticated"):
		mac := hostapdEventMac(trimmed, "STA")
		if mac == "" {
			return hostapdEvent{}, false
		}
		c.recordHostapdConnectStart(iface, mac, now)
		return hostapdEvent{}, false
	case strings.Contains(trimmed, "IEEE 802.11: associated"):
		mac := hostapdEventMac(trimmed, "STA")
		if mac == "" {
			return hostapdEvent{}, false
		}
		c.recordHostapdConnectStart(iface, mac, now)
		return hostapdEvent{}, false
	case strings.Contains(trimmed, "AP-STA-CONNECTED"):
		mac := hostapdEventMac(trimmed, "AP-STA-CONNECTED")
		if mac == "" {
			return hostapdEvent{}, false
		}
		c.recordHostapdConnectStart(iface, mac, now)
		return hostapdEvent{}, false
	case strings.Contains(trimmed, "EAPOL-4WAY-HS-COMPLETED") || strings.Contains(trimmed, "WPA: pairwise key handshake completed"):
		successCriteria := "EAPOL-4WAY-HS-COMPLETED"
		mac := hostapdEventMac(trimmed, successCriteria)
		if mac == "" && strings.Contains(trimmed, "WPA: pairwise key handshake completed") {
			successCriteria = "WPA: pairwise key handshake completed"
			mac = hostapdEventMac(trimmed, "STA")
		}
		if mac == "" {
			return hostapdEvent{}, false
		}

		startAt, ok := c.popHostapdConnectStart(iface, mac)
		if !ok {
			startAt = now
		}
		duration := now.Sub(startAt)
		if duration < 0 {
			duration = 0
		}

		data := map[string]interface{}{
			"mac":                     strings.ToLower(mac),
			"interface":               iface,
			"source":                  "hostapd",
			"raw":                     trimmed,
			"success_criteria":        successCriteria,
			"connect_started_at_ms":   startAt.UnixMilli(),
			"connect_completed_at_ms": now.UnixMilli(),
			"connect_duration_us":     duration.Microseconds(),
			"connect_duration_ms":     duration.Milliseconds(),
		}
		c.addHostapdWirelessInfo(context.Background(), iface, data)

		return hostapdEvent{
			op:         "client_connected",
			data:       data,
			socketPath: socketPath,
		}, true
	case strings.Contains(trimmed, "AP-STA-DISCONNECTED"):
		mac := hostapdEventMac(trimmed, "AP-STA-DISCONNECTED")
		if mac == "" {
			return hostapdEvent{}, false
		}
		c.recordHostapdDisconnectStart(iface, mac, now)
		c.clearHostapdConnectStart(iface, mac)
		if c.wasHostapdDisconnectReported(iface, mac) {
			return hostapdEvent{}, false
		}
		c.recordHostapdDisconnectReported(iface, mac, now)
		data := map[string]interface{}{
			"mac":                        strings.ToLower(mac),
			"interface":                  iface,
			"source":                     "hostapd",
			"raw":                        trimmed,
			"success_criteria":           "AP-STA-DISCONNECTED",
			"disconnect_started_at_ms":   now.UnixMilli(),
			"disconnect_completed_at_ms": now.UnixMilli(),
			"disconnect_duration_ms":     int64(0),
		}
		c.addHostapdWirelessInfo(context.Background(), iface, data)

		return hostapdEvent{
			op:         "client_disconnected",
			data:       data,
			socketPath: socketPath,
		}, true
	case strings.Contains(trimmed, "IEEE 802.11: disassociated"):
		mac := hostapdEventMac(trimmed, "STA")
		if mac == "" {
			return hostapdEvent{}, false
		}
		c.recordHostapdDisconnectStart(iface, mac, now)
		return hostapdEvent{}, false
	case strings.Contains(trimmed, "deauthenticated"):
		mac := hostapdEventMac(trimmed, "STA")
		if mac == "" {
			return hostapdEvent{}, false
		}
		if c.wasHostapdDisconnectReported(iface, mac) {
			c.clearHostapdDisconnectStart(iface, mac)
			return hostapdEvent{}, false
		}

		startAt, ok := c.popHostapdDisconnectStart(iface, mac)
		if !ok {
			startAt = now
		}
		duration := now.Sub(startAt)
		if duration < 0 {
			duration = 0
		}

		data := map[string]interface{}{
			"mac":                        strings.ToLower(mac),
			"interface":                  iface,
			"source":                     "hostapd",
			"raw":                        trimmed,
			"success_criteria":           "deauthenticated",
			"disconnect_started_at_ms":   startAt.UnixMilli(),
			"disconnect_completed_at_ms": now.UnixMilli(),
			"disconnect_duration_ms":     duration.Milliseconds(),
		}
		c.addHostapdWirelessInfo(context.Background(), iface, data)

		return hostapdEvent{
			op:         "client_disconnected",
			data:       data,
			socketPath: socketPath,
		}, true
	default:
		return hostapdEvent{}, false
	}
}

func (c *WSClient) recordHostapdConnectStart(iface, mac string, startedAt time.Time) {
	key := hostapdClientKey(iface, mac)
	if key == "" {
		return
	}

	c.hostapdMu.Lock()
	defer c.hostapdMu.Unlock()

	for existingKey, existingStartedAt := range c.hostapdConnectStarted {
		if startedAt.Sub(existingStartedAt) > hostapdConnectTrackTTL {
			delete(c.hostapdConnectStarted, existingKey)
		}
	}

	if _, exists := c.hostapdConnectStarted[key]; !exists {
		c.hostapdConnectStarted[key] = startedAt
	}
}

func (c *WSClient) popHostapdConnectStart(iface, mac string) (time.Time, bool) {
	key := hostapdClientKey(iface, mac)
	if key == "" {
		return time.Time{}, false
	}

	c.hostapdMu.Lock()
	defer c.hostapdMu.Unlock()

	startedAt, ok := c.hostapdConnectStarted[key]
	if ok {
		delete(c.hostapdConnectStarted, key)
	}
	return startedAt, ok
}

func (c *WSClient) clearHostapdConnectStart(iface, mac string) {
	key := hostapdClientKey(iface, mac)
	if key == "" {
		return
	}

	c.hostapdMu.Lock()
	delete(c.hostapdConnectStarted, key)
	delete(c.hostapdDisconnectReported, key)
	c.hostapdMu.Unlock()
}

func (c *WSClient) recordHostapdDisconnectReported(iface, mac string, reportedAt time.Time) {
	key := hostapdClientKey(iface, mac)
	if key == "" {
		return
	}

	c.hostapdMu.Lock()
	defer c.hostapdMu.Unlock()

	for existingKey, existingReportedAt := range c.hostapdDisconnectReported {
		if reportedAt.Sub(existingReportedAt) > hostapdConnectTrackTTL {
			delete(c.hostapdDisconnectReported, existingKey)
		}
	}

	if _, exists := c.hostapdDisconnectReported[key]; !exists {
		c.hostapdDisconnectReported[key] = reportedAt
	}
}

func (c *WSClient) wasHostapdDisconnectReported(iface, mac string) bool {
	key := hostapdClientKey(iface, mac)
	if key == "" {
		return false
	}

	c.hostapdMu.Lock()
	defer c.hostapdMu.Unlock()

	reportedAt, ok := c.hostapdDisconnectReported[key]
	if !ok {
		return false
	}
	if time.Since(reportedAt) > hostapdConnectTrackTTL {
		delete(c.hostapdDisconnectReported, key)
		return false
	}
	return true
}

func (c *WSClient) recordHostapdDisconnectStart(iface, mac string, startedAt time.Time) {
	key := hostapdClientKey(iface, mac)
	if key == "" {
		return
	}

	c.hostapdMu.Lock()
	defer c.hostapdMu.Unlock()

	for existingKey, existingStartedAt := range c.hostapdDisconnectStarted {
		if startedAt.Sub(existingStartedAt) > hostapdConnectTrackTTL {
			delete(c.hostapdDisconnectStarted, existingKey)
		}
	}

	if _, exists := c.hostapdDisconnectStarted[key]; !exists {
		c.hostapdDisconnectStarted[key] = startedAt
	}
}

func (c *WSClient) popHostapdDisconnectStart(iface, mac string) (time.Time, bool) {
	key := hostapdClientKey(iface, mac)
	if key == "" {
		return time.Time{}, false
	}

	c.hostapdMu.Lock()
	defer c.hostapdMu.Unlock()

	startedAt, ok := c.hostapdDisconnectStarted[key]
	if ok {
		delete(c.hostapdDisconnectStarted, key)
	}
	return startedAt, ok
}

func (c *WSClient) clearHostapdDisconnectStart(iface, mac string) {
	key := hostapdClientKey(iface, mac)
	if key == "" {
		return
	}

	c.hostapdMu.Lock()
	delete(c.hostapdDisconnectStarted, key)
	c.hostapdMu.Unlock()
}

func hostapdClientKey(iface, mac string) string {
	iface = strings.TrimSpace(strings.ToLower(iface))
	mac = strings.TrimSpace(strings.ToLower(mac))
	if iface == "" || mac == "" {
		return ""
	}
	return iface + "|" + mac
}

func hostapdEventInterface(fallbackIface, trimmed string) string {
	fallbackIface = strings.TrimSpace(fallbackIface)
	fields := strings.Fields(trimmed)
	if len(fields) < 2 {
		return fallbackIface
	}
	for i := 0; i+1 < len(fields); i++ {
		candidate := strings.TrimSuffix(fields[i], ":")
		next := fields[i+1]
		if candidate == fields[i] || candidate == "" || strings.EqualFold(candidate, "STA") {
			continue
		}
		if next == "STA" || strings.HasPrefix(next, "AP-STA-") || next == "EAPOL-4WAY-HS-COMPLETED" {
			return candidate
		}
	}
	return fallbackIface
}

func (c *WSClient) addHostapdWirelessInfo(ctx context.Context, iface string, data map[string]interface{}) {
	info, ok := c.getHostapdWirelessInfo(ctx, iface)
	if !ok {
		return
	}
	if info.SSID != "" {
		data["ssid"] = info.SSID
	}
	if info.Band != "" {
		data["band"] = info.Band
	}
	if info.Radio != "" {
		data["radio"] = info.Radio
	}
	if info.Frequency > 0 {
		data["frequency"] = info.Frequency
	}
	if info.Channel != "" {
		data["channel"] = info.Channel
	}
}

func (c *WSClient) getHostapdWirelessInfo(ctx context.Context, iface string) (hostapdWirelessInfo, bool) {
	iface = strings.TrimSpace(iface)
	if iface == "" || iface == "global" {
		return hostapdWirelessInfo{}, false
	}

	c.hostapdWirelessMu.RLock()
	info, ok := c.hostapdWirelessByIface[iface]
	c.hostapdWirelessMu.RUnlock()
	if ok {
		return info, true
	}

	c.refreshHostapdWirelessInfoCache(ctx)
	c.hostapdWirelessMu.RLock()
	info, ok = c.hostapdWirelessByIface[iface]
	c.hostapdWirelessMu.RUnlock()
	return info, ok
}

func (c *WSClient) refreshHostapdWirelessInfoCache(ctx context.Context) {
	infoByIface, err := loadHostapdWirelessInfo(ctx)
	if err != nil {
		log.Printf("openclaw-wrt: refresh wireless interface cache failed: %v", err)
		return
	}

	c.hostapdWirelessMu.Lock()
	c.hostapdWirelessByIface = infoByIface
	c.hostapdWirelessMu.Unlock()
	log.Printf("openclaw-wrt: refreshed wireless interface cache entries=%d", len(infoByIface))
}

type wirelessStatusRadio struct {
	Config     map[string]interface{}    `json:"config"`
	Interfaces []wirelessStatusInterface `json:"interfaces"`
}

type wirelessStatusInterface struct {
	Ifname  string                 `json:"ifname"`
	Section string                 `json:"section"`
	Config  map[string]interface{} `json:"config"`
}

func loadHostapdWirelessInfo(ctx context.Context) (map[string]hostapdWirelessInfo, error) {
	statusCtx, cancel := context.WithTimeout(ctx, hostapdWirelessStatusTimeout)
	defer cancel()

	cmd := exec.CommandContext(statusCtx, "ubus", "call", "network.wireless", "status")
	out, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("ubus network.wireless status: %w", err)
	}
	return parseHostapdWirelessStatus(ctx, out)
}

func parseHostapdWirelessStatus(ctx context.Context, raw []byte) (map[string]hostapdWirelessInfo, error) {
	var status map[string]wirelessStatusRadio
	if err := json.Unmarshal(raw, &status); err != nil {
		return nil, fmt.Errorf("parse wireless status: %w", err)
	}

	infoByIface := make(map[string]hostapdWirelessInfo)
	for radioName, radio := range status {
		band := stringMapValue(radio.Config, "band")
		channel := stringMapValue(radio.Config, "channel")
		for _, iface := range radio.Interfaces {
			ifname := strings.TrimSpace(iface.Ifname)
			if ifname == "" {
				continue
			}
			info := hostapdWirelessInfo{
				SSID:      stringMapValue(iface.Config, "ssid"),
				Band:      normalizeHostapdBand(band),
				Radio:     radioName,
				Channel:   channel,
				Frequency: frequencyFromWirelessConfig(radio.Config),
			}
			if info.Band == "" {
				if frequency := lookupIfaceFrequency(ctx, ifname); frequency > 0 {
					info.Frequency = frequency
					info.Band = bandFromFrequency(frequency)
				}
			}
			infoByIface[ifname] = info
		}
	}
	return infoByIface, nil
}

func stringMapValue(values map[string]interface{}, key string) string {
	if values == nil {
		return ""
	}
	value, ok := values[key]
	if !ok {
		return ""
	}
	switch typed := value.(type) {
	case string:
		return strings.TrimSpace(typed)
	case float64:
		return fmt.Sprintf("%.0f", typed)
	case int:
		return fmt.Sprintf("%d", typed)
	default:
		return ""
	}
}

func frequencyFromWirelessConfig(config map[string]interface{}) int {
	for _, key := range []string{"frequency", "freq"} {
		value, ok := config[key]
		if !ok {
			continue
		}
		switch typed := value.(type) {
		case float64:
			return int(typed)
		case int:
			return typed
		case string:
			var parsed int
			if _, err := fmt.Sscanf(strings.TrimSpace(typed), "%d", &parsed); err == nil {
				return parsed
			}
		}
	}
	return 0
}

func lookupIfaceFrequency(ctx context.Context, iface string) int {
	lookupCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()

	cmd := exec.CommandContext(lookupCtx, "iw", "dev", iface, "info")
	out, err := cmd.Output()
	if err != nil {
		return 0
	}
	match := iwFrequencyPattern.FindStringSubmatch(string(out))
	if len(match) != 2 {
		return 0
	}
	var frequency int
	if _, err := fmt.Sscanf(match[1], "%d", &frequency); err != nil {
		return 0
	}
	return frequency
}

func normalizeHostapdBand(band string) string {
	normalized := strings.ToLower(strings.TrimSpace(band))
	normalized = strings.ReplaceAll(normalized, " ", "")
	switch normalized {
	case "2g", "2.4g", "2.4ghz", "24g":
		return "2g"
	case "5g", "5ghz":
		return "5g"
	default:
		return normalized
	}
}

func bandFromFrequency(frequency int) string {
	switch {
	case frequency >= 2400 && frequency < 2500:
		return "2g"
	case frequency >= 4900 && frequency < 5925:
		return "5g"
	default:
		return ""
	}
}

func stripHostapdEventPrefix(msg string) string {
	start := strings.Index(msg, ">")
	if start < 0 || start+1 >= len(msg) {
		return msg
	}
	return strings.TrimSpace(msg[start+1:])
}

func hostapdEventMac(trimmed, eventName string) string {
	fields := strings.Fields(trimmed)
	for i, field := range fields {
		if field != eventName {
			continue
		}
		if i+1 >= len(fields) {
			return ""
		}
		return strings.ToLower(fields[i+1])
	}
	return ""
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

func logHostapdEvent(event hostapdEvent) {
	data := event.data
	iface, _ := data["interface"].(string)
	mac, _ := data["mac"].(string)
	raw, _ := data["raw"].(string)
	criteria, _ := data["success_criteria"].(string)

	switch event.op {
	case "client_connected":
		durationUs := hostapdEventInt64(data, "connect_duration_us")
		durationMs := hostapdEventInt64(data, "connect_duration_ms")
		log.Printf("openclaw-wrt: wifi client connected interface=%s mac=%s duration_us=%d duration_ms=%d criteria=%s raw=%q", iface, mac, durationUs, durationMs, criteria, raw)
	case "client_disconnected":
		durationMs := hostapdEventInt64(data, "disconnect_duration_ms")
		log.Printf("openclaw-wrt: wifi client disconnected interface=%s mac=%s duration_ms=%d criteria=%s raw=%q", iface, mac, durationMs, criteria, raw)
	default:
		log.Printf("openclaw-wrt: hostapd event socket=%s op=%s mac=%s raw=%q", event.socketPath, event.op, mac, raw)
	}
}

func hostapdEventInt64(data map[string]interface{}, key string) int64 {
	value, ok := data[key]
	if !ok {
		return 0
	}
	switch typed := value.(type) {
	case int64:
		return typed
	case int:
		return int64(typed)
	case float64:
		return int64(typed)
	default:
		return 0
	}
}

func createUnixgramLocalSocket(dir string) (string, func(), error) {
	path := filepath.Join(dir, fmt.Sprintf("wpa_ctrl_%d_%d", os.Getpid(), time.Now().UnixNano()%1000000))
	cleanup := func() {
		_ = os.Remove(path)
	}
	return path, cleanup, nil
}
