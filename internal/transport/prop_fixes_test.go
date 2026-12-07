package transport

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	mrand "math/rand"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/quick"
	"time"

	"github.com/gorilla/websocket"
	"github.com/liudf0716/clawwrt/internal/config"
)

const propTransportTrials = 250

func newTransportPropRand(t *testing.T) (*mrand.Rand, int64) {
	t.Helper()
	const seed = int64(2026120602)
	t.Logf("property seed=%d trials=%d", seed, propTransportTrials)
	return mrand.New(mrand.NewSource(seed)), seed
}

func randomMAC(r *mrand.Rand) string {
	b := make([]byte, 6)
	for i := range b {
		b[i] = byte(r.Intn(256))
	}
	mac := fmt.Sprintf("%02x:%02x:%02x:%02x:%02x:%02x", b[0], b[1], b[2], b[3], b[4], b[5])
	if r.Intn(2) == 0 {
		return strings.ToUpper(mac)
	}
	return mac
}

func randomIdent(r *mrand.Rand, minLen, maxLen int) string {
	const chars = "abcdefghijklmnopqrstuvwxyz0123456789_-"
	n := minLen
	if maxLen > minLen {
		n += r.Intn(maxLen - minLen + 1)
	}
	b := make([]byte, n)
	for i := range b {
		b[i] = chars[r.Intn(len(chars))]
	}
	return string(b)
}

// Covers commits: 96352d8, bac25e8, a2d29d4, f9fdbe8, 295315b (hostapd event parsing & state machine).
func TestPropHostapdEventStateMachineInvariants(t *testing.T) {
	rng, seed := newTransportPropRand(t)

	type clientState struct {
		connectReported    bool
		disconnectReported bool
	}

	prop := func(seedOffset uint32) bool {
		r := mrand.New(mrand.NewSource(int64(seedOffset) ^ seed))

		ifaces := []string{"phy0-ap0", "phy1-ap0", "phy0-open"}
		macs := []string{randomMAC(r), randomMAC(r), randomMAC(r)}
		wireless := map[string]hostapdWirelessInfo{
			"phy0-ap0":  {SSID: "NetA", Band: "2g", Radio: "radio0", Channel: "6"},
			"phy1-ap0":  {SSID: "NetB", Band: "5g", Radio: "radio1", Channel: "36"},
			"phy0-open": {SSID: "NetOpen", Band: "2g", Radio: "radio0", Channel: "1"},
		}
		client := &WSClient{
			hostapdConnectStarted:     make(map[string]time.Time),
			hostapdConnectReported:    make(map[string]time.Time),
			hostapdDisconnectStarted:  make(map[string]time.Time),
			hostapdDisconnectReported: make(map[string]time.Time),
			hostapdWirelessByIface:    wireless,
		}

		model := make(map[string]*clientState)
		getModel := func(iface, mac string) *clientState {
			k := hostapdClientKey(iface, mac)
			st, ok := model[k]
			if !ok {
				st = &clientState{}
				model[k] = st
			}
			return st
		}

		steps := 10 + r.Intn(25)
		for s := 0; s < steps; s++ {
			iface := ifaces[r.Intn(len(ifaces))]
			mac := macs[r.Intn(len(macs))]
			lowerMAC := strings.ToLower(mac)
			st := getModel(iface, lowerMAC)

			useIFNAME := r.Intn(2) == 0
			sockPath := "/var/run/hostapd/" + iface
			prefix := ""
			if useIFNAME {
				sockPath = "/var/run/hostapd/global"
				prefix = "IFNAME=" + iface + " "
			}
			if r.Intn(2) == 0 {
				prefix += fmt.Sprintf("<%d>", r.Intn(16))
			}

			kind := r.Intn(10)
			var msg string
			var wantEmit bool
			var wantOp string

			switch kind {
			case 0: // authenticated
				msg = fmt.Sprintf("%sSTA %s IEEE 802.11: authenticated", prefix, mac)
				st.disconnectReported = false
				st.connectReported = false
			case 1: // associated
				msg = fmt.Sprintf("%sSTA %s IEEE 802.11: associated", prefix, mac)
				st.disconnectReported = false
			case 2: // AP-STA-CONNECTED
				msg = fmt.Sprintf("%sAP-STA-CONNECTED %s", prefix, mac)
				st.disconnectReported = false
				if !st.connectReported {
					st.connectReported = true
					wantEmit = true
					wantOp = "client_connected"
				}
			case 3: // EAPOL-4WAY-HS-COMPLETED
				msg = fmt.Sprintf("%sEAPOL-4WAY-HS-COMPLETED %s", prefix, mac)
				st.disconnectReported = false
				if !st.connectReported {
					st.connectReported = true
					wantEmit = true
					wantOp = "client_connected"
				}
			case 4: // WPA pairwise key handshake completed
				msg = fmt.Sprintf("%sdaemon.info hostapd: %s: STA %s WPA: pairwise key handshake completed (RSN)", prefix, iface, mac)
				st.disconnectReported = false
				if !st.connectReported {
					st.connectReported = true
					wantEmit = true
					wantOp = "client_connected"
				}
			case 5: // AP-STA-DISCONNECTED
				msg = fmt.Sprintf("%sAP-STA-DISCONNECTED %s", prefix, mac)
				st.connectReported = false
				if !st.disconnectReported {
					st.disconnectReported = true
					wantEmit = true
					wantOp = "client_disconnected"
				}
			case 6: // disassociated
				msg = fmt.Sprintf("%sSTA %s IEEE 802.11: disassociated", prefix, mac)
			case 7: // deauthenticated
				msg = fmt.Sprintf("%sSTA %s IEEE 802.11: deauthenticated due to inactivity", prefix, mac)
				st.connectReported = false
				if !st.disconnectReported {
					st.disconnectReported = true
					wantEmit = true
					wantOp = "client_disconnected"
				}
			case 8: // PTK rekey well past hostapdConnectTrackTTL (120s) while STA stays connected
				k := hostapdClientKey(iface, lowerMAC)
				client.hostapdMu.Lock()
				if _, ok := client.hostapdConnectReported[k]; ok {
					client.hostapdConnectReported[k] = time.Now().Add(-time.Duration(3+r.Intn(120)) * time.Minute)
				}
				client.hostapdMu.Unlock()
				msg = fmt.Sprintf("%sEAPOL-4WAY-HS-COMPLETED %s", prefix, mac)
				st.disconnectReported = false
				if !st.connectReported {
					st.connectReported = true
					wantEmit = true
					wantOp = "client_connected"
				}
			default: // noise/embedded > must not crash or emit
				msg = fmt.Sprintf("daemon.info hostapd: %s: STA %s ssid>test", iface, mac)
			}

			ev, emitted := client.parseHostapdEvent(sockPath, msg)
			if emitted != wantEmit {
				t.Logf("step=%d msg=%q emitted=%v wantEmit=%v", s, msg, emitted, wantEmit)
				return false
			}
			if emitted {
				if ev.op != wantOp {
					return false
				}
				if ev.data["mac"] != lowerMAC || ev.data["interface"] != iface {
					return false
				}
				if wInfo, ok := wireless[iface]; ok && ev.data["ssid"] != wInfo.SSID {
					return false
				}
				if hostapdEventInt64(ev.data, "connect_duration_us") < 0 ||
					hostapdEventInt64(ev.data, "connect_duration_ms") < 0 ||
					hostapdEventInt64(ev.data, "disconnect_duration_ms") < 0 {
					return false
				}
			}
		}

		// Check stripHostapdEventPrefix invariant on embedded '>' lines
		nonLevel := "daemon.info hostapd: phy0: STA aa:bb:cc:dd:ee:ff >" + randomIdent(r, 1, 8)
		if stripHostapdEventPrefix(nonLevel) != nonLevel {
			return false
		}
		return true
	}

	if err := quick.Check(prop, &quick.Config{MaxCount: propTransportTrials, Rand: rng}); err != nil {
		t.Fatalf("seed=%d hostapd state machine property failed: %v", seed, err)
	}

	// Explicit Z3 [04] property: PTK rekey after hostapdConnectTrackTTL never emits duplicate
	// client_connected while STA remains connected, yet reconnect after real disconnect DOES emit.
	propPTKRekey := func(seedOffset uint32) bool {
		r := mrand.New(mrand.NewSource(int64(seedOffset) ^ seed))
		iface := []string{"phy0-ap0", "phy1-ap0"}[r.Intn(2)]
		mac := randomMAC(r)
		otherMAC := randomMAC(r)
		for strings.EqualFold(mac, otherMAC) {
			otherMAC = randomMAC(r)
		}
		sock := "/var/run/hostapd/" + iface
		c := NewWSClient(config.New(), nil)

		// 1. Initial connect emits once
		ev1, ok := c.parseHostapdEvent(sock, "<3>AP-STA-CONNECTED "+mac)
		if !ok || ev1.op != "client_connected" {
			return false
		}

		// 2. Age connect entry well past 120s TTL (3m..24h) and also connect another STA
		age := time.Duration(180+r.Intn(86400)) * time.Second
		key := hostapdClientKey(iface, mac)
		c.hostapdMu.Lock()
		c.hostapdConnectReported[key] = time.Now().Add(-age)
		c.hostapdMu.Unlock()
		if _, ok := c.parseHostapdEvent(sock, "<3>AP-STA-CONNECTED "+otherMAC); !ok {
			return false
		}

		// 3. Periodic PTK rekey MUST NOT emit duplicate client_connected
		if _, dup := c.parseHostapdEvent(sock, "<3>EAPOL-4WAY-HS-COMPLETED "+mac); dup {
			return false
		}
		if _, dup := c.parseHostapdEvent(sock, fmt.Sprintf("daemon.info hostapd: %s: STA %s WPA: pairwise key handshake completed (RSN)", iface, mac)); dup {
			return false
		}

		// 4. Actual disconnect clears connect tracking and emits client_disconnected
		var discMsg string
		if r.Intn(2) == 0 {
			discMsg = "<3>AP-STA-DISCONNECTED " + mac
		} else {
			discMsg = fmt.Sprintf("<3>STA %s IEEE 802.11: deauthenticated due to inactivity", mac)
		}
		evDisc, ok := c.parseHostapdEvent(sock, discMsg)
		if !ok || evDisc.op != "client_disconnected" {
			return false
		}

		// 5. Reconnect after actual disconnect MUST emit client_connected again
		var reconnMsg string
		if r.Intn(2) == 0 {
			reconnMsg = "<3>AP-STA-CONNECTED " + mac
		} else {
			reconnMsg = "<3>EAPOL-4WAY-HS-COMPLETED " + mac
		}
		ev2, ok := c.parseHostapdEvent(sock, reconnMsg)
		return ok && ev2.op == "client_connected"
	}
	if err := quick.Check(propPTKRekey, &quick.Config{MaxCount: propTransportTrials, Rand: rng}); err != nil {
		t.Fatalf("seed=%d hostapd PTK rekey/reconnect property failed: %v", seed, err)
	}
}

// Covers commits: bac25e8, 96352d8 (wireless info parsing, band normalization, concurrent cache safety).
func TestPropHostapdWirelessStatusAndCacheInvariants(t *testing.T) {
	rng, seed := newTransportPropRand(t)

	bandInputs := []struct {
		raw  string
		want string
	}{
		{"2g", "2g"},
		{"2.4G", "2g"},
		{"2.4 GHz", "2g"},
		{"24g", "2g"},
		{"5g", "5g"},
		{"5 GHz", "5g"},
		{"5ghz", "5g"},
	}

	prop := func(seedOffset uint32) bool {
		r := mrand.New(mrand.NewSource(int64(seedOffset) ^ seed))

		b0 := bandInputs[r.Intn(len(bandInputs))]
		b1 := bandInputs[r.Intn(len(bandInputs))]
		ssid0 := "SSID-" + randomIdent(r, 3, 10)
		ssid1 := "SSID-" + randomIdent(r, 3, 10)
		ch0 := strconv.Itoa(1 + r.Intn(13))
		ch1 := strconv.Itoa(36 + r.Intn(12)*4)
		freq0 := 2412 + r.Intn(13)*5
		freq1 := 5180 + r.Intn(10)*20

		statusObj := map[string]interface{}{
			"radio0": map[string]interface{}{
				"config": map[string]interface{}{"band": b0.raw, "channel": ch0, "frequency": freq0},
				"interfaces": []map[string]interface{}{
					{"ifname": "phy0-ap0", "config": map[string]interface{}{"ssid": ssid0, "encryption": "psk2"}},
					{"ifname": "   ", "config": map[string]interface{}{"ssid": "ignored"}},
				},
			},
			"radio1": map[string]interface{}{
				"config": map[string]interface{}{"band": b1.raw, "channel": ch1, "freq": strconv.Itoa(freq1)},
				"interfaces": []map[string]interface{}{
					{"ifname": "phy1-ap0", "config": map[string]interface{}{"ssid": ssid1, "encryption": "sae"}},
				},
			},
		}
		raw, err := json.Marshal(statusObj)
		if err != nil {
			return false
		}

		parsed, err := parseHostapdWirelessStatus(context.Background(), raw)
		if err != nil {
			return false
		}
		if len(parsed) != 2 {
			return false
		}
		p0 := parsed["phy0-ap0"]
		p1 := parsed["phy1-ap0"]
		if p0.SSID != ssid0 || p0.Band != b0.want || p0.Channel != ch0 || p0.Frequency != freq0 || p0.Radio != "radio0" {
			return false
		}
		if p1.SSID != ssid1 || p1.Band != b1.want || p1.Channel != ch1 || p1.Frequency != freq1 || p1.Radio != "radio1" {
			return false
		}
		if bandFromFrequency(freq0) != "2g" || bandFromFrequency(freq1) != "5g" {
			return false
		}
		return true
	}

	if err := quick.Check(prop, &quick.Config{MaxCount: propTransportTrials, Rand: rng}); err != nil {
		t.Fatalf("seed=%d wireless status property failed: %v", seed, err)
	}

	// Concurrent cache refresh/invalidate/lookup race check across 250 operations
	oldLoader := hostapdWirelessLoader
	var loadGen atomic.Int32
	hostapdWirelessLoader = func(context.Context) (map[string]hostapdWirelessInfo, error) {
		g := loadGen.Add(1)
		return map[string]hostapdWirelessInfo{
			"phy0-ap0": {SSID: fmt.Sprintf("Race-%d", g), Band: "2g", Radio: "radio0"},
		}, nil
	}
	t.Cleanup(func() { hostapdWirelessLoader = oldLoader })

	client := NewWSClient(config.New(), nil)
	var wg sync.WaitGroup
	for g := 0; g < 10; g++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := 0; i < 30; i++ {
				switch (id + i) % 4 {
				case 0:
					client.InvalidateHostapdWirelessCache()
				case 1:
					client.refreshHostapdWirelessInfoCache(context.Background())
				case 2:
					_, _, _ = client.lookupHostapdWirelessCache("phy0-ap0")
				case 3:
					if _, ok, _ := client.lookupHostapdWirelessCache("global"); ok {
						t.Errorf("global iface must never return cached entry")
					}
					_ = client.isHostapdWirelessCacheExpired()
				}
			}
		}(g)
	}
	wg.Wait()
}

// Covers commits: 4798b77, a152ffd, 96352d8 (hostapd socket discovery & 0600 local socket perms).
func TestPropHostapdSocketDiscoveryAnd0600Perms(t *testing.T) {
	rng, seed := newTransportPropRand(t)

	oldGlob := hostapdSocketGlobPattern
	oldGlobal := hostapdGlobalSocketPath
	t.Cleanup(func() {
		hostapdSocketGlobPattern = oldGlob
		hostapdGlobalSocketPath = oldGlobal
	})

	prop := func(seedOffset uint32) bool {
		r := mrand.New(mrand.NewSource(int64(seedOffset) ^ seed))
		dir, err := os.MkdirTemp("/tmp", "cw-prop-sock-*")
		if err != nil {
			return false
		}
		defer os.RemoveAll(dir)

		hostapdSocketGlobPattern = filepath.Join(dir, "phy*")
		hostapdGlobalSocketPath = filepath.Join(dir, "global")

		numPerBSS := r.Intn(3)
		hasGlobalSock := r.Intn(2) == 0
		hasBogusFile := r.Intn(2) == 0

		var conns []net.PacketConn
		defer func() {
			for _, c := range conns {
				_ = c.Close()
			}
		}()

		var expectedPerBSS []string
		for i := 0; i < numPerBSS; i++ {
			p := filepath.Join(dir, fmt.Sprintf("phy%d-ap0", i))
			c, err := net.ListenUnixgram("unixgram", &net.UnixAddr{Name: p, Net: "unixgram"})
			if err != nil {
				return false
			}
			conns = append(conns, c)
			expectedPerBSS = append(expectedPerBSS, p)
		}

		if hasGlobalSock {
			c, err := net.ListenUnixgram("unixgram", &net.UnixAddr{Name: hostapdGlobalSocketPath, Net: "unixgram"})
			if err != nil {
				return false
			}
			conns = append(conns, c)
		}
		if hasBogusFile {
			// Regular file matching phy* must be ignored because it's not os.ModeSocket
			_ = os.WriteFile(filepath.Join(dir, "phy99-regular"), []byte("not-a-socket"), 0600)
		}

		got, err := discoverHostapdSockets()
		if err != nil {
			return false
		}
		if numPerBSS > 0 {
			return reflect.DeepEqual(got, expectedPerBSS)
		}
		if hasGlobalSock {
			return reflect.DeepEqual(got, []string{hostapdGlobalSocketPath})
		}
		return len(got) == 0
	}

	if err := quick.Check(prop, &quick.Config{MaxCount: propTransportTrials, Rand: rng}); err != nil {
		t.Fatalf("seed=%d hostapd socket discovery property failed: %v", seed, err)
	}

	// Z3 [14] property: createUnixgramLocalSocket places client socket inside a 0700 parent directory
	// BEFORE ListenUnixgram so no umask TOCTOU window exposes the socket to group/other users.
	propPrivDir := func(seedOffset uint32) bool {
		dir, err := os.MkdirTemp("/tmp", "cw-prop-priv-*")
		if err != nil {
			return false
		}
		defer os.RemoveAll(dir)

		localPath, cleanup, err := createUnixgramLocalSocket(dir)
		if err != nil {
			return false
		}
		parentDir := filepath.Dir(localPath)
		if parentDir == dir {
			cleanup()
			return false
		}
		dinfo, err := os.Lstat(parentDir)
		if err != nil || !dinfo.IsDir() || dinfo.Mode().Perm() != 0700 || (dinfo.Mode().Perm()&0o077) != 0 {
			cleanup()
			return false
		}
		conn, err := net.ListenUnixgram("unixgram", &net.UnixAddr{Name: localPath, Net: "unixgram"})
		if err != nil {
			cleanup()
			return false
		}
		if err := os.Chmod(localPath, 0600); err != nil {
			_ = conn.Close()
			cleanup()
			return false
		}
		sinfo, err := os.Stat(localPath)
		_ = conn.Close()
		cleanup()
		if err != nil || sinfo.Mode().Perm() != 0600 {
			return false
		}
		if _, err := os.Stat(parentDir); !os.IsNotExist(err) {
			return false
		}
		return true
	}
	if err := quick.Check(propPrivDir, &quick.Config{MaxCount: propTransportTrials, Rand: rng}); err != nil {
		t.Fatalf("seed=%d hostapd private 0700 socket dir property failed: %v", seed, err)
	}
}

func generateTestCAPEM(t *testing.T) []byte {
	t.Helper()
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "clawwrt-prop-test-ca"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("CreateCertificate: %v", err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

// Covers commits: 006cda9, 0a913a9, 0b60db5, 96352d8 (framing round-trip, readTimeout, TLS dialer, HostPort).
func TestPropTransportFramingAndDialerInvariants(t *testing.T) {
	rng, seed := newTransportPropRand(t)

	certDir := t.TempDir()
	validCAPath := filepath.Join(certDir, "valid-ca.pem")
	invalidCAPath := filepath.Join(certDir, "invalid-ca.pem")
	missingCAPath := filepath.Join(certDir, "missing-ca.pem")
	if err := os.WriteFile(validCAPath, generateTestCAPEM(t), 0600); err != nil {
		t.Fatalf("write valid CA: %v", err)
	}
	if err := os.WriteFile(invalidCAPath, []byte("not a pem cert"), 0600); err != nil {
		t.Fatalf("write invalid CA: %v", err)
	}

	prop := func(seedOffset uint32) bool {
		r := mrand.New(mrand.NewSource(int64(seedOffset) ^ seed))

		// 1. Protocol framing round-trips
		reqID := "req-" + randomIdent(r, 4, 12)
		op := "op_" + randomIdent(r, 3, 10)
		resType := op + "_response"
		errCode := 400 + r.Intn(200)
		errMsg := "err-" + randomIdent(r, 3, 16)
		val := randomIdent(r, 1, 16)

		succ := NewSuccessResponse(reqID, resType, map[string]string{"v": val})
		succBytes, err := json.Marshal(succ)
		if err != nil {
			return false
		}
		var decSucc struct {
			ReqID    string `json:"req_id"`
			Response string `json:"response"`
			Data     struct {
				Type   string            `json:"type"`
				Status string            `json:"status"`
				Code   int               `json:"code"`
				Data   map[string]string `json:"data"`
			} `json:"data"`
		}
		if err := json.Unmarshal(succBytes, &decSucc); err != nil {
			return false
		}
		if decSucc.ReqID != reqID || decSucc.Response != "200" || decSucc.Data.Status != "success" || decSucc.Data.Code != 0 || decSucc.Data.Type != resType || decSucc.Data.Data["v"] != val {
			return false
		}

		errEnv := NewErrorResponse(reqID, errCode, errMsg)
		errBytes, err := json.Marshal(errEnv)
		if err != nil {
			return false
		}
		var decErr struct {
			ReqID    string `json:"req_id"`
			Response string `json:"response"`
			Data     struct {
				Status  string `json:"status"`
				Code    int    `json:"code"`
				Message string `json:"message"`
			} `json:"data"`
		}
		if err := json.Unmarshal(errBytes, &decErr); err != nil {
			return false
		}
		if decErr.ReqID != reqID || decErr.Response != "400" || decErr.Data.Status != "error" || decErr.Data.Code != errCode || decErr.Data.Message != errMsg {
			return false
		}

		rawPayload, _ := json.Marshal(map[string]interface{}{"k": val})
		reqObj := Request{
			Op:       op,
			DeviceID: "dev-" + randomIdent(r, 4, 8),
			Mode:     r.Intn(3),
			Token:    "tok-" + randomIdent(r, 4, 8),
			ReqID:    reqID,
			Data:     json.RawMessage(rawPayload),
		}
		reqBytes, err := json.Marshal(reqObj)
		if err != nil {
			return false
		}
		var decReq Request
		if err := json.Unmarshal(reqBytes, &decReq); err != nil {
			return false
		}
		if decReq.Op != reqObj.Op || decReq.DeviceID != reqObj.DeviceID || decReq.ReqID != reqObj.ReqID || string(decReq.Data) != string(reqObj.Data) {
			return false
		}

		// 2. readTimeout invariant
		hb := r.Intn(200) - 20
		cfg := config.New()
		cfg.HeartbeatInterval = hb
		c := NewWSClient(cfg, nil)
		rt := c.readTimeout()
		if rt < wsMinReadTimeout {
			return false
		}
		if hb > 30 && rt != time.Duration(hb)*3*time.Second {
			return false
		}

		// 3. IPv4/IPv6/host JoinHostPort URL construction & Dialer TLS config
		addrs := []string{"127.0.0.1", "::1", "2001:db8::1", "gw.example.com"}
		cfg.ServerAddr = addrs[r.Intn(len(addrs))]
		cfg.ServerPort = 1 + r.Intn(65535)
		cfg.UseSSL = r.Intn(2) == 0
		cfg.TLSSkipVerify = r.Intn(2) == 0
		cfg.TLSServerName = randomIdent(r, 3, 8) + ".example.com"
		caChoice := r.Intn(4)
		switch caChoice {
		case 1:
			cfg.TLSCAFile = validCAPath
		case 2:
			cfg.TLSCAFile = invalidCAPath
		case 3:
			cfg.TLSCAFile = missingCAPath
		default:
			cfg.TLSCAFile = ""
		}

		u := url.URL{
			Scheme: "wss",
			Host:   net.JoinHostPort(cfg.ServerAddr, strconv.Itoa(cfg.ServerPort)),
			Path:   cfg.WSPath,
		}
		if _, parseErr := url.Parse(u.String()); parseErr != nil {
			return false
		}

		dialer, dialErr := newWebSocketDialer(cfg)
		if !cfg.UseSSL {
			return dialErr == nil && dialer == websocket.DefaultDialer
		}
		if caChoice == 2 || caChoice == 3 {
			return dialErr != nil
		}
		if dialErr != nil || dialer == nil || dialer == websocket.DefaultDialer || dialer.TLSClientConfig == nil {
			return false
		}
		if dialer.TLSClientConfig.InsecureSkipVerify != cfg.TLSSkipVerify || dialer.TLSClientConfig.ServerName != cfg.TLSServerName {
			return false
		}
		if caChoice == 1 && dialer.TLSClientConfig.RootCAs == nil {
			return false
		}
		return true
	}

	if err := quick.Check(prop, &quick.Config{MaxCount: propTransportTrials, Rand: rng}); err != nil {
		t.Fatalf("seed=%d framing/dialer property failed: %v", seed, err)
	}
}

type propMockDispatcher struct {
	replyPrefix string
}

func (m *propMockDispatcher) Dispatch(op, reqID string, raw json.RawMessage) ([]byte, error) {
	if op == "fail_op" {
		return nil, errors.New("boom")
	}
	return json.Marshal(NewSuccessResponse(reqID, op+"_response", map[string]string{"prefix": m.replyPrefix}))
}

func (m *propMockDispatcher) GetHeartbeatPayload() map[string]interface{} {
	return map[string]interface{}{"mode": 1}
}

// Covers commit 96352d8: WebSocket writeMu/connMu separation, stale-conn guard,
// closeConn deadlock-freedom, concurrent writes, and 1008 fatalAuthError termination.
func TestPropWSClientConcurrencySendCloseTransitions(t *testing.T) {
	rng, seed := newTransportPropRand(t)

	upgrader := websocket.Upgrader{CheckOrigin: func(r *http.Request) bool { return true }}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ws, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer ws.Close()
		for {
			if _, _, err := ws.ReadMessage(); err != nil {
				return
			}
		}
	}))
	defer srv.Close()

	// Run 250 randomized state transitions (connect/write/staleWrite/closeConn/nilClose)
	for trial := 0; trial < propTransportTrials; trial++ {
		cfg := newTestWSConfig(srv.URL, 60)
		client := NewWSClient(cfg, &propMockDispatcher{replyPrefix: "ok"})

		conn1, err := client.connect(context.Background())
		if err != nil {
			t.Fatalf("seed=%d trial=%d connect1 failed: %v", seed, trial, err)
		}

		// Replace conn1 with conn2 randomly and verify stale conn1 writes are rejected
		switch rng.Intn(3) {
		case 0:
			// Close target conn1 while writeMu is held by another goroutine -> must not deadlock
			held := make(chan struct{})
			rel := make(chan struct{})
			go func() {
				client.writeMu.Lock()
				close(held)
				<-rel
				client.writeMu.Unlock()
			}()
			<-held
			done := make(chan struct{})
			go func() {
				client.closeConn(conn1)
				close(done)
			}()
			select {
			case <-done:
			case <-time.After(500 * time.Millisecond):
				close(rel)
				t.Fatalf("seed=%d trial=%d closeConn deadlocked on writeMu", seed, trial)
			}
			close(rel)
			if client.getConn() != nil {
				t.Fatalf("seed=%d trial=%d expected getConn() == nil after closeConn", seed, trial)
			}
			if err := client.writeJSON(conn1, map[string]string{"op": "stale"}); err == nil {
				t.Fatalf("seed=%d trial=%d expected writeJSON on closed conn1 to fail", seed, trial)
			}
			if err := client.writeText(conn1, []byte(`{"op":"stale"}`)); err == nil {
				t.Fatalf("seed=%d trial=%d expected writeText on closed conn1 to fail", seed, trial)
			}

		case 1:
			// Swap to conn2 and ensure closing stale conn1 does not clobber active conn2
			conn2, err := client.connect(context.Background())
			if err != nil {
				_ = conn1.Close()
				t.Fatalf("seed=%d trial=%d connect2 failed: %v", seed, trial, err)
			}
			client.closeConn(conn1)
			if client.getConn() != conn2 {
				client.closeConn(conn2)
				t.Fatalf("seed=%d trial=%d closing stale conn1 cleared active conn2", seed, trial)
			}
			if err := client.writeJSON(conn1, map[string]string{"op": "stale"}); err == nil {
				client.closeConn(conn2)
				t.Fatalf("seed=%d trial=%d writeJSON to stale conn1 succeeded", seed, trial)
			}
			if err := client.SendEvent("client_connected", map[string]string{"mac": "aa:bb:cc:dd:ee:ff"}); err != nil {
				client.closeConn(conn2)
				t.Fatalf("seed=%d trial=%d SendEvent on active conn2 failed: %v", seed, trial, err)
			}
			client.closeConn(conn2)

		case 2:
			// Concurrent writers + closer race check
			var wg sync.WaitGroup
			for w := 0; w < 4; w++ {
				wg.Add(1)
				go func(id int) {
					defer wg.Done()
					_ = client.SendJSON(map[string]interface{}{"op": "ping", "id": id})
					_ = client.writeText(conn1, []byte(`{"op":"pong"}`))
				}(w)
			}
			wg.Add(1)
			go func() {
				defer wg.Done()
				client.closeConn(conn1)
			}()
			wg.Wait()
			if client.getConn() != nil {
				t.Fatalf("seed=%d trial=%d expected nil conn after closeConn", seed, trial)
			}
		}
	}

	// Verify 1008 close error stops Run() via fatalAuthError without infinite reconnect
	authSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ws, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer ws.Close()
		_, _, _ = ws.ReadMessage()
		_ = ws.WriteControl(websocket.CloseMessage, websocket.FormatCloseMessage(1008, "unauthorized"), time.Now().Add(time.Second))
	}))
	defer authSrv.Close()

	oldGlob := hostapdSocketGlobPattern
	oldGlobal := hostapdGlobalSocketPath
	oldLoader := hostapdWirelessLoader
	hostapdSocketGlobPattern = filepath.Join(t.TempDir(), "none-*")
	hostapdGlobalSocketPath = filepath.Join(t.TempDir(), "none-global")
	hostapdWirelessLoader = func(context.Context) (map[string]hostapdWirelessInfo, error) {
		return map[string]hostapdWirelessInfo{}, nil
	}
	t.Cleanup(func() {
		hostapdSocketGlobPattern = oldGlob
		hostapdGlobalSocketPath = oldGlobal
		hostapdWirelessLoader = oldLoader
	})

	authClient := NewWSClient(newTestWSConfig(authSrv.URL, 60), &propMockDispatcher{})
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	runErr := authClient.Run(ctx)
	var authErr *fatalAuthError
	if !errors.As(runErr, &authErr) {
		t.Fatalf("expected fatalAuthError on 1008 close, got: %v", runErr)
	}
}
