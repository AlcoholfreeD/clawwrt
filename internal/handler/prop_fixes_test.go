package handler

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/rand"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"testing/quick"
	"time"

	"github.com/liudf0716/clawwrt/internal/sysutil"
)

const propHandlerTrials = 250

func newHandlerPropRand(t *testing.T) (*rand.Rand, int64) {
	t.Helper()
	const seed = int64(2026120603)
	t.Logf("property seed=%d trials=%d", seed, propHandlerTrials)
	return rand.New(rand.NewSource(seed)), seed
}

type propRunner struct {
	mu      sync.Mutex
	argsLog [][]string
	runFn   func(ctx context.Context, binary string, args ...string) (string, error)
}

func (r *propRunner) Run(command string, timeout time.Duration) (string, error) {
	return "", nil
}

func (r *propRunner) RunArgs(ctx context.Context, binary string, args ...string) (string, error) {
	r.mu.Lock()
	r.argsLog = append(r.argsLog, append([]string{binary}, args...))
	fn := r.runFn
	r.mu.Unlock()
	if fn != nil {
		return fn(ctx, binary, args...)
	}
	return "", nil
}

func propValidRawJSON(t *testing.T, v interface{}) json.RawMessage {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatalf("marshal test payload: %v", err)
	}
	if json.Valid(b) {
		return json.RawMessage(b)
	}
	t.Fatalf("marshaled payload is invalid JSON: %s", string(b))
	return nil
}

func randAlphaNumStr(r *rand.Rand, minLen, maxLen int) string {
	const chars = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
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

func randHexStr(r *rand.Rand, length int, mixedCase bool) string {
	const hexLower = "0123456789abcdef"
	const hexMixed = "0123456789abcdefABCDEF"
	alphabet := hexLower
	if mixedCase {
		alphabet = hexMixed
	}
	b := make([]byte, length)
	for i := range b {
		b[i] = alphabet[r.Intn(len(alphabet))]
	}
	return string(b)
}

func randIPv4Str(r *rand.Rand) string {
	return fmt.Sprintf("%d.%d.%d.%d", r.Intn(256), r.Intn(256), r.Intn(256), r.Intn(256))
}

// Covers commits: cb65d47, 96352d8, 7a6f520 (firmware URL/SHA-256 verification & lock reset).
func TestPropFirmwareURLSHA256AndInFlightReset(t *testing.T) {
	rng, seed := newHandlerPropRand(t)

	// 1. validateFirmwareURL property
	propURL := func(seedOffset uint32) bool {
		r := rand.New(rand.NewSource(int64(seedOffset) ^ seed))
		allowHTTP := r.Intn(2) == 1
		kind := r.Intn(6)
		var raw string
		var wantOK bool

		host := randAlphaNumStr(r, 3, 10) + ".example.com"
		path := "/" + randAlphaNumStr(r, 2, 10) + ".bin"
		switch kind {
		case 0:
			raw = "https://" + host + path
			wantOK = true
		case 1:
			raw = "http://" + host + path
			wantOK = allowHTTP
		case 2:
			raw = "ftp://" + host + path
			wantOK = false
		case 3:
			raw = "https://" + host + "/fw; id"
			wantOK = false
		case 4:
			raw = "https://" + host + "/fw\nid"
			wantOK = false
		default:
			raw = "   "
			wantOK = false
		}

		clean, err := validateFirmwareURL(raw, allowHTTP)
		if wantOK {
			return err == nil && clean == strings.TrimSpace(raw)
		}
		return err != nil
	}
	if err := quick.Check(propURL, &quick.Config{MaxCount: propHandlerTrials, Rand: rng}); err != nil {
		t.Fatalf("seed=%d validateFirmwareURL property failed: %v", seed, err)
	}

	// 2. handleFirmwareUpgrade validation + firmwareUpgradeInFlight never leaks on rejection
	d := NewDispatcher(sysutil.NewUCI(), &propRunner{}, sysutil.NewWdctlxClient())
	propReject := func(seedOffset uint32) bool {
		r := rand.New(rand.NewSource(int64(seedOffset) ^ seed))
		var payload map[string]interface{}
		switch r.Intn(4) {
		case 0: // missing sha256 without allow_unverified
			payload = map[string]interface{}{
				"data": map[string]interface{}{"url": "https://example.com/" + randAlphaNumStr(r, 4, 8) + ".bin"},
			}
		case 1: // bad sha256 length or non-hex
			badSHA := randAlphaNumStr(r, 1, 70)
			if len(badSHA) == 64 && sha256HexPattern.MatchString(badSHA) {
				badSHA = badSHA[:63] + "z"
			}
			payload = map[string]interface{}{
				"data": map[string]interface{}{"url": "https://example.com/fw.bin", "sha256": badSHA},
			}
		case 2: // http without allow_http
			payload = map[string]interface{}{
				"data": map[string]interface{}{
					"url":    "http://example.com/fw.bin",
					"sha256": randHexStr(r, 64, true),
				},
			}
		default: // whitespace/control-char injection in URL
			payload = map[string]interface{}{
				"data": map[string]interface{}{
					"url":              "https://example.com/fw.bin'; id #" + randAlphaNumStr(r, 1, 4),
					"allow_unverified": true,
				},
			}
		}

		if _, err := d.handleFirmwareUpgrade(propValidRawJSON(t, payload)); err == nil {
			return false
		}
		d.firmwareUpgradeMu.Lock()
		stuck := d.firmwareUpgradeInFlight
		d.firmwareUpgradeMu.Unlock()
		return !stuck
	}
	if err := quick.Check(propReject, &quick.Config{MaxCount: propHandlerTrials, Rand: rng}); err != nil {
		t.Fatalf("seed=%d handleFirmwareUpgrade rejection/lock property failed: %v", seed, err)
	}

	// 3. downloadAndVerifyFirmware SHA-256 verification property (match vs 1-char corruption)
	var currentBody []byte
	var currentStatus int
	var mu sync.Mutex
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		body := append([]byte(nil), currentBody...)
		status := currentStatus
		mu.Unlock()
		w.WriteHeader(status)
		_, _ = w.Write(body)
	}))
	defer srv.Close()

	for trial := 0; trial < propHandlerTrials; trial++ {
		n := 16 + rng.Intn(512)
		body := make([]byte, n)
		for i := range body {
			body[i] = byte(rng.Intn(256))
		}
		sum := sha256.Sum256(body)
		goodHex := hex.EncodeToString(sum[:])
		if rng.Intn(2) == 0 {
			goodHex = strings.ToUpper(goodHex)
		}

		expectMatch := rng.Intn(2) == 0
		status := http.StatusOK
		expectedSHA := goodHex
		if !expectMatch {
			if rng.Intn(2) == 0 {
				// Flip one hex char deterministically
				pos := rng.Intn(len(expectedSHA))
				rep := '0'
				if expectedSHA[pos] == '0' {
					rep = '1'
				}
				expectedSHA = expectedSHA[:pos] + string(rep) + expectedSHA[pos+1:]
			} else {
				status = http.StatusBadGateway
			}
		}

		mu.Lock()
		currentBody = body
		currentStatus = status
		mu.Unlock()

		tmpPath, err := downloadAndVerifyFirmware(srv.URL+"/fw.bin", expectedSHA, true)
		if expectMatch {
			if err != nil {
				t.Fatalf("seed=%d trial=%d expected matching SHA-256 download to succeed, got %v", seed, trial, err)
			}
			gotBytes, readErr := os.ReadFile(tmpPath)
			_ = os.Remove(tmpPath)
			if readErr != nil || !reflect.DeepEqual(gotBytes, body) {
				t.Fatalf("seed=%d trial=%d downloaded file contents mismatch", seed, trial)
			}
		} else if err == nil {
			_ = os.Remove(tmpPath)
			t.Fatalf("seed=%d trial=%d expected mismatched/non-2xx firmware download to fail", seed, trial)
		}
	}
}

// Covers commits: 96352d8, 7e8e543, f9e8607, 1515f6a (BPF target validation, MAC normalization, JSON guard).
func TestPropBPFTargetMACNormalizationAndJsonGuard(t *testing.T) {
	rng, seed := newHandlerPropRand(t)

	propMAC := func(seedOffset uint32) bool {
		r := rand.New(rand.NewSource(int64(seedOffset) ^ seed))
		b := make([]byte, 6)
		for i := range b {
			b[i] = byte(r.Intn(256))
		}
		sep := ":"
		if r.Intn(2) == 0 {
			sep = "-"
		}
		parts := make([]string, 6)
		for i, v := range b {
			s := fmt.Sprintf("%02x", v)
			if r.Intn(2) == 0 {
				s = strings.ToUpper(s)
			}
			parts[i] = s
		}
		validMAC := strings.Join(parts, sep)
		if !isValidMac(validMAC) {
			return false
		}
		norm, err := normalizeMac("  " + validMAC + "  ")
		if err != nil {
			return false
		}
		norm2, err2 := normalizeMac(norm)
		if err2 != nil || norm != norm2 || strings.Contains(norm, "-") || norm != strings.ToLower(norm) {
			return false
		}

		// Mixed separator must be rejected
		mixed := fmt.Sprintf("%02x:%02x-%02x:%02x:%02x:%02x", b[0], b[1], b[2], b[3], b[4], b[5])
		if isValidMac(mixed) {
			return false
		}
		if _, err := normalizeMac(mixed); err == nil {
			return false
		}
		return true
	}
	if err := quick.Check(propMAC, &quick.Config{MaxCount: propHandlerTrials, Rand: rng}); err != nil {
		t.Fatalf("seed=%d MAC normalization property failed: %v", seed, err)
	}

	propTarget := func(seedOffset uint32) bool {
		r := rand.New(rand.NewSource(int64(seedOffset) ^ seed))
		ip4 := randIPv4Str(r)
		ip6 := fmt.Sprintf("2001:db8:%x::%x", r.Intn(0xffff), r.Intn(0xffff))
		sid := uint32(r.Uint32())

		if got, err := validateBpfTarget("ipv4", " "+ip4+" "); err != nil || got != ip4 {
			return false
		}
		if _, err := validateBpfTarget("ipv4", ip6); err == nil {
			return false
		}
		if _, err := validateBpfTarget("ipv4", ip4+"; id"); err == nil {
			return false
		}
		if got, err := validateBpfTarget("ipv6", ip6); err != nil || net.ParseIP(got) == nil {
			return false
		}
		if _, err := validateBpfTarget("ipv6", ip4); err == nil {
			return false
		}
		if got, err := validateBpfTarget("sid", strconv.FormatUint(uint64(sid), 10)); err != nil || got != strconv.FormatUint(uint64(sid), 10) {
			return false
		}
		if _, err := validateBpfTarget("sid", "-1"); err == nil {
			return false
		}
		if _, err := validateBpfTarget("sid", "18446744073709551616"); err == nil {
			return false
		}
		if _, err := validateBpfTarget("unknown", ip4); err == nil {
			return false
		}
		return true
	}
	if err := quick.Check(propTarget, &quick.Config{MaxCount: propHandlerTrials, Rand: rng}); err != nil {
		t.Fatalf("seed=%d validateBpfTarget property failed: %v", seed, err)
	}

	// normalizeWdctlxResult & handleBpfJson always produce JSON-marshalable output
	var runnerOut string
	var runnerMu sync.Mutex
	runner := &propRunner{
		runFn: func(context.Context, string, ...string) (string, error) {
			runnerMu.Lock()
			defer runnerMu.Unlock()
			return runnerOut, nil
		},
	}
	d := NewDispatcher(sysutil.NewUCI(), runner, sysutil.NewWdctlxClient())

	propJSON := func(seedOffset uint32) bool {
		r := rand.New(rand.NewSource(int64(seedOffset) ^ seed))
		var s string
		switch r.Intn(5) {
		case 0:
			s = ""
		case 1:
			s = "   \t\n"
		case 2:
			s = "{broken-json:" + randAlphaNumStr(r, 1, 16)
		case 3:
			b, _ := json.Marshal(map[string]interface{}{"k": randAlphaNumStr(r, 1, 10), "n": r.Intn(1000)})
			s = string(b)
		default:
			raw := make([]byte, 1+r.Intn(32))
			for i := range raw {
				raw[i] = byte(32 + r.Intn(95))
			}
			s = string(raw)
		}

		norm := normalizeWdctlxResult(s)
		if _, err := json.Marshal(norm); err != nil {
			return false
		}
		runnerMu.Lock()
		runnerOut = s
		runnerMu.Unlock()
		res, err := d.handleBpfJson(propValidRawJSON(t, map[string]interface{}{
			"data": map[string]string{"table": "ipv4"},
		}))
		if err != nil {
			return false
		}
		if _, err := json.Marshal(res); err != nil {
			return false
		}
		return true
	}
	if err := quick.Check(propJSON, &quick.Config{MaxCount: propHandlerTrials, Rand: rng}); err != nil {
		t.Fatalf("seed=%d JSON guard property failed: %v", seed, err)
	}
}

// Covers commits: 96352d8, d9b76a4 (UCI show dotted section names, escaped quotes, multi-value lists).
func TestPropUCIShowParsingAndReverseDelete(t *testing.T) {
	rng, seed := newHandlerPropRand(t)

	escapeUCI := func(s string) string {
		return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
	}

	prop := func(seedOffset uint32) bool {
		r := rand.New(rand.NewSource(int64(seedOffset) ^ seed))
		secName := "eth" + strconv.Itoa(r.Intn(4)) + "." + strconv.Itoa(1+r.Intn(100))
		scalarVal := "Claw " + randAlphaNumStr(r, 2, 8) + "'s WiFi"
		nItems := 2 + r.Intn(4)
		listVals := make([]string, nItems)
		quotedList := make([]string, nItems)
		for i := 0; i < nItems; i++ {
			listVals[i] = fmt.Sprintf("10.%d.%d.%d/24", r.Intn(256), r.Intn(256), r.Intn(256))
			quotedList[i] = escapeUCI(listVals[i])
		}

		rawShow := strings.Join([]string{
			fmt.Sprintf("network.%s=interface", secName),
			fmt.Sprintf("network.%s.ssid=%s", secName, escapeUCI(scalarVal)),
			fmt.Sprintf("network.%s.addresses=%s", secName, strings.Join(quotedList, " ")),
		}, "\n")

		parsed := parseUCIShowSection(rawShow)
		if parsed["ssid"] != scalarVal {
			return false
		}
		gotList, ok := parsed["addresses"].([]string)
		if !ok || !reflect.DeepEqual(gotList, listVals) {
			return false
		}
		return true
	}

	if err := quick.Check(prop, &quick.Config{MaxCount: propHandlerTrials, Rand: rng}); err != nil {
		t.Fatalf("seed=%d parseUCIShowSection property failed: %v", seed, err)
	}
}

// Covers commits: 96352d8, 7a6f520, b7b0028, d4fe6bd, f1bdac7, 1515f6a, 438f1df
// (interface validation, CIDR normalization, path containment, WG policy & whitelist, 0600 key/conf perms).
func TestPropVPNIfaceCIDRHotplugAndWGWhitelist0600(t *testing.T) {
	rng, seed := newHandlerPropRand(t)

	// 1. validateIfaceName & safePathInDir
	propIfaceAndPath := func(seedOffset uint32) bool {
		r := rand.New(rand.NewSource(int64(seedOffset) ^ seed))
		baseDir := filepath.Clean("/tmp/prop-base-" + randAlphaNumStr(r, 4, 8))

		goodIface := "wg" + randAlphaNumStr(r, 1, 10)
		if len(goodIface) > 15 {
			goodIface = goodIface[:15]
		}
		if got, err := validateIfaceName(" " + goodIface + " "); err != nil || got != goodIface {
			return false
		}
		if p, err := safePathInDir(baseDir, goodIface+".conf"); err != nil || filepath.Dir(p) != baseDir {
			return false
		}

		badIfaces := []string{
			"", ".", "..", "a..b", "../etc/passwd", "wg0; id",
			"wg0\nid", "iface/" + randAlphaNumStr(r, 1, 4),
			"-p", "-a", "-wg0", "-" + randAlphaNumStr(r, 1, 8), " -x",
			"too_long_interface_" + randAlphaNumStr(r, 5, 10),
		}
		for _, bad := range badIfaces {
			if _, err := validateIfaceName(bad); err == nil {
				return false
			}
		}
		for _, badPath := range []string{"", ".", "..", "a/b", `a\b`} {
			if _, err := safePathInDir(baseDir, badPath); err == nil {
				return false
			}
		}
		return true
	}
	if err := quick.Check(propIfaceAndPath, &quick.Config{MaxCount: propHandlerTrials, Rand: rng}); err != nil {
		t.Fatalf("seed=%d validateIfaceName/safePathInDir property failed: %v", seed, err)
	}

	// 2. normalizeCIDR & parseRouteTargets
	propCIDR := func(seedOffset uint32) bool {
		r := rand.New(rand.NewSource(int64(seedOffset) ^ seed))
		ip := randIPv4Str(r)
		prefix := r.Intn(33)
		normIP, err := normalizeCIDR(ip)
		if err != nil || normIP != ip+"/32" {
			return false
		}
		rawCIDR := fmt.Sprintf("%s/%d", ip, prefix)
		normCIDR, err := normalizeCIDR(rawCIDR)
		if err != nil {
			return false
		}
		_, ipNet, _ := net.ParseCIDR(rawCIDR)
		if normCIDR != ipNet.String() {
			return false
		}

		// parseRouteTargets supports both []string and []map[string]interface{}
		rawStrings, _ := json.Marshal([]string{ip, rawCIDR})
		t1, err1 := parseRouteTargets(propValidRawJSON(t, []string{ip, rawCIDR}))
		_ = rawStrings
		t2, err2 := parseRouteTargets(propValidRawJSON(t, []map[string]string{
			{"destination": ip},
			{"dest": rawCIDR},
		}))
		if err1 != nil || err2 != nil || !reflect.DeepEqual(t1, t2) {
			return false
		}

		// Invalid CIDR fails
		if _, err := normalizeCIDR(ip + "; id"); err == nil {
			return false
		}
		return true
	}
	if err := quick.Check(propCIDR, &quick.Config{MaxCount: propHandlerTrials, Rand: rng}); err != nil {
		t.Fatalf("seed=%d normalizeCIDR/parseRouteTargets property failed: %v", seed, err)
	}

	// 3. validateWireguardPeerRoutingPolicy
	propPolicy := func(seedOffset uint32) bool {
		r := rand.New(rand.NewSource(int64(seedOffset) ^ seed))
		disabledVals := []interface{}{false, 0, float64(0), "0", "false", "off", "no", ""}
		enabledVals := []interface{}{true, 1, float64(1), "1", "true", "on", "yes"}

		disableRoute := r.Intn(2) == 0
		var routeVal interface{}
		if disableRoute {
			routeVal = disabledVals[r.Intn(len(disabledVals))]
		} else {
			routeVal = enabledVals[r.Intn(len(enabledVals))]
		}

		hostOnly := r.Intn(2) == 0
		var allowed interface{}
		if hostOnly {
			if r.Intn(2) == 0 {
				allowed = []interface{}{randIPv4Str(r) + "/32"}
			} else {
				allowed = fmt.Sprintf("2001:db8::%x/128", 1+r.Intn(999))
			}
		} else {
			if r.Intn(2) == 0 {
				allowed = []interface{}{"0.0.0.0/0"}
			} else {
				allowed = []interface{}{randIPv4Str(r) + "/32", "10.0.0.0/24"}
			}
		}

		peers := []map[string]interface{}{
			{"route_allowed_ips": routeVal, "allowed_ips": allowed},
		}
		err := validateWireguardPeerRoutingPolicy(peers)
		wantErr := disableRoute && hostOnly
		return (err != nil) == wantErr
	}
	if err := quick.Check(propPolicy, &quick.Config{MaxCount: propHandlerTrials, Rand: rng}); err != nil {
		t.Fatalf("seed=%d validateWireguardPeerRoutingPolicy property failed: %v", seed, err)
	}

	// 4. WG key whitelist, control-char rejection, 0600 file perms, & endpointHostToCIDRs
	oldWGDir := wireguardConfigDir
	wireguardConfigDir = t.TempDir()
	t.Cleanup(func() { wireguardConfigDir = oldWGDir })

	oldLookup := lookupDomainIPs
	t.Cleanup(func() { lookupDomainIPs = oldLookup })

	d := NewDispatcher(sysutil.NewUCI(), &propRunner{}, sysutil.NewWdctlxClient())
	d.distro = &sysutil.DistroInfo{ID: sysutil.DistroUbuntu}

	forbiddenKeys := []string{"PreUp", "PostUp", "PreDown", "PostDown", "SaveConfig", "pre_up", "post_up", "pre_down", "post_down", "save_config"}
	for trial := 0; trial < propHandlerTrials; trial++ {
		priv := "priv-" + randAlphaNumStr(rng, 10, 16)
		pub := "pub-" + randAlphaNumStr(rng, 10, 16)
		hookPayload := "touch /tmp/pwned-" + randAlphaNumStr(rng, 4, 8)
		fk1 := forbiddenKeys[rng.Intn(len(forbiddenKeys))]
		fk2 := forbiddenKeys[rng.Intn(len(forbiddenKeys))]

		// Reject newline/NUL injection
		badChar := []string{"\n", "\r", "\x00"}[rng.Intn(3)]
		badReq := propValidRawJSON(t, map[string]interface{}{
			"data": map[string]interface{}{
				"interface": map[string]interface{}{"PrivateKey": priv + badChar + "PostUp = id"},
				"peers":     []interface{}{},
			},
		})
		if _, err := d.handleSetWireguardVpnGeneric(badReq); err == nil {
			t.Fatalf("seed=%d trial=%d expected control char in WG field to fail", seed, trial)
		}

		// Valid payload with forbidden hook keys -> stripped + mode 0600
		goodReq := propValidRawJSON(t, map[string]interface{}{
			"data": map[string]interface{}{
				"interface": map[string]interface{}{
					"PrivateKey": priv,
					"Address":    "10.0.0.2/24",
					fk1:          hookPayload,
				},
				"peers": []map[string]interface{}{{
					"PublicKey":  pub,
					"AllowedIPs": []string{"0.0.0.0/0"},
					fk2:          hookPayload,
				}},
			},
		})
		if _, err := d.handleSetWireguardVpnGeneric(goodReq); err != nil {
			t.Fatalf("seed=%d trial=%d handleSetWireguardVpnGeneric failed: %v", seed, trial, err)
		}
		confPath := filepath.Join(wireguardConfigDir, "wg0.conf")
		info, err := os.Stat(confPath)
		if err != nil || info.Mode().Perm() != 0600 {
			t.Fatalf("seed=%d trial=%d expected wg0.conf mode 0600, err=%v perm=%v", seed, trial, err, info.Mode().Perm())
		}
		confBytes, _ := os.ReadFile(confPath)
		confStr := string(confBytes)
		if strings.Contains(confStr, hookPayload) || strings.Contains(confStr, fk1) || strings.Contains(confStr, fk2) {
			t.Fatalf("seed=%d trial=%d wg0.conf retained forbidden hook key/value:\n%s", seed, trial, confStr)
		}

		// endpointHostToCIDRs
		ip := randIPv4Str(rng)
		if got := endpointHostToCIDRs(ip); !reflect.DeepEqual(got, []string{ip + "/32"}) {
			t.Fatalf("seed=%d trial=%d endpointHostToCIDRs(%q) = %#v", seed, trial, ip, got)
		}
		lookupDomainIPs = func(domain string) ([]net.IP, error) {
			return []net.IP{net.ParseIP(ip), net.ParseIP(ip)}, nil
		}
		if got := endpointHostToCIDRs("vpn.example.com:51820"); !reflect.DeepEqual(got, []string{ip + "/32"}) {
			t.Fatalf("seed=%d trial=%d endpointHostToCIDRs host:port dedup failed: %#v", seed, trial, got)
		}
	}
}

// Covers commits: 96352d8, 6556d75, 0c5dcab (secret log redaction & AST security invariants).
func TestPropDispatcherSecretRedactionAndASTSecurity(t *testing.T) {
	rng, seed := newHandlerPropRand(t)

	sensitiveKeys := []string{
		"token", "auth_token", "access_token", "refresh_token",
		"password", "passwd", "http_password", "mqtt_password", "sae_password",
		"secret", "client_secret", "secret_key", "key", "api_key",
		"private_key", "privatekey", "preshared_key", "psk",
		"custom_token", "custom_key",
	}
	nonSensitiveKeys := []string{"public_key", "pubkey", "ssid", "interface", "device_id"}

	propRedact := func(seedOffset uint32) bool {
		r := rand.New(rand.NewSource(int64(seedOffset) ^ seed))
		sk1 := sensitiveKeys[r.Intn(len(sensitiveKeys))]
		sk2 := sensitiveKeys[r.Intn(len(sensitiveKeys))]
		pk := nonSensitiveKeys[r.Intn(len(nonSensitiveKeys))]

		secVal1 := "SEC1-" + randAlphaNumStr(r, 12, 20)
		secVal2 := "SEC2-" + randAlphaNumStr(r, 12, 20)
		pubVal := "PUB-" + randAlphaNumStr(r, 8, 12)

		payload := map[string]interface{}{
			"data": map[string]interface{}{
				sk1: secVal1,
				pk:  pubVal,
				"peers": []interface{}{
					map[string]interface{}{sk2: secVal2, "public_key": pubVal},
				},
			},
		}
		redacted := redactSensitiveJSON(propValidRawJSON(t, payload))
		if strings.Contains(redacted, secVal1) || strings.Contains(redacted, secVal2) {
			return false
		}
		if !strings.Contains(redacted, "[REDACTED]") || !strings.Contains(redacted, pubVal) {
			return false
		}

		// Non-JSON payload never panics or echoes raw bytes
		nonJSON := []byte("{bad-" + secVal1)
		outNonJSON := redactSensitiveJSON(nonJSON)
		return strings.HasPrefix(outNonJSON, "<non-json ") && !strings.Contains(outNonJSON, secVal1)
	}
	if err := quick.Check(propRedact, &quick.Config{MaxCount: propHandlerTrials, Rand: rng}); err != nil {
		t.Fatalf("seed=%d redactSensitiveJSON property failed: %v", seed, err)
	}

	// Verify prop_fixes_test.go itself has zero AST violations!
	if violations := auditHandlerASTFile("prop_fixes_test.go", nil); len(violations) > 0 {
		t.Fatalf("prop_fixes_test.go tripped security AST checks: %v", violations)
	}

	// Property test on auditHandlerASTFile over generated Go source snippets
	propAST := func(seedOffset uint32) bool {
		r := rand.New(rand.NewSource(int64(seedOffset) ^ seed))
		fnName := "handleProp" + randAlphaNumStr(r, 4, 8)
		kind := r.Intn(4)
		switch kind {
		case 0: // Run outside handleShell must be flagged
			src := fmt.Sprintf(`package handler; func (d *Dispatcher) %s() { _, _ = d.exec.Run("id", 0) }`, fnName)
			return len(auditHandlerASTFile("lan.go", src)) > 0
		case 1: // Unguarded json.RawMessage must be flagged
			src := fmt.Sprintf(`package handler; import "encoding/json"; func %s(s string) any { return json.RawMessage(s) }`, fnName)
			return len(auditHandlerASTFile("bpf_auth.go", src)) > 0
		case 2: // Guarded json.RawMessage inside if json.Valid(...) must be allowed
			src := fmt.Sprintf(`package handler; import "encoding/json"; func %s(b []byte) any { if json.Valid(b) { return json.RawMessage(b) }; return nil }`, fnName)
			return len(auditHandlerASTFile("bpf_auth.go", src)) == 0
		default: // Permissive mode on os.WriteFile must be flagged; 0600 must pass
			perm := []string{"0644", "0755", "0666", "0620"}[r.Intn(4)]
			badSrc := fmt.Sprintf(`package handler; import "os"; func %s(p string, b []byte) error { return os.WriteFile(p, b, %s) }`, fnName, perm)
			goodSrc := fmt.Sprintf(`package handler; import "os"; func %s(p string, b []byte) error { return os.WriteFile(p, b, 0600) }`, fnName)
			return len(auditHandlerASTFile("wifi_vpn.go", badSrc)) > 0 && len(auditHandlerASTFile("wifi_vpn.go", goodSrc)) == 0
		}
	}
	if err := quick.Check(propAST, &quick.Config{MaxCount: propHandlerTrials, Rand: rng}); err != nil {
		t.Fatalf("seed=%d auditHandlerASTFile property failed: %v", seed, err)
	}
}

// Covers commits: 96352d8, a8407db, 3bd7f83, 688f109, 12f79a2, b62881d, f9fe9bb
// (LAN IPv4 unicast validation, netmask/prefix round-trip, web diagnose SSRF host/path, DNS summary/skipped).
func TestPropLanUnicastIPv4NetmaskAndWebDiagHost(t *testing.T) {
	rng, seed := newHandlerPropRand(t)

	// 1. Netmask round-trip & validateLanUnicastIPv4
	propLan := func(seedOffset uint32) bool {
		r := rand.New(rand.NewSource(int64(seedOffset) ^ seed))

		p := r.Intn(33)
		nm := prefixLenToNetmask(p)
		gotP, err := netmaskToPrefixLen(nm)
		if err != nil || gotP != p {
			return false
		}

		// Generate random IPv4 and prefix in [-2..34]
		ipBytes := [4]byte{byte(r.Intn(256)), byte(r.Intn(256)), byte(r.Intn(256)), byte(r.Intn(256))}
		// Bias some trials toward special/private/RFC1122 0.0.0.0/8 ranges
		switch r.Intn(7) {
		case 0:
			ipBytes = [4]byte{192, 168, byte(r.Intn(256)), byte(r.Intn(256))}
		case 1:
			ipBytes = [4]byte{10, byte(r.Intn(256)), byte(r.Intn(256)), byte(r.Intn(256))}
		case 2:
			ipBytes = [4]byte{127, 0, 0, byte(1 + r.Intn(10))}
		case 3:
			ipBytes = [4]byte{169, 254, byte(r.Intn(256)), byte(r.Intn(256))}
		case 4:
			ipBytes = [4]byte{byte(224 + r.Intn(32)), byte(r.Intn(256)), byte(r.Intn(256)), byte(r.Intn(256))}
		case 5:
			ipBytes = [4]byte{0, byte(r.Intn(256)), byte(r.Intn(256)), byte(1 + r.Intn(254))}
		}
		prefix := r.Intn(37) - 2 // -2..34
		ipStr := fmt.Sprintf("%d.%d.%d.%d", ipBytes[0], ipBytes[1], ipBytes[2], ipBytes[3])

		ip4 := net.IPv4(ipBytes[0], ipBytes[1], ipBytes[2], ipBytes[3]).To4()
		ipUint := binary.BigEndian.Uint32(ip4)
		wantValid := prefix >= 1 && prefix <= 30 &&
			!ip4.IsUnspecified() && ip4[0] != 0 && !ip4.IsLoopback() &&
			!ip4.IsMulticast() && !ip4.IsLinkLocalMulticast() &&
			!ip4.IsLinkLocalUnicast() && !ip4.Equal(net.IPv4bcast) && ip4[0] < 240
		if wantValid {
			hostMask := uint32(0xffffffff) >> uint(prefix)
			hostBits := ipUint & hostMask
			if hostBits == 0 || hostBits == hostMask {
				wantValid = false
			}
		}

		gotIP, err := validateLanUnicastIPv4(ipStr, prefix)
		if wantValid {
			return err == nil && gotIP == ip4.String()
		}
		return err != nil
	}
	if err := quick.Check(propLan, &quick.Config{MaxCount: propHandlerTrials, Rand: rng}); err != nil {
		t.Fatalf("seed=%d validateLanUnicastIPv4 property failed: %v", seed, err)
	}

	// 2. validateWebDiagnoseHost & validateWebDiagnosePath
	propWeb := func(seedOffset uint32) bool {
		r := rand.New(rand.NewSource(int64(seedOffset) ^ seed))
		switch r.Intn(5) {
		case 0: // valid domain
			h := randAlphaNumStr(r, 2, 8) + "." + randAlphaNumStr(r, 2, 5)
			got, err := validateWebDiagnoseHost(h)
			return err == nil && got == h
		case 1: // bracketed/unbracketed IPv6
			ip6 := fmt.Sprintf("2001:db8::%x", 1+r.Intn(0xfff))
			g1, e1 := validateWebDiagnoseHost(ip6)
			g2, e2 := validateWebDiagnoseHost("[" + ip6 + "]")
			return e1 == nil && e2 == nil && g1 == ip6 && g2 == ip6
		case 2: // SSRF/control chars must fail
			badSep := []string{"@", "/", `\`, "?", "#", "%", " ", "\n", "\r"}[r.Intn(9)]
			_, err := validateWebDiagnoseHost("127.0.0.1" + badSep + "evil.com")
			return err != nil
		case 3: // underscore label must fail
			_, err := validateWebDiagnoseHost("bad_" + randAlphaNumStr(r, 2, 6) + ".com")
			return err != nil
		default: // path normalization & control char rejection
			p := randAlphaNumStr(r, 2, 10)
			got, err := validateWebDiagnosePath(p)
			if err != nil || got != "/"+p {
				return false
			}
			if _, err := validateWebDiagnosePath("/" + p + "\nx"); err == nil {
				return false
			}
			return true
		}
	}
	if err := quick.Check(propWeb, &quick.Config{MaxCount: propHandlerTrials, Rand: rng}); err != nil {
		t.Fatalf("seed=%d validateWebDiagnoseHost/Path property failed: %v", seed, err)
	}

	// 3. DNS probe count, latency summary ordering, and skipped diagnosis
	propDiag := func(seedOffset uint32) bool {
		r := rand.New(rand.NewSource(int64(seedOffset) ^ seed))
		domCount := 1 + r.Intn(60)
		reqProbes := r.Intn(80) - 10
		gotCount := normalizeDNSProbeCount(reqProbes, domCount)
		if gotCount < 1 || gotCount > 50 {
			return false
		}
		if reqProbes <= 0 {
			want := domCount
			if want < 5 {
				want = 5
			}
			if want > 50 {
				want = 50
			}
			if gotCount != want {
				return false
			}
		}

		// Latency summary invariants
		total := 1 + r.Intn(20)
		succ := r.Intn(total + 1)
		lats := make([]int64, succ)
		for i := range lats {
			lats[i] = int64(r.Intn(1000))
		}
		sum := buildLatencySummary(total, lats)
		if sum.Count != total || sum.Success != succ || sum.Failure != total-succ {
			return false
		}
		if succ > 0 {
			sorted := append([]int64(nil), lats...)
			sort.Slice(sorted, func(i, j int) bool { return sorted[i] < sorted[j] })
			if sum.MinLatencyMS != sorted[0] || sum.MaxLatencyMS != sorted[len(sorted)-1] {
				return false
			}
			if !(sum.MinLatencyMS <= sum.P50LatencyMS && sum.P50LatencyMS <= sum.P95LatencyMS && sum.P95LatencyMS <= sum.MaxLatencyMS) {
				return false
			}
			if !(sum.MinLatencyMS <= sum.AvgLatencyMS && sum.AvgLatencyMS <= sum.MaxLatencyMS) {
				return false
			}
			if sum.P95LatencyUS != sum.P95LatencyMS*1000 {
				return false
			}
		}

		// Count==0 diagnosis MUST be "skipped"
		skipped := buildDNSDiagnosis(latencySummary{Count: 0}, nil)
		return skipped["level"] == "skipped"
	}
	if err := quick.Check(propDiag, &quick.Config{MaxCount: propHandlerTrials, Rand: rng}); err != nil {
		t.Fatalf("seed=%d DNS/latency summary property failed: %v", seed, err)
	}
}

// Covers commits: e7be342, 66d1004, e343f30, 5e55ff3, 8716499, 7103251, accbc49, c98fd78, 96352d8
// (local portal sanitization, xfrpc name/port validation, wdctlx response classification).
func TestPropLocalPortalXfrpcAndWdctlxInvariants(t *testing.T) {
	rng, seed := newHandlerPropRand(t)

	prop := func(seedOffset uint32) bool {
		r := rand.New(rand.NewSource(int64(seedOffset) ^ seed))

		// 1. Local portal path sanitization
		cleanPage := randAlphaNumStr(r, 3, 10) + ".html"
		got, err := sanitizeLocalPortalPage("///" + cleanPage)
		if err != nil || got != cleanPage {
			return false
		}
		for _, badPortal := range []string{"../x", "http://evil", `a\b`, "a b", "a\nb", "/"} {
			if _, err := sanitizeLocalPortalPage(badPortal); err == nil {
				return false
			}
		}

		// 2. xfrpc service name & port validation
		goodSvc := "svc_" + randAlphaNumStr(r, 2, 10)
		if err := validateXfrpcServiceName(goodSvc); err != nil {
			return false
		}
		for _, badSvc := range []string{"", "common", "Common", "COMMON", "svc-1", "svc;id", "svc.1", "svc 1"} {
			if err := validateXfrpcServiceName(badSvc); err == nil {
				return false
			}
		}
		port := 1 + r.Intn(65535)
		if ps, err := validatePortString(fmt.Sprintf(" %d ", port), "port"); err != nil || ps != strconv.Itoa(port) {
			return false
		}
		for _, badPort := range []string{"0", "-1", "65536", "abc", ""} {
			if _, err := validatePortString(badPort, "port"); err == nil {
				return false
			}
		}

		// 3. wdctlx success classification
		if !isWdctlxSuccessResponse(" Yes \n") || !isWdctlxSuccessResponse("OK\r\n") {
			return false
		}
		noise := randAlphaNumStr(r, 1, 10)
		if noise != "Yes" && noise != "OK" && isWdctlxSuccessResponse(noise) {
			return false
		}
		return true
	}

	if err := quick.Check(prop, &quick.Config{MaxCount: propHandlerTrials, Rand: rng}); err != nil {
		t.Fatalf("seed=%d portal/xfrpc/wdctlx property failed: %v", seed, err)
	}
}

// Covers Z3 [23]: sys.go handleSetAuthServer / handleSetMqttServer / handleSetWebsocketServer
// validate port (1..65535 when non-empty) and reject ASCII control chars (< 0x20, 0x7f).
func TestPropSysServerHandlersPortAndControlCharValidation(t *testing.T) {
	rng, seed := newHandlerPropRand(t)
	d := NewDispatcher(sysutil.NewUCI(), &propRunner{}, sysutil.NewWdctlxClient())

	isValidationErr := func(err error) bool {
		if err == nil {
			return false
		}
		msg := err.Error()
		return !strings.Contains(msg, "no selected_auth_server") &&
			!strings.Contains(msg, "no selected_long_conn")
	}

	prop := func(seedOffset uint32) bool {
		r := rand.New(rand.NewSource(int64(seedOffset) ^ seed))

		goodHost := randAlphaNumStr(r, 3, 12) + ".example.com"
		goodPort := strconv.Itoa(1 + r.Intn(65535))
		goodPath := "/" + randAlphaNumStr(r, 2, 10)
		goodUser := "user_" + randAlphaNumStr(r, 2, 8)
		goodPass := "pass_" + randAlphaNumStr(r, 4, 12)

		// Valid helpers accept clean inputs
		if h, err := validateOptionalServerHostname(" " + goodHost + " "); err != nil || h != goodHost {
			return false
		}
		if p, err := validateOptionalServerPort(" " + goodPort + " "); err != nil || p != goodPort {
			return false
		}
		if p, err := validateOptionalServerPort(""); err != nil || p != "" {
			return false
		}
		if err := validateNoASCIIControlChars(goodPath, "path"); err != nil {
			return false
		}

		// Pick a random ASCII control char (< 0x20 or 0x7f)
		var ctlByte byte
		if r.Intn(8) == 0 {
			ctlByte = 0x7f
		} else {
			ctlByte = byte(r.Intn(0x20))
		}
		ctlStr := string([]byte{ctlByte})

		// Pick an invalid port string
		badPorts := []string{
			"0",
			"-1",
			"65536",
			strconv.Itoa(65537 + r.Intn(500000)),
			"abc",
			"   ",
			goodPort + ctlStr,
			ctlStr + goodPort,
		}
		badPort := badPorts[r.Intn(len(badPorts))]

		// 1. handleSetAuthServer rejects bad port and control chars in hostname/path
		if _, err := d.handleSetAuthServer(propValidRawJSON(t, map[string]interface{}{
			"data": map[string]string{"hostname": goodHost, "port": badPort, "path": goodPath},
		})); !isValidationErr(err) {
			return false
		}
		if _, err := d.handleSetAuthServer(propValidRawJSON(t, map[string]interface{}{
			"data": map[string]string{"hostname": goodHost + ctlStr + "x", "port": goodPort, "path": goodPath},
		})); !isValidationErr(err) {
			return false
		}
		if _, err := d.handleSetAuthServer(propValidRawJSON(t, map[string]interface{}{
			"data": map[string]string{"hostname": goodHost, "port": goodPort, "path": goodPath + ctlStr},
		})); !isValidationErr(err) {
			return false
		}
		if _, err := d.handleSetAuthServer(propValidRawJSON(t, map[string]interface{}{
			"data": map[string]string{"hostname": goodHost + " extra", "port": goodPort},
		})); !isValidationErr(err) {
			return false
		}

		// 2. handleSetMqttServer rejects bad port and control chars in hostname/username/password
		if _, err := d.handleSetMqttServer(propValidRawJSON(t, map[string]interface{}{
			"data": map[string]interface{}{"hostname": goodHost, "port": badPort, "username": goodUser, "password": goodPass},
		})); !isValidationErr(err) {
			return false
		}
		if _, err := d.handleSetMqttServer(propValidRawJSON(t, map[string]interface{}{
			"data": map[string]interface{}{"hostname": goodHost + ctlStr, "port": goodPort},
		})); !isValidationErr(err) {
			return false
		}
		if _, err := d.handleSetMqttServer(propValidRawJSON(t, map[string]interface{}{
			"data": map[string]interface{}{"hostname": goodHost, "port": goodPort, "username": goodUser + ctlStr},
		})); !isValidationErr(err) {
			return false
		}
		if _, err := d.handleSetMqttServer(propValidRawJSON(t, map[string]interface{}{
			"data": map[string]interface{}{"hostname": goodHost, "port": goodPort, "password": goodPass + ctlStr},
		})); !isValidationErr(err) {
			return false
		}

		// 3. handleSetWebsocketServer rejects bad port and control chars in hostname/path
		if _, err := d.handleSetWebsocketServer(propValidRawJSON(t, map[string]interface{}{
			"data": map[string]interface{}{"hostname": goodHost, "port": badPort, "path": goodPath},
		})); !isValidationErr(err) {
			return false
		}
		if _, err := d.handleSetWebsocketServer(propValidRawJSON(t, map[string]interface{}{
			"data": map[string]interface{}{"hostname": goodHost + ctlStr, "port": goodPort, "path": goodPath},
		})); !isValidationErr(err) {
			return false
		}
		if _, err := d.handleSetWebsocketServer(propValidRawJSON(t, map[string]interface{}{
			"data": map[string]interface{}{"hostname": goodHost, "port": goodPort, "path": goodPath + ctlStr},
		})); !isValidationErr(err) {
			return false
		}

		// Valid payloads pass validation (reaching UCI section check when no UCI is seeded)
		if _, err := d.handleSetAuthServer(propValidRawJSON(t, map[string]interface{}{
			"data": map[string]string{"hostname": goodHost, "port": goodPort, "path": goodPath},
		})); err == nil || isValidationErr(err) {
			return false
		}
		if _, err := d.handleSetMqttServer(propValidRawJSON(t, map[string]interface{}{
			"data": map[string]interface{}{"hostname": goodHost, "port": goodPort, "username": goodUser, "password": goodPass},
		})); err == nil || isValidationErr(err) {
			return false
		}
		if _, err := d.handleSetWebsocketServer(propValidRawJSON(t, map[string]interface{}{
			"data": map[string]interface{}{"hostname": goodHost, "port": goodPort, "path": goodPath},
		})); err == nil || isValidationErr(err) {
			return false
		}
		return true
	}

	if err := quick.Check(prop, &quick.Config{MaxCount: propHandlerTrials, Rand: rng}); err != nil {
		t.Fatalf("seed=%d sys server handler validation property failed: %v", seed, err)
	}
}
