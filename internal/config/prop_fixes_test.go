package config

import (
	"flag"
	"fmt"
	"io"
	"math/rand"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/quick"
)

const propConfigTrials = 250

func newConfigPropRand(t *testing.T) (*rand.Rand, int64) {
	t.Helper()
	const seed = int64(2026120601)
	t.Logf("property seed=%d trials=%d", seed, propConfigTrials)
	return rand.New(rand.NewSource(seed)), seed
}

func genAlphaNum(r *rand.Rand, minLen, maxLen int) string {
	const chars = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-"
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

func genWhitespace(r *rand.Rand, maxLen int) string {
	const ws = " \t\n\r"
	n := r.Intn(maxLen + 1)
	b := make([]byte, n)
	for i := range b {
		b[i] = ws[r.Intn(len(ws))]
	}
	return string(b)
}

// Covers commits: cb65d47 (UseSSL defaults to true), 96352d8 (unconditional Config.Validate).
func TestPropConfigUseSSLDefaultAndValidation(t *testing.T) {
	rng, seed := newConfigPropRand(t)

	// Universal invariant: New() defaults to UseSSL=true, TLSSkipVerify=false, valid config.
	for i := 0; i < propConfigTrials; i++ {
		cfg := New()
		if !cfg.UseSSL {
			t.Fatalf("seed=%d trial=%d: expected New().UseSSL == true", seed, i)
		}
		if cfg.TLSSkipVerify {
			t.Fatalf("seed=%d trial=%d: expected New().TLSSkipVerify == false", seed, i)
		}
		if err := cfg.Validate(); err != nil {
			t.Fatalf("seed=%d trial=%d: expected New().Validate() == nil, got %v", seed, i, err)
		}
	}

	caDir := t.TempDir()
	existingCA := filepath.Join(caDir, "ca.pem")
	if err := os.WriteFile(existingCA, []byte("dummy-ca"), 0600); err != nil {
		t.Fatalf("write dummy CA: %v", err)
	}
	missingCA := filepath.Join(caDir, "missing.pem")

	type valInput struct {
		addr      string
		port      int
		hb        int
		useSSL    bool
		caMode    int // 0=empty, 1=exists, 2=missing
		skipTLS   bool
		serverSNI string
	}

	prop := func(seedOffset uint32) bool {
		r := rand.New(rand.NewSource(int64(seedOffset) ^ seed))
		in := valInput{
			port:    r.Intn(80000) - 5000,
			hb:      r.Intn(300) - 50,
			useSSL:  r.Intn(2) == 0,
			caMode:  r.Intn(3),
			skipTLS: r.Intn(2) == 0,
		}
		switch r.Intn(4) {
		case 0:
			in.addr = ""
		case 1:
			in.addr = genWhitespace(r, 6)
		default:
			in.addr = genAlphaNum(r, 1, 20) + ".example.com"
		}

		cfg := New()
		cfg.ServerAddr = in.addr
		cfg.ServerPort = in.port
		cfg.HeartbeatInterval = in.hb
		cfg.UseSSL = in.useSSL
		cfg.TLSSkipVerify = in.skipTLS
		cfg.TLSServerName = in.serverSNI
		switch in.caMode {
		case 1:
			cfg.TLSCAFile = existingCA
		case 2:
			cfg.TLSCAFile = missingCA
		default:
			cfg.TLSCAFile = ""
		}

		wantErr := strings.TrimSpace(in.addr) == "" ||
			in.port < 1 || in.port > 65535 ||
			in.hb <= 0 ||
			(in.useSSL && in.caMode == 2)

		err := cfg.Validate()
		return (err != nil) == wantErr
	}

	if err := quick.Check(prop, &quick.Config{MaxCount: propConfigTrials, Rand: rng}); err != nil {
		t.Fatalf("seed=%d Config.Validate property failed: %v", seed, err)
	}
}

// Covers commits: 96352d8 (CLAWWRT_TOKEN env, -t deprecation warning without leaking token),
// 0a913a9 (TLS flag parsing), e812642 (version flags).
func TestPropConfigFlagParsingEnvAndTokenRedaction(t *testing.T) {
	rng, seed := newConfigPropRand(t)

	prop := func(seedOffset uint32) bool {
		r := rand.New(rand.NewSource(int64(seedOffset) ^ seed))
		addr := "host-" + genAlphaNum(r, 2, 10) + ".local"
		port := 1 + r.Intn(65535)
		wsPath := "/" + genAlphaNum(r, 1, 12)
		useSSL := r.Intn(2) == 0
		tlsSkip := r.Intn(2) == 0
		tlsCA := " " + genAlphaNum(r, 1, 10) + ".crt "
		tlsSNI := " " + genAlphaNum(r, 1, 10) + ".sni "
		proto := []string{"WebSocket", "MQTT", "websocket"}[r.Intn(3)]
		envTok := "envtok-" + genAlphaNum(r, 8, 20)
		cliTok := "clitok-" + genAlphaNum(r, 12, 24)
		useCLIToken := r.Intn(2) == 0
		useVersion := r.Intn(3)
		hb := 1 + r.Intn(600)

		t.Setenv("CLAWWRT_TOKEN", "  "+envTok+"  ")
		cfg := New()
		cfg.loadFromEnv()
		if cfg.Token != envTok {
			t.Logf("env token mismatch: got %q want %q", cfg.Token, envTok)
			return false
		}

		args := []string{
			fmt.Sprintf("-a=%s", addr),
			fmt.Sprintf("-p=%d", port),
			fmt.Sprintf("-path=%s", wsPath),
			fmt.Sprintf("-ssl=%t", useSSL),
			fmt.Sprintf("-tls-skip-verify=%t", tlsSkip),
			fmt.Sprintf("-tls-ca-file=%s", tlsCA),
			fmt.Sprintf("-tls-server-name=%s", tlsSNI),
			fmt.Sprintf("-protocol=%s", proto),
			fmt.Sprintf("-hb=%d", hb),
		}
		if useCLIToken {
			args = append(args, fmt.Sprintf("-t=%s", cliTok))
		}
		if useVersion == 1 {
			args = append(args, "-v")
		} else if useVersion == 2 {
			args = append(args, "-version")
		}

		origStderr := os.Stderr
		pr, pw, err := os.Pipe()
		if err != nil {
			return false
		}
		os.Stderr = pw

		fs := flag.NewFlagSet("prop-test", flag.ContinueOnError)
		fs.SetOutput(io.Discard)
		parseErr := cfg.parseFlags(fs, args)

		_ = pw.Close()
		os.Stderr = origStderr
		warnBytes, _ := io.ReadAll(pr)
		_ = pr.Close()
		warning := string(warnBytes)

		if parseErr != nil {
			t.Logf("parseFlags failed: %v", parseErr)
			return false
		}
		if cfg.ServerAddr != addr || cfg.ServerPort != port || cfg.WSPath != wsPath {
			return false
		}
		if cfg.UseSSL != useSSL || cfg.TLSSkipVerify != tlsSkip {
			return false
		}
		if cfg.TLSCAFile != strings.TrimSpace(tlsCA) || cfg.TLSServerName != strings.TrimSpace(tlsSNI) {
			return false
		}
		if cfg.Protocol != strings.ToLower(proto) || cfg.HeartbeatInterval != hb {
			return false
		}
		if cfg.ShowVersion != (useVersion != 0) {
			return false
		}
		if useCLIToken {
			if cfg.Token != cliTok {
				return false
			}
			if !strings.Contains(warning, "deprecated") {
				return false
			}
			if strings.Contains(warning, cliTok) {
				return false
			}
		} else {
			if cfg.Token != envTok {
				return false
			}
			if warning != "" {
				return false
			}
		}
		return true
	}

	if err := quick.Check(prop, &quick.Config{MaxCount: propConfigTrials, Rand: rng}); err != nil {
		t.Fatalf("seed=%d parseFlags/env property failed: %v", seed, err)
	}
}

// Covers commit 96352d8: case-insensitive UCI boolean parsing (1/on/true),
// env precedence over UCI, and flag precedence over env.
func TestPropConfigUCILoadPrecedenceAndBoolParsing(t *testing.T) {
	rng, seed := newConfigPropRand(t)

	binDir := t.TempDir()
	stateFile := filepath.Join(binDir, "uci_vals.env")
	uciMock := filepath.Join(binDir, "uci")
	script := `#!/bin/sh
if [ "$1" = "-q" ] && [ "$2" = "get" ]; then
  key="${3#clawwrt.main.}"
  if [ -f "` + stateFile + `" ]; then
    while IFS='=' read -r k v; do
      if [ "$k" = "$key" ]; then
        printf '%s\n' "$v"
        exit 0
      fi
    done < "` + stateFile + `"
  fi
  exit 0
fi
exit 1
`
	if err := os.WriteFile(uciMock, []byte(script), 0755); err != nil {
		t.Fatalf("write mock uci: %v", err)
	}
	t.Setenv("PATH", binDir+":"+os.Getenv("PATH"))

	truthyVariants := []string{"1", "on", "ON", "On", "true", "TRUE", "True"}
	falsyVariants := []string{"0", "off", "OFF", "false", "FALSE", "no", "invalid"}

	prop := func(seedOffset uint32) bool {
		r := rand.New(rand.NewSource(int64(seedOffset) ^ seed))
		wantSSL := r.Intn(2) == 1
		wantSkip := r.Intn(2) == 1
		var sslStr, skipStr string
		if wantSSL {
			sslStr = truthyVariants[r.Intn(len(truthyVariants))]
		} else {
			sslStr = falsyVariants[r.Intn(len(falsyVariants))]
		}
		if wantSkip {
			skipStr = truthyVariants[r.Intn(len(truthyVariants))]
		} else {
			skipStr = falsyVariants[r.Intn(len(falsyVariants))]
		}

		uciAddr := "uci-" + genAlphaNum(r, 3, 8) + ".lan"
		uciPort := 1000 + r.Intn(50000)
		uciProto := []string{"WebSocket", "MQTT"}[r.Intn(2)]
		uciTok := "ucitok-" + genAlphaNum(r, 6, 12)
		uciDev := "dev-" + genAlphaNum(r, 4, 10)
		uciHB := 10 + r.Intn(120)

		content := fmt.Sprintf(
			"server_addr=%s\nserver_port=%d\nuse_ssl=%s\ntls_skip_verify=%s\nprotocol=%s\ntoken=%s\ndevice_id=%s\nheartbeat_interval=%d\n",
			uciAddr, uciPort, sslStr, skipStr, uciProto, uciTok, uciDev, uciHB,
		)
		if err := os.WriteFile(stateFile, []byte(content), 0600); err != nil {
			return false
		}

		cfg := New()
		cfg.loadFromUCI()
		if cfg.ServerAddr != uciAddr || cfg.ServerPort != uciPort ||
			cfg.UseSSL != wantSSL || cfg.TLSSkipVerify != wantSkip ||
			cfg.Protocol != strings.ToLower(uciProto) || cfg.Token != uciTok ||
			cfg.DeviceID != uciDev || cfg.HeartbeatInterval != uciHB {
			return false
		}

		// Env overrides UCI token when non-empty, leaves UCI token when whitespace.
		useEnv := r.Intn(2) == 1
		if useEnv {
			envTok := "env-" + genAlphaNum(r, 6, 12)
			t.Setenv("CLAWWRT_TOKEN", envTok)
			cfg.loadFromEnv()
			if cfg.Token != envTok {
				return false
			}
		} else {
			t.Setenv("CLAWWRT_TOKEN", genWhitespace(r, 4))
			cfg.loadFromEnv()
			if cfg.Token != uciTok {
				return false
			}
		}
		return cfg.Validate() == nil
	}

	if err := quick.Check(prop, &quick.Config{MaxCount: propConfigTrials, Rand: rng}); err != nil {
		t.Fatalf("seed=%d UCI load/bool property failed: %v", seed, err)
	}
}
