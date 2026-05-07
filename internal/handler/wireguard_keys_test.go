package handler

import (
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/liudf0716/clawwrt/internal/sysutil"
)

type wireguardKeyRecordingRunner struct {
	commands []string
	files    map[string]string
	pubKey   string
}

func (r *wireguardKeyRecordingRunner) Run(command string, timeout time.Duration) (string, error) {
	r.commands = append(r.commands, command)
	if r.files == nil {
		r.files = make(map[string]string)
	}

	switch {
	case command == "mkdir -p /etc/wireguard":
		return "", nil
	case strings.Contains(command, "cat /etc/wireguard/wg0_private.key"):
		if value, ok := r.files["/etc/wireguard/wg0_private.key"]; ok {
			return value + "\n", nil
		}
		return "", errors.New("missing private key file")
	case strings.Contains(command, "cat /etc/wireguard/wg0_public.key"):
		if value, ok := r.files["/etc/wireguard/wg0_public.key"]; ok {
			return value + "\n", nil
		}
		return "", errors.New("missing public key file")
	case command == "wg genkey":
		return "generated-private-key\n", nil
	case strings.Contains(command, "| wg pubkey"):
		return r.pubKey + "\n", nil
	case strings.Contains(command, " > /etc/wireguard/wg0_private.key"):
		privateKey := extractQuotedValue(command, "printf '%s\n' '", "' > /etc/wireguard/wg0_private.key")
		if privateKey != "" {
			r.files["/etc/wireguard/wg0_private.key"] = privateKey
		}
		return "", nil
	case strings.Contains(command, " > /etc/wireguard/wg0_public.key"):
		publicKey := extractQuotedValue(command, "printf '%s\n' '", "' > /etc/wireguard/wg0_public.key")
		if publicKey != "" {
			r.files["/etc/wireguard/wg0_public.key"] = publicKey
		}
		return "", nil
	default:
		return "", nil
	}
}

func extractQuotedValue(command, prefix, suffix string) string {
	start := strings.Index(command, prefix)
	if start < 0 {
		return ""
	}
	start += len(prefix)
	end := strings.LastIndex(command, suffix)
	if end <= start {
		return ""
	}
	return command[start:end]
}

func TestHandleGenerateWireguardKeysOpenWrtReusesExistingFiles(t *testing.T) {
	runner := &wireguardKeyRecordingRunner{
		files: map[string]string{
			"/etc/wireguard/wg0_private.key": "existing-private-key",
			"/etc/wireguard/wg0_public.key":  "existing-public-key",
		},
	}
	d := &Dispatcher{exec: runner, distro: &sysutil.DistroInfo{ID: sysutil.DistroOpenWrt}}

	response, err := d.handleGenerateWireguardKeysOpenWrt()
	if err != nil {
		t.Fatalf("handleGenerateWireguardKeysOpenWrt returned error: %v", err)
	}

	result, ok := response.(map[string]string)
	if !ok {
		t.Fatalf("unexpected response type %T", response)
	}
	if got := result["public_key"]; got != "existing-public-key" {
		t.Fatalf("unexpected public key %q", got)
	}

	expectedCommands := []string{
		"mkdir -p /etc/wireguard",
		"cat /etc/wireguard/wg0_private.key 2>/dev/null",
		"cat /etc/wireguard/wg0_public.key 2>/dev/null",
	}
	if !reflect.DeepEqual(runner.commands, expectedCommands) {
		t.Fatalf("unexpected commands: got %#v want %#v", runner.commands, expectedCommands)
	}
}

func TestHandleGenerateWireguardKeysOpenWrtCreatesAndStoresFiles(t *testing.T) {
	runner := &wireguardKeyRecordingRunner{pubKey: "generated-public-key"}
	d := &Dispatcher{exec: runner, distro: &sysutil.DistroInfo{ID: sysutil.DistroOpenWrt}}

	response, err := d.handleGenerateWireguardKeysOpenWrt()
	if err != nil {
		t.Fatalf("handleGenerateWireguardKeysOpenWrt returned error: %v", err)
	}

	result, ok := response.(map[string]string)
	if !ok {
		t.Fatalf("unexpected response type %T", response)
	}
	if got := result["public_key"]; got != "generated-public-key" {
		t.Fatalf("unexpected public key %q", got)
	}

	expectedCommands := []string{
		"mkdir -p /etc/wireguard",
		"cat /etc/wireguard/wg0_private.key 2>/dev/null",
		"cat /etc/wireguard/wg0_public.key 2>/dev/null",
		"wg genkey",
		"printf '%s' 'generated-private-key' | wg pubkey",
		"printf '%s\n' 'generated-private-key' > /etc/wireguard/wg0_private.key",
		"printf '%s\n' 'generated-public-key' > /etc/wireguard/wg0_public.key",
	}
	if !reflect.DeepEqual(runner.commands, expectedCommands) {
		t.Fatalf("unexpected commands: got %#v want %#v", runner.commands, expectedCommands)
	}

	if got := runner.files["/etc/wireguard/wg0_private.key"]; got != "generated-private-key" {
		t.Fatalf("unexpected private key file contents %q", got)
	}
	if got := runner.files["/etc/wireguard/wg0_public.key"]; got != "generated-public-key" {
		t.Fatalf("unexpected public key file contents %q", got)
	}
}
