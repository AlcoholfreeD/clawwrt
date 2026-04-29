package handler

import (
	"encoding/json"
	"reflect"
	"testing"

	"github.com/liudf0716/clawwrt/internal/sysutil"
)

func TestDispatcherRegistersResetWireguardRoute(t *testing.T) {
	d := NewDispatcher(sysutil.NewUCI(), &recordingRunner{}, sysutil.NewWdctlxClient())

	if d.routes["reset_wireguard_vpn"] == nil {
		t.Fatalf("reset_wireguard_vpn route was not registered")
	}
}

func TestResetWireguardVpnGenericRunsExpectedCommands(t *testing.T) {
	runner := &recordingRunner{}
	d := NewDispatcher(sysutil.NewUCI(), runner, sysutil.NewWdctlxClient())

	response, err := d.handleResetWireguardVpn(json.RawMessage(`{"data":{"interface":"wg0","flush_routes":true}}`))
	if err != nil {
		t.Fatalf("handleResetWireguardVpn returned error: %v", err)
	}

	expectedCommands := []string{
		"wg-quick down wg0 >/dev/null 2>&1",
		"rm -f /etc/wireguard/wg0.conf",
		"ip route flush dev wg0 proto static >/dev/null 2>&1",
	}
	if !reflect.DeepEqual(runner.commands, expectedCommands) {
		t.Fatalf("unexpected commands: got %#v want %#v", runner.commands, expectedCommands)
	}

	result, ok := response.(map[string]interface{})
	if !ok {
		t.Fatalf("unexpected response type %T", response)
	}
	if got := result["interface"]; got != "wg0" {
		t.Fatalf("unexpected interface %v", got)
	}
	if got := result["flush_routes"]; got != true {
		t.Fatalf("unexpected flush_routes %v", got)
	}
}
