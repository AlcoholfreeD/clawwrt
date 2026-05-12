package handler

import (
	"encoding/json"
	"errors"
	"net"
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

func TestEndpointHostToCIDRsIPv4AndHostPort(t *testing.T) {
	t.Run("ipv4", func(t *testing.T) {
		got := endpointHostToCIDRs("43.143.232.185")
		want := []string{"43.143.232.185/32"}
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("unexpected cidrs: got %#v want %#v", got, want)
		}
	})

	t.Run("host_with_port", func(t *testing.T) {
		oldLookup := lookupDomainIPs
		lookupDomainIPs = func(domain string) ([]net.IP, error) {
			if domain != "vpn.example.com" {
				t.Fatalf("unexpected domain %q", domain)
			}
			return []net.IP{net.ParseIP("1.2.3.4")}, nil
		}
		t.Cleanup(func() { lookupDomainIPs = oldLookup })

		got := endpointHostToCIDRs("vpn.example.com:51820")
		want := []string{"1.2.3.4/32"}
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("unexpected cidrs: got %#v want %#v", got, want)
		}
	})

	t.Run("lookup_fail", func(t *testing.T) {
		oldLookup := lookupDomainIPs
		lookupDomainIPs = func(domain string) ([]net.IP, error) {
			return nil, errors.New("lookup failed")
		}
		t.Cleanup(func() { lookupDomainIPs = oldLookup })

		got := endpointHostToCIDRs("unresolvable.example")
		if len(got) != 0 {
			t.Fatalf("expected no cidrs, got %#v", got)
		}
	})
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
	
func TestResetWireguardVpnOpenWrtDeletesHotplugScript(t *testing.T) {
	runner := &recordingRunner{}
	d := &Dispatcher{exec: runner, distro: &sysutil.DistroInfo{ID: sysutil.DistroOpenWrt}}

	response, err := d.handleResetWireguardVpn(json.RawMessage(`{"data":{"interface":"wg0","flush_routes":false}}`))
	if err != nil {
		t.Fatalf("handleResetWireguardVpn returned error: %v", err)
	}

	expectedCommands := []string{
		"ifdown wg0 >/dev/null 2>&1",
		"rm -f " + openWrtVpnRoutesHotplugScriptPath("wg0"),
		"/etc/init.d/network reload >/dev/null 2>&1",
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
	if got := result["flush_routes"]; got != false {
		t.Fatalf("unexpected flush_routes %v", got)
	}
	if got := result["distro"]; got != "openwrt" {
		t.Fatalf("unexpected distro %v", got)
	}
}
