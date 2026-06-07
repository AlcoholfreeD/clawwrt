package transport

import (
	"context"
	"encoding/json"
	"testing"
	"time"
)

func TestParseHostapdWirelessStatusMapsIfnameToSSIDAndBand(t *testing.T) {
	raw := []byte(`{
		"radio0": {
			"config": {"band": "2g", "channel": "6"},
			"interfaces": [
				{"ifname": "phy0-ap0", "config": {"ssid": "ClawWiFi"}}
			]
		},
		"radio1": {
			"config": {"band": "5g", "channel": "36"},
			"interfaces": [
				{"ifname": "phy1-ap0", "config": {"ssid": "ClawWiFi-5G"}}
			]
		}
	}`)

	infoByIface, err := parseHostapdWirelessStatus(context.Background(), raw)
	if err != nil {
		t.Fatalf("parseHostapdWirelessStatus() error = %v", err)
	}

	info, ok := infoByIface["phy1-ap0"]
	if !ok {
		t.Fatalf("missing phy1-ap0 in parsed cache: %s", prettyJSON(infoByIface))
	}
	if info.SSID != "ClawWiFi-5G" || info.Band != "5g" || info.Radio != "radio1" || info.Channel != "36" {
		t.Fatalf("unexpected phy1-ap0 info: %#v", info)
	}
}

func TestParseHostapdEventAddsWirelessInfoToClientConnected(t *testing.T) {
	c := &WSClient{
		hostapdConnectStarted:     make(map[string]time.Time),
		hostapdDisconnectStarted:  make(map[string]time.Time),
		hostapdDisconnectReported: make(map[string]time.Time),
		hostapdWirelessByIface: map[string]hostapdWirelessInfo{
			"phy1-ap0": {
				SSID:  "ClawWiFi-5G",
				Band:  "5g",
				Radio: "radio1",
			},
		},
	}

	_, ok := c.parseHostapdEvent("/var/run/hostapd/global", "Sun Jun  7 19:55:58 2026 daemon.info hostapd: phy1-ap0: STA ba:99:78:8b:c9:f1 IEEE 802.11: authenticated")
	if ok {
		t.Fatal("authenticated event should only record connect start")
	}
	event, ok := c.parseHostapdEvent("/var/run/hostapd/global", "Sun Jun  7 19:55:58 2026 daemon.info hostapd: phy1-ap0: STA ba:99:78:8b:c9:f1 WPA: pairwise key handshake completed (RSN)")
	if !ok {
		t.Fatal("expected connected event")
	}

	if event.op != "client_connected" {
		t.Fatalf("unexpected op: %s", event.op)
	}
	if event.data["ssid"] != "ClawWiFi-5G" || event.data["band"] != "5g" || event.data["radio"] != "radio1" {
		t.Fatalf("wireless info missing from event data: %s", prettyJSON(event.data))
	}
	if event.data["interface"] != "phy1-ap0" {
		t.Fatalf("unexpected interface: %v", event.data["interface"])
	}
	if event.data["success_criteria"] != "WPA: pairwise key handshake completed" {
		t.Fatalf("unexpected success criteria: %v", event.data["success_criteria"])
	}
}

func prettyJSON(value interface{}) string {
	out, err := json.Marshal(value)
	if err != nil {
		return "<unmarshalable>"
	}
	return string(out)
}
