package handler

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"time"
)

// --- firmware.go ---

func (d *Dispatcher) handleGetFirmwareInfo(req json.RawMessage) (interface{}, error) {
	data, err := os.ReadFile("/etc/openwrt_release")
	if err != nil {
		return nil, err
	}
	return parseQuotedKVFile(string(data)), nil
}

func (d *Dispatcher) handleFirmwareUpgrade(req json.RawMessage) (interface{}, error) {
	var payload struct {
		Data struct {
			URL   string `json:"url"`
			Force bool   `json:"force"`
		} `json:"data"`
	}
	if err := json.Unmarshal(req, &payload); err != nil {
		return nil, err
	}
	p := payload.Data

	d.firmwareUpgradeMu.Lock()
	if d.firmwareUpgradeInFlight {
		d.firmwareUpgradeMu.Unlock()
		return nil, fmt.Errorf("firmware upgrade is already in progress")
	}
	d.firmwareUpgradeInFlight = true
	d.firmwareUpgradeMu.Unlock()

	if !strings.HasPrefix(p.URL, "http") {
		d.firmwareUpgradeMu.Lock()
		d.firmwareUpgradeInFlight = false
		d.firmwareUpgradeMu.Unlock()
		return nil, fmt.Errorf("invalid URL")
	}

	go func() {
		cmd := fmt.Sprintf("sysupgrade '%s' &", p.URL)
		if p.Force {
			cmd = fmt.Sprintf("sysupgrade -F '%s' &", p.URL)
		}
		if _, err := d.exec.Run(cmd, 600*time.Second); err != nil {
			d.firmwareUpgradeMu.Lock()
			d.firmwareUpgradeInFlight = false
			d.firmwareUpgradeMu.Unlock()
		}
	}()
	return "upgrading...", nil
}

// --- device.go ---

func (d *Dispatcher) handleGetDeviceInfo(req json.RawMessage) (interface{}, error) {
	section := "common"
	info := make(map[string]string)
	keys := []string{"ap_device_id", "ap_mac_address", "ap_longitude", "ap_latitude", "location_id"}
	for _, k := range keys {
		val, _ := d.uci.Get("wifidogx", section, k)
		if val != "" {
			info[k] = val
		}
	}
	return info, nil
}

func (d *Dispatcher) handleUpdateDeviceInfo(req json.RawMessage) (interface{}, error) {
	var payload struct {
		Data struct {
			DeviceInfo map[string]string `json:"device_info"`
		} `json:"data"`
	}
	if err := json.Unmarshal(req, &payload); err != nil {
		return nil, err
	}
	if payload.Data.DeviceInfo == nil {
		return nil, fmt.Errorf("missing device_info")
	}
	section := "common"
	for k, v := range payload.Data.DeviceInfo {
		// Basic validation of keys for security
		if k == "ap_device_id" || k == "ap_mac_address" || k == "ap_longitude" || k == "ap_latitude" || k == "location_id" {
			d.uci.Set("wifidogx", section, k, v)
		}
	}
	d.uci.Commit("wifidogx")
	return "ok", nil
}
