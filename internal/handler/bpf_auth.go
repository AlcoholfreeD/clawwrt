package handler

import (
	"encoding/json"
	"fmt"
	"time"
)

// --- bpf.go ---

// --- bpf.go ---

func isValidBpfTable(table string) bool {
	return table == "ipv4" || table == "ipv6" || table == "mac"
}

func isValidBpfUpdateTable(table string) bool {
	return isValidBpfTable(table) || table == "sid"
}

func isValidBpfJsonTable(table string) bool {
	return isValidBpfTable(table) || table == "sid" || table == "l7"
}

func (d *Dispatcher) handleBpfAdd(req json.RawMessage) (interface{}, error) {
	var p struct {
		Table   string `json:"table"`
		Address string `json:"address"`
	}
	if err := json.Unmarshal(req, &p); err != nil {
		return nil, err
	}
	if !isValidBpfTable(p.Table) {
		return nil, fmt.Errorf("invalid table: %s", p.Table)
	}
	out, err := d.exec.Run(fmt.Sprintf("aw-bpfctl %s add %s", p.Table, p.Address), 10*time.Second)
	return map[string]string{"output": out}, err
}

func (d *Dispatcher) handleBpfDel(req json.RawMessage) (interface{}, error) {
	var p struct {
		Table   string `json:"table"`
		Address string `json:"address"`
	}
	if err := json.Unmarshal(req, &p); err != nil {
		return nil, err
	}
	if !isValidBpfTable(p.Table) {
		return nil, fmt.Errorf("invalid table: %s", p.Table)
	}
	out, err := d.exec.Run(fmt.Sprintf("aw-bpfctl %s del %s", p.Table, p.Address), 10*time.Second)
	return map[string]string{"output": out}, err
}

func (d *Dispatcher) handleBpfFlush(req json.RawMessage) (interface{}, error) {
	var p struct {
		Table string `json:"table"`
	}
	if err := json.Unmarshal(req, &p); err != nil {
		return nil, err
	}
	if !isValidBpfTable(p.Table) {
		return nil, fmt.Errorf("invalid table: %s", p.Table)
	}
	out, err := d.exec.Run(fmt.Sprintf("aw-bpfctl %s flush", p.Table), 10*time.Second)
	return map[string]string{"output": out}, err
}

func (d *Dispatcher) handleBpfJson(req json.RawMessage) (interface{}, error) {
	var p struct {
		Table string `json:"table"`
	}
	if err := json.Unmarshal(req, &p); err != nil {
		return nil, err
	}
	if !isValidBpfJsonTable(p.Table) {
		return nil, fmt.Errorf("invalid table: %s", p.Table)
	}
	out, err := d.exec.Run(fmt.Sprintf("aw-bpfctl %s json", p.Table), 10*time.Second)
	if err != nil {
		return map[string]string{"output": out, "error": err.Error()}, nil
	}
	return json.RawMessage(out), nil
}

func (d *Dispatcher) handleBpfUpdate(req json.RawMessage) (interface{}, error) {
	var p struct {
		Table    string `json:"table"`
		Target   string `json:"target"`
		Downrate int64  `json:"downrate"`
		Uprate   int64  `json:"uprate"`
	}
	if err := json.Unmarshal(req, &p); err != nil {
		return nil, err
	}
	if !isValidBpfUpdateTable(p.Table) {
		return nil, fmt.Errorf("invalid table: %s", p.Table)
	}
	out, err := d.exec.Run(fmt.Sprintf("aw-bpfctl %s update %s downrate %d uprate %d", p.Table, p.Target, p.Downrate, p.Uprate), 10*time.Second)
	return map[string]string{"output": out}, err
}

func (d *Dispatcher) handleBpfUpdateAll(req json.RawMessage) (interface{}, error) {
	var p struct {
		Table    string `json:"table"`
		Downrate int64  `json:"downrate"`
		Uprate   int64  `json:"uprate"`
	}
	if err := json.Unmarshal(req, &p); err != nil {
		return nil, err
	}
	if !isValidBpfUpdateTable(p.Table) {
		return nil, fmt.Errorf("invalid table: %s", p.Table)
	}
	out, err := d.exec.Run(fmt.Sprintf("aw-bpfctl %s update_all downrate %d uprate %d", p.Table, p.Downrate, p.Uprate), 10*time.Second)
	return map[string]string{"output": out}, err
}

// --- domain.go & trusted_mac.go ---

func (d *Dispatcher) handleSyncTrustedDomain(req json.RawMessage) (interface{}, error) {
	var p struct {
		Domains []string `json:"domains"`
	}
	if err := json.Unmarshal(req, &p); err != nil {
		return nil, err
	}

	d.uci.SetList("wifidogx", "common", "trusted_domains", p.Domains)
	d.uci.Commit("wifidogx")
	return "ok", nil
}

func (d *Dispatcher) handleGetTrustedDomains(req json.RawMessage) (interface{}, error) {
	domains, _ := d.uci.GetList("wifidogx", "common", "trusted_domains")
	return map[string]interface{}{"domains": domains}, nil
}

func (d *Dispatcher) handleSyncTrustedWildcardDomains(req json.RawMessage) (interface{}, error) {
	var p struct {
		Domains []string `json:"domains"`
	}
	if err := json.Unmarshal(req, &p); err != nil {
		return nil, err
	}

	d.uci.SetList("wifidogx", "common", "trusted_wildcard_domains", p.Domains)
	d.uci.Commit("wifidogx")
	return "ok", nil
}

func (d *Dispatcher) handleGetTrustedWildcardDomains(req json.RawMessage) (interface{}, error) {
	domains, _ := d.uci.GetList("wifidogx", "common", "trusted_wildcard_domains")
	return map[string]interface{}{"domains": domains}, nil
}

func (d *Dispatcher) handleSyncTrustedMac(req json.RawMessage) (interface{}, error) {
	var p struct {
		MACs   []string `json:"macs"`
		Values []string `json:"values"`
	}
	if err := json.Unmarshal(req, &p); err != nil {
		return nil, err
	}

	macs := p.MACs
	if len(macs) == 0 {
		macs = p.Values
	}

	d.uci.SetList("wifidogx", "common", "trustd_macs", macs)
	d.uci.Commit("wifidogx")
	return "ok", nil
}

func (d *Dispatcher) handleGetTrustedMac(req json.RawMessage) (interface{}, error) {
	macs, _ := d.uci.GetList("wifidogx", "common", "trustd_macs")
	return map[string]interface{}{"macs": macs}, nil
}

// --- auth.go ---

// --- auth.go ---

func (d *Dispatcher) handleGatewayHeartbeat(req json.RawMessage) (interface{}, error) {
	var payload struct {
		Gateway []struct {
			GwID     string `json:"gw_id"`
			AuthMode int    `json:"auth_mode"`
		} `json:"gateway"`
	}
	if err := json.Unmarshal(req, &payload); err == nil {
		// Update UCI if auth_mode changed (simplified logic)
		for _, gw := range payload.Gateway {
			curr, _ := d.uci.Get("clawwrt", "main", "auth_mode")
			newMode := fmt.Sprintf("%d", gw.AuthMode)
			if curr != newMode {
				d.uci.Set("clawwrt", "main", "auth_mode", newMode)
				d.uci.Commit("clawwrt")
			}
		}
	}

	if !d.wdctlx.IsAvailable() {
		return map[string]string{"status": "waiting_wdctlx"}, nil
	}
	res, err := d.wdctlx.Send("status wifidogx")
	if err != nil {
		return nil, err
	}
	return json.RawMessage(res), nil
}

func (d *Dispatcher) handleKickoff(req json.RawMessage) (interface{}, error) {
	var p struct {
		Target    string `json:"target"` // client_ip or client_mac
		ClientIP  string `json:"client_ip"`
		ClientMAC string `json:"client_mac"`
	}
	if err := json.Unmarshal(req, &p); err != nil {
		return nil, err
	}

	target := p.Target
	if target == "" {
		if p.ClientMAC != "" {
			target = p.ClientMAC
		} else {
			target = p.ClientIP
		}
	}

	if target == "" {
		return nil, fmt.Errorf("missing target")
	}

	if !d.wdctlx.IsAvailable() {
		return nil, fmt.Errorf("wdctlx not available")
	}
	res, err := d.wdctlx.Send(fmt.Sprintf("reset %s", target))
	return res, err
}

func (d *Dispatcher) handleGetClients(req json.RawMessage) (interface{}, error) {
	if !d.wdctlx.IsAvailable() {
		return nil, fmt.Errorf("wdctlx not available")
	}
	res, err := d.wdctlx.Send("status client")
	if err != nil {
		return nil, err
	}
	return json.RawMessage(res), nil
}

func (d *Dispatcher) handleGetClientInfo(req json.RawMessage) (interface{}, error) {
	var p struct {
		MAC string `json:"mac"`
	}
	if err := json.Unmarshal(req, &p); err != nil {
		return nil, err
	}
	if !d.wdctlx.IsAvailable() {
		return nil, fmt.Errorf("wdctlx not available")
	}
	res, err := d.wdctlx.Send(fmt.Sprintf("apfree user_info %s", p.MAC))
	if err != nil {
		return nil, err
	}
	return json.RawMessage(res), nil
}

func (d *Dispatcher) handleAuth(req json.RawMessage) (interface{}, error) {
	var p struct {
		ClientIP  string `json:"client_ip"`
		ClientMAC string `json:"client_mac"`
		Token     string `json:"token"`
	}
	if err := json.Unmarshal(req, &p); err != nil {
		return nil, err
	}

	if !d.wdctlx.IsAvailable() {
		return nil, fmt.Errorf("wdctlx not available")
	}
	// Syntax: auth <mac> <ip> <token>
	cmd := fmt.Sprintf("auth %s %s %s", p.ClientMAC, p.ClientIP, p.Token)
	res, err := d.wdctlx.Send(cmd)
	return res, err
}

func (d *Dispatcher) handleTmpPass(req json.RawMessage) (interface{}, error) {
	var p struct {
		ClientMAC string `json:"client_mac"`
		Timeout   int    `json:"timeout"`
	}
	if err := json.Unmarshal(req, &p); err != nil {
		return nil, err
	}

	if !d.wdctlx.IsAvailable() {
		return nil, fmt.Errorf("wdctlx not available")
	}
	// Use bypass command if available, or just auth with long timeout
	timeout := p.Timeout
	if timeout <= 0 {
		timeout = 300 // 5 minutes default
	}
	res, err := d.wdctlx.Send(fmt.Sprintf("bypass %s %d", p.ClientMAC, timeout))
	return res, err
}
