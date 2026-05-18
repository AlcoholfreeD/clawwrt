package handler

import (
	"encoding/json"
	"fmt"
	"log"
	"strings"
	"time"
)

// --- bpf.go ---

func isValidMac(mac string) bool {
	if len(mac) != 17 {
		return false
	}
	for i, c := range mac {
		if (i+1)%3 == 0 {
			if c != ':' && c != '-' {
				return false
			}
		} else {
			if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
				return false
			}
		}
	}
	return true
}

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

// normalizeWdctlxResult keeps JSON passthrough behavior but never returns invalid RawMessage.
func normalizeWdctlxResult(out string) interface{} {
	trimmed := strings.TrimSpace(out)
	if trimmed == "" {
		return map[string]interface{}{"raw": ""}
	}

	var v interface{}
	if err := json.Unmarshal([]byte(trimmed), &v); err == nil {
		return v
	}

	return map[string]interface{}{"raw": trimmed}
}

func (d *Dispatcher) handleBpfAdd(req json.RawMessage) (interface{}, error) {
	var payload struct {
		Data struct {
			Table   string `json:"table"`
			Address string `json:"address"`
		} `json:"data"`
	}
	if err := json.Unmarshal(req, &payload); err != nil {
		return nil, err
	}
	p := payload.Data
	if !isValidBpfTable(p.Table) {
		return nil, fmt.Errorf("invalid table: %s", p.Table)
	}
	out, err := d.exec.Run(fmt.Sprintf("aw-bpfctl %s add %s", p.Table, p.Address), 10*time.Second)
	return map[string]string{"output": out}, err
}

func (d *Dispatcher) handleBpfDel(req json.RawMessage) (interface{}, error) {
	var payload struct {
		Data struct {
			Table   string `json:"table"`
			Address string `json:"address"`
		} `json:"data"`
	}
	if err := json.Unmarshal(req, &payload); err != nil {
		return nil, err
	}
	p := payload.Data
	if !isValidBpfTable(p.Table) {
		return nil, fmt.Errorf("invalid table: %s", p.Table)
	}
	out, err := d.exec.Run(fmt.Sprintf("aw-bpfctl %s del %s", p.Table, p.Address), 10*time.Second)
	return map[string]string{"output": out}, err
}

func (d *Dispatcher) handleBpfFlush(req json.RawMessage) (interface{}, error) {
	var payload struct {
		Data struct {
			Table string `json:"table"`
		} `json:"data"`
	}
	if err := json.Unmarshal(req, &payload); err != nil {
		return nil, err
	}
	p := payload.Data
	if !isValidBpfTable(p.Table) {
		return nil, fmt.Errorf("invalid table: %s", p.Table)
	}
	out, err := d.exec.Run(fmt.Sprintf("aw-bpfctl %s flush", p.Table), 10*time.Second)
	return map[string]string{"output": out}, err
}

func (d *Dispatcher) handleBpfJson(req json.RawMessage) (interface{}, error) {
	var payload struct {
		Data struct {
			Table string `json:"table"`
		} `json:"data"`
	}
	if err := json.Unmarshal(req, &payload); err != nil {
		return nil, err
	}
	p := payload.Data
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
	var payload struct {
		Data struct {
			Table    string `json:"table"`
			Target   string `json:"target"`
			Downrate int64  `json:"downrate"`
			Uprate   int64  `json:"uprate"`
		} `json:"data"`
	}
	if err := json.Unmarshal(req, &payload); err != nil {
		return nil, err
	}
	p := payload.Data
	if !isValidBpfUpdateTable(p.Table) {
		return nil, fmt.Errorf("invalid table: %s", p.Table)
	}
	out, err := d.exec.Run(fmt.Sprintf("aw-bpfctl %s update %s downrate %d uprate %d", p.Table, p.Target, p.Downrate, p.Uprate), 10*time.Second)
	return map[string]string{"output": out}, err
}

func (d *Dispatcher) handleBpfUpdateAll(req json.RawMessage) (interface{}, error) {
	var payload struct {
		Data struct {
			Table    string `json:"table"`
			Downrate int64  `json:"downrate"`
			Uprate   int64  `json:"uprate"`
		} `json:"data"`
	}
	if err := json.Unmarshal(req, &payload); err != nil {
		return nil, err
	}
	p := payload.Data
	if !isValidBpfUpdateTable(p.Table) {
		return nil, fmt.Errorf("invalid table: %s", p.Table)
	}
	out, err := d.exec.Run(fmt.Sprintf("aw-bpfctl %s update_all downrate %d uprate %d", p.Table, p.Downrate, p.Uprate), 10*time.Second)
	return map[string]string{"output": out}, err
}

// --- domain.go & trusted_mac.go ---

func (d *Dispatcher) handleSyncTrustedDomain(req json.RawMessage) (interface{}, error) {
	var payload struct {
		Data struct {
			Domains []string `json:"domains"`
		} `json:"data"`
	}
	if err := json.Unmarshal(req, &payload); err != nil {
		return nil, err
	}
	p := payload.Data

	d.uci.SetList("wifidogx", "common", "trusted_domains", p.Domains)
	d.uci.Commit("wifidogx")
	return "ok", nil
}

func (d *Dispatcher) handleGetTrustedDomains(req json.RawMessage) (interface{}, error) {
	domains, _ := d.uci.GetList("wifidogx", "common", "trusted_domains")
	return map[string]interface{}{"domains": domains}, nil
}

func (d *Dispatcher) handleSyncTrustedWildcardDomains(req json.RawMessage) (interface{}, error) {
	var payload struct {
		Data struct {
			Domains []string `json:"domains"`
		} `json:"data"`
	}
	if err := json.Unmarshal(req, &payload); err != nil {
		return nil, err
	}
	p := payload.Data

	d.uci.SetList("wifidogx", "common", "trusted_wildcard_domains", p.Domains)
	d.uci.Commit("wifidogx")
	return "ok", nil
}

func (d *Dispatcher) handleGetTrustedWildcardDomains(req json.RawMessage) (interface{}, error) {
	domains, _ := d.uci.GetList("wifidogx", "common", "trusted_wildcard_domains")
	return map[string]interface{}{"domains": domains}, nil
}

func (d *Dispatcher) handleSyncTrustedMac(req json.RawMessage) (interface{}, error) {
	var payload struct {
		Data struct {
			MACs   []string `json:"macs"`
			Values []string `json:"values"`
		} `json:"data"`
	}
	if err := json.Unmarshal(req, &payload); err != nil {
		return nil, err
	}
	p := payload.Data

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
		Data struct {
			Gateway []struct {
				GwID     string `json:"gw_id"`
				AuthMode int    `json:"auth_mode"`
			} `json:"gateway"`
		} `json:"data"`
	}
	if err := json.Unmarshal(req, &payload); err == nil {
		// Update UCI if auth_mode changed (simplified logic)
		for _, gw := range payload.Data.Gateway {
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
	return normalizeWdctlxResult(res), nil
}

func (d *Dispatcher) handleKickoff(req json.RawMessage) (interface{}, error) {
	return d.handleKickoffClient(req)
}

func (d *Dispatcher) handleGetClients(req json.RawMessage) (interface{}, error) {
	if !d.wdctlx.IsAvailable() {
		return nil, fmt.Errorf("wdctlx not available")
	}
	res, err := d.wdctlx.Send("status client")
	if err != nil {
		return nil, err
	}
	return normalizeWdctlxResult(res), nil
}

func (d *Dispatcher) handleGetClientInfo(req json.RawMessage) (interface{}, error) {
	var payload struct {
		Data struct {
			MAC string `json:"mac"`
		} `json:"data"`
	}
	if err := json.Unmarshal(req, &payload); err != nil {
		return nil, err
	}
	p := payload.Data
	mac := strings.ToLower(strings.TrimSpace(p.MAC))
	if !d.wdctlx.IsAvailable() {
		return nil, fmt.Errorf("wdctlx not available")
	}
	res, err := d.wdctlx.Send(fmt.Sprintf("apfree user_info %s", mac))
	if err != nil {
		return nil, err
	}
	return normalizeWdctlxResult(res), nil
}

func (d *Dispatcher) handleAuth(req json.RawMessage) (interface{}, error) {
	return d.handleAuthClient(req)
}

func (d *Dispatcher) handleTmpPass(req json.RawMessage) (interface{}, error) {
	return d.handleTmpPassClient(req)
}

func (d *Dispatcher) handleAuthClient(req json.RawMessage) (interface{}, error) {
	var outer struct {
		Data struct {
			ClientIP  string `json:"client_ip"`
			ClientMAC string `json:"client_mac"`
			Token     string `json:"token"`
		} `json:"data"`
	}
	if err := json.Unmarshal(req, &outer); err != nil {
		return nil, err
	}
	p := outer.Data
	if p.ClientIP == "" || p.ClientMAC == "" {
		return nil, fmt.Errorf("missing client_ip or client_mac")
	}
	if !d.wdctlx.IsAvailable() {
		return nil, fmt.Errorf("wdctlx not available")
	}
	payload, err := json.Marshal(map[string]string{
		"ip":  p.ClientIP,
		"mac": strings.ToLower(strings.TrimSpace(p.ClientMAC)),
	})
	if err != nil {
		return nil, err
	}
	out, err := d.wdctlx.Send(fmt.Sprintf("add_auth_client %s", string(payload)))
	if err != nil {
		return nil, err
	}
	return map[string]string{
		"command":    "add_auth_client",
		"output":     out,
		"client_ip":  p.ClientIP,
		"client_mac": p.ClientMAC,
	}, nil
}

func (d *Dispatcher) handleKickoffClient(req json.RawMessage) (interface{}, error) {
	log.Printf("handleKickoffClient: request received: %s", string(req))
	var payload struct {
		Data struct {
			Target    string `json:"target"`
			ClientIP  string `json:"client_ip"`
			ClientMAC string `json:"client_mac"`
		} `json:"data"`
	}
	if err := json.Unmarshal(req, &payload); err != nil {
		log.Printf("handleKickoffClient: unmarshal failed: %v", err)
		return nil, err
	}
	p := payload.Data

	target := p.Target
	if target == "" {
		if p.ClientMAC != "" {
			target = strings.ToLower(strings.TrimSpace(p.ClientMAC))
		} else {
			target = p.ClientIP
		}
	} else if isValidMac(target) {
		target = strings.ToLower(strings.TrimSpace(target))
	}

	if target == "" {
		log.Printf("handleKickoffClient: missing target in request")
		return nil, fmt.Errorf("missing target")
	}

	if !d.wdctlx.IsAvailable() {
		log.Printf("handleKickoffClient: wdctlx not available")
		return nil, fmt.Errorf("wdctlx not available")
	}

	command := fmt.Sprintf("reset %s", target)
	log.Printf("handleKickoffClient: sending command to wdctlx: %q", command)
	out, err := d.wdctlx.Send(command)
	if err != nil {
		log.Printf("handleKickoffClient: wdctlx send failed: %v", err)
		return nil, err
	}

	log.Printf("handleKickoffClient: wdctlx response: %q", out)
	return map[string]string{
		"command": "reset",
		"output":  out,
		"target":  target,
	}, nil
}

func (d *Dispatcher) handleTmpPassClient(req json.RawMessage) (interface{}, error) {
	var outer struct {
		Data struct {
			ClientMAC string `json:"client_mac"`
			Timeout   int    `json:"timeout"`
		} `json:"data"`
	}
	if err := json.Unmarshal(req, &outer); err != nil {
		return nil, err
	}
	p := outer.Data
	if p.ClientMAC == "" {
		return nil, fmt.Errorf("missing client_mac")
	}
	if !d.wdctlx.IsAvailable() {
		return nil, fmt.Errorf("wdctlx not available")
	}
	timeout := p.Timeout
	if timeout <= 0 {
		timeout = 300
	}
	payload, err := json.Marshal(map[string]interface{}{
		"user": []map[string]string{{
			"serial": fmt.Sprintf("clawwrt-%d", time.Now().UnixNano()),
			"time":   fmt.Sprintf("%d", timeout),
			"mac":    strings.ToLower(strings.TrimSpace(p.ClientMAC)),
			"nat":    "0",
		}},
	})
	if err != nil {
		return nil, err
	}
	out, err := d.wdctlx.Send(fmt.Sprintf("user_auth %s", string(payload)))
	if err != nil {
		return nil, err
	}
	return map[string]string{
		"command":    "user_auth",
		"output":     out,
		"client_mac": p.ClientMAC,
		"timeout":    fmt.Sprintf("%d", timeout),
	}, nil
}
