package handler

import (
	"encoding/json"
	"fmt"
	"log"
	"net"
	"sort"
	"strconv"
	"strings"
	"time"
)

var lookupDomainIPs = net.LookupIP

func (d *Dispatcher) handleGetWifiInfo(req json.RawMessage) (interface{}, error) {
	devices, _ := d.uci.GetSections("wireless", "wifi-device")
	interfaces, _ := d.uci.GetSections("wireless", "wifi-iface")

	resp := make(map[string]interface{})
	for _, dev := range devices {
		out, _ := d.uci.Show("wireless." + dev)
		info := parseUCIShowSection(out)

		ifaceList := make([]map[string]interface{}, 0)
		for _, iface := range interfaces {
			parent, _ := d.uci.Get("wireless", iface, "device")
			if parent != dev {
				continue
			}

			ifaceOut, _ := d.uci.Show("wireless." + iface)
			ifaceInfo := parseUCIShowSection(ifaceOut)
			ifaceInfo["interface_name"] = iface
			ifaceList = append(ifaceList, ifaceInfo)
		}

		info["interfaces"] = ifaceList
		resp[dev] = info
	}

	netOut, _ := d.uci.Show("network")
	availableNetworks := make([]string, 0)
	for _, line := range strings.Split(netOut, "\n") {
		if !strings.Contains(line, "=interface") {
			continue
		}

		parts := strings.Split(line, ".")
		if len(parts) < 2 {
			continue
		}

		name := strings.Split(parts[1], "=")[0]
		proto, _ := d.uci.Get("network", name, "proto")
		if proto == "static" {
			availableNetworks = append(availableNetworks, name)
		}
	}
	resp["available_networks"] = availableNetworks

	return resp, nil
}

func (d *Dispatcher) handleSetWifiInfo(req json.RawMessage) (interface{}, error) {
	var payload struct {
		Data json.RawMessage `json:"data"`
	}
	if err := json.Unmarshal(req, &payload); err != nil {
		return nil, err
	}

	if payload.Data == nil {
		return nil, fmt.Errorf("missing data")
	}

	var data map[string]map[string]interface{}
	err := json.Unmarshal(payload.Data, &data)

	// If hierarchical unmarshal fails, try flat format
	if err != nil {
		var flatData map[string]interface{}
		if err2 := json.Unmarshal(payload.Data, &flatData); err2 != nil {
			return nil, fmt.Errorf("invalid wifi data format: %v", err)
		}

		ifaceName, _ := flatData["interface"].(string)
		if ifaceName == "" {
			ifaceName, _ = flatData["interface_name"].(string)
		}

		radioName, _ := flatData["radio"].(string)
		if radioName == "" && ifaceName != "" {
			radioName, _ = d.uci.Get("wireless", ifaceName, "device")
		}

		if radioName == "" {
			radioName = "radio0"
		}

		if ifaceName != "" {
			flatData["interface_name"] = ifaceName
			data = map[string]map[string]interface{}{
				radioName: {
					"interfaces": []interface{}{flatData},
				},
			}
		} else {
			data = map[string]map[string]interface{}{
				radioName: flatData,
			}
		}
	}

	for radioName, radioConfig := range data {
		if !strings.HasPrefix(radioName, "radio") {
			continue
		}

		for _, key := range []string{"channel", "htmode", "cell_density"} {
			if value, ok := radioConfig[key]; ok {
				if err := d.uci.Set("wireless", radioName, key, fmt.Sprintf("%v", value)); err != nil {
					return nil, err
				}
			}
		}

		rawInterfaces, ok := radioConfig["interfaces"]
		if !ok {
			continue
		}

		interfaces, ok := rawInterfaces.([]interface{})
		if !ok {
			continue
		}

		for _, rawInterface := range interfaces {
			iface, ok := rawInterface.(map[string]interface{})
			if !ok {
				continue
			}

			ifaceName, _ := iface["interface_name"].(string)
			if ifaceName == "" {
				continue
			}

			if err := d.uci.Set("wireless", ifaceName, "device", radioName); err != nil {
				return nil, err
			}

			for _, key := range []string{"mode", "ssid", "key", "encryption", "network", "mesh_id"} {
				if value, ok := iface[key]; ok {
					if err := d.uci.Set("wireless", ifaceName, key, fmt.Sprintf("%v", value)); err != nil {
						return nil, err
					}
				}
			}

			if value, ok := iface["disabled"]; ok {
				disabled := "0"
				if b, ok := value.(bool); ok && b {
					disabled = "1"
				}
				if s, ok := value.(string); ok && (s == "1" || strings.EqualFold(s, "true")) {
					disabled = "1"
				}
				if err := d.uci.Set("wireless", ifaceName, "disabled", disabled); err != nil {
					return nil, err
				}
			}
		}
	}

	if err := d.uci.Commit("wireless"); err != nil {
		return nil, err
	}
	_, _ = d.exec.Run("wifi reload", 30*time.Second)

	return map[string]interface{}{
		"reloaded": true,
	}, nil
}

func (d *Dispatcher) handleScanWifi(req json.RawMessage) (interface{}, error) {
	var payload struct {
		Data struct {
			Band   string `json:"band"`
			Device string `json:"device"`
		} `json:"data"`
	}
	if err := json.Unmarshal(req, &payload); err != nil {
		return nil, err
	}
	p := payload.Data

	if p.Device == "" {
		p.Device = d.selectRadioByBand(p.Band)
	}
	if p.Device == "" {
		p.Device = "radio0"
	}

	out, err := d.exec.Run(fmt.Sprintf("ubus call iwinfo scan '{\"device\":\"%s\"}'", p.Device), 30*time.Second)
	if err != nil {
		out, err = d.exec.Run(fmt.Sprintf("iwinfo %s scan", p.Device), 30*time.Second)
	}

	if strings.HasPrefix(strings.TrimSpace(out), "{") || strings.HasPrefix(strings.TrimSpace(out), "[") {
		return json.RawMessage(out), nil
	}
	return map[string]string{"scan_result": out}, err
}

func (d *Dispatcher) selectRadioByBand(pref string) string {
	if pref == "" {
		pref = "2g"
	}

	out, err := d.exec.Run("ubus call network.wireless status", 5*time.Second)
	if err != nil {
		if pref == "5g" {
			return "radio1"
		}
		return "radio0"
	}

	var status map[string]struct {
		Config map[string]interface{} `json:"config"`
	}
	if err := json.Unmarshal([]byte(out), &status); err != nil {
		if pref == "5g" {
			return "radio1"
		}
		return "radio0"
	}

	for name, radio := range status {
		if band, ok := radio.Config["band"].(string); ok && band == pref {
			return name
		}
	}

	if pref == "5g" {
		return "radio1"
	}
	return "radio0"
}

func (d *Dispatcher) ensureWWANInterface() error {
	if err := d.uci.Set("network", "wwan", "", "interface"); err != nil {
		return err
	}
	if err := d.uci.Set("network", "wwan", "proto", "dhcp"); err != nil {
		return err
	}
	return d.uci.Commit("network")
}

func (d *Dispatcher) removeExistingSTAInterfaces() error {
	ifaces, _ := d.uci.GetSections("wireless", "wifi-iface")
	for _, iface := range ifaces {
		mode, _ := d.uci.Get("wireless", iface, "mode")
		if mode == "sta" {
			if err := d.uci.Delete("wireless", iface, ""); err != nil {
				return err
			}
		}
	}
	return nil
}

func (d *Dispatcher) disableMeshInterfaces() {
	ifaces, _ := d.uci.GetSections("wireless", "wifi-iface")
	for _, iface := range ifaces {
		mode, _ := d.uci.Get("wireless", iface, "mode")
		if mode == "mesh" {
			_ = d.uci.Set("wireless", iface, "disabled", "1")
		}
	}
}

func (d *Dispatcher) handleSetWifiRelay(req json.RawMessage) (interface{}, error) {
	var payload struct {
		Data struct {
			SSID       string `json:"ssid"`
			BSSID      string `json:"bssid"`
			Key        string `json:"key"`
			Encryption string `json:"encryption"`
			Band       string `json:"band"`
			Apply      *bool  `json:"apply"`
		} `json:"data"`
	}
	if err := json.Unmarshal(req, &payload); err != nil {
		return nil, err
	}
	p := payload.Data
	if p.SSID == "" {
		return nil, fmt.Errorf("missing ssid")
	}

	apply := true
	if p.Apply != nil {
		apply = *p.Apply
	}

	if p.Encryption == "none" && p.Key != "" {
		return nil, fmt.Errorf("key must not be provided when encryption is none")
	}
	if (strings.HasPrefix(p.Encryption, "psk") || p.Encryption == "sae") && p.Key == "" {
		return nil, fmt.Errorf("key is required for the selected encryption")
	}

	if err := d.ensureWWANInterface(); err != nil {
		return nil, err
	}
	if err := d.removeExistingSTAInterfaces(); err != nil {
		return nil, err
	}

	dev := d.selectRadioByBand(p.Band)
	sectionName := "wifinet4"
	if err := d.uci.Set("wireless", sectionName, "", "wifi-iface"); err != nil {
		return nil, err
	}

	for key, value := range map[string]string{
		"device":   dev,
		"network":  "wwan",
		"mode":     "sta",
		"ssid":     p.SSID,
		"disabled": "0",
	} {
		if err := d.uci.Set("wireless", sectionName, key, value); err != nil {
			return nil, err
		}
	}

	if p.BSSID != "" {
		if err := d.uci.Set("wireless", sectionName, "bssid", p.BSSID); err != nil {
			return nil, err
		}
	}
	if p.Encryption != "" {
		if err := d.uci.Set("wireless", sectionName, "encryption", p.Encryption); err != nil {
			return nil, err
		}
	} else {
		if err := d.uci.Set("wireless", sectionName, "encryption", "none"); err != nil {
			return nil, err
		}
	}
	if p.Key != "" {
		if err := d.uci.Set("wireless", sectionName, "key", p.Key); err != nil {
			return nil, err
		}
	}

	d.disableMeshInterfaces()

	if err := d.uci.Commit("wireless"); err != nil {
		return nil, err
	}
	if err := d.uci.Commit("network"); err != nil {
		return nil, err
	}

	if apply {
		_, _ = d.exec.Run("wifi reload", 30*time.Second)
	}

	return map[string]interface{}{
		"ssid":  p.SSID,
		"band":  p.Band,
		"apply": apply,
	}, nil
}

func (d *Dispatcher) hasDefaultRouteV4() bool {
	out, err := d.exec.Run("ip route show default 2>/dev/null", 5*time.Second)
	return err == nil && strings.TrimSpace(out) != ""
}

func (d *Dispatcher) recoverDefaultRoute() bool {
	if d.hasDefaultRouteV4() {
		return true
	}

	_, _ = d.exec.Run("ifup wan >/dev/null 2>&1", 10*time.Second)
	if d.hasDefaultRouteV4() {
		return true
	}

	_, _ = d.exec.Run("ifup wwan >/dev/null 2>&1", 10*time.Second)
	if d.hasDefaultRouteV4() {
		return true
	}

	_, _ = d.exec.Run("/etc/init.d/network reload >/dev/null 2>&1", 20*time.Second)
	return d.hasDefaultRouteV4()
}

func (d *Dispatcher) handleDeleteWifiRelay(req json.RawMessage) (interface{}, error) {
	var payload struct {
		Data struct {
			Apply *bool `json:"apply"`
		} `json:"data"`
	}
	if err := json.Unmarshal(req, &payload); err != nil && string(req) != "" && string(req) != "null" {
		return nil, err
	}
	p := payload.Data

	apply := true
	if p.Apply != nil {
		apply = *p.Apply
	}

	if err := d.removeExistingSTAInterfaces(); err != nil {
		return nil, err
	}
	d.disableMeshInterfaces()

	_ = d.uci.Delete("network", "wwan", "")
	if err := d.uci.Commit("wireless"); err != nil {
		return nil, err
	}
	_ = d.uci.Commit("network")

	defaultRouteRestored := true
	if apply {
		_, _ = d.exec.Run("wifi reload", 30*time.Second)
		if !d.hasDefaultRouteV4() {
			defaultRouteRestored = d.recoverDefaultRoute()
		}
	}

	return map[string]interface{}{
		"apply":                  apply,
		"default_route_restored": defaultRouteRestored,
	}, nil
}

func (d *Dispatcher) handleGetWireguardVpn(req json.RawMessage) (interface{}, error) {
	if d.distro.IsOpenWrt() {
		return d.handleGetWireguardVpnOpenWrt()
	}
	return d.handleGetWireguardVpnGeneric()
}

// handleGetWireguardVpnOpenWrt reads WireGuard config from UCI (OpenWrt native).
func (d *Dispatcher) handleGetWireguardVpnOpenWrt() (interface{}, error) {
	iface := make(map[string]interface{})
	proto, _ := d.uci.Get("network", "wg0", "proto")
	if proto == "wireguard" {
		out, _ := d.uci.Show("network.wg0")
		iface = parseUCIShowSection(out)
	}

	peers := make([]map[string]interface{}, 0)
	sections, _ := d.uci.GetSections("network", "wireguard_wg0")
	for _, name := range sections {
		sectionOut, _ := d.uci.Show("network." + name)
		peer := parseUCIShowSection(sectionOut)
		peer["_name"] = name
		peers = append(peers, peer)
	}

	return map[string]interface{}{
		"interface": iface,
		"peers":     peers,
	}, nil
}

// handleGetWireguardVpnGeneric reads WireGuard config from /etc/wireguard/wg0.conf (Ubuntu/CentOS).
func (d *Dispatcher) handleGetWireguardVpnGeneric() (interface{}, error) {
	out, err := d.exec.Run("cat /etc/wireguard/wg0.conf 2>/dev/null", 5*time.Second)
	if err != nil {
		return map[string]interface{}{
			"interface": map[string]interface{}{},
			"peers":     []map[string]interface{}{},
		}, nil
	}

	iface, peers := parseWireguardConf(out)

	return map[string]interface{}{
		"interface": iface,
		"peers":     peers,
	}, nil
}

func (d *Dispatcher) handleSetWireguardVpn(req json.RawMessage) (interface{}, error) {
	if d.distro != nil && d.distro.IsOpenWrt() {
		return d.handleSetWireguardVpnOpenWrt(req)
	}
	return d.handleSetWireguardVpnGeneric(req)
}

func (d *Dispatcher) handleResetWireguardVpn(req json.RawMessage) (interface{}, error) {
	var payload struct {
		Data struct {
			Interface   string `json:"interface"`
			FlushRoutes *bool  `json:"flush_routes"`
		} `json:"data"`
	}
	if err := json.Unmarshal(req, &payload); err != nil && string(req) != "" && string(req) != "null" {
		return nil, err
	}

	iface := strings.TrimSpace(payload.Data.Interface)
	if iface == "" {
		iface = "wg0"
	}

	flushRoutes := true
	if payload.Data.FlushRoutes != nil {
		flushRoutes = *payload.Data.FlushRoutes
	}

	if d.distro != nil && d.distro.IsOpenWrt() {
		endpointHosts := make([]string, 0)
		peerSections := make([]string, 0)
		if d.uci != nil {
			peerSections, _ = d.uci.GetSections("network", "wireguard_"+iface)
			for _, peer := range peerSections {
				if host, err := d.uci.Get("network", peer, "endpoint_host"); err == nil {
					host = strings.TrimSpace(host)
					if host != "" {
						endpointHosts = append(endpointHosts, host)
					}
				}
			}
		}

		_, _ = d.exec.Run(fmt.Sprintf("ifdown %s >/dev/null 2>&1", iface), 15*time.Second)
		if d.uci != nil {
			_ = d.uci.Delete("network", iface, "")
			for _, peer := range peerSections {
				_ = d.uci.Delete("network", peer, "")
			}
			if err := d.uci.Commit("network"); err != nil {
				return nil, err
			}

			zones, _ := d.uci.GetSections("firewall", "zone")
			for _, zone := range zones {
				name, _ := d.uci.Get("firewall", zone, "name")
				if name == "wan" {
					_ = d.uci.DelList("firewall", zone, "network", iface)
					_ = d.uci.Commit("firewall")
					_, _ = d.exec.Run("/etc/init.d/firewall reload >/dev/null 2>&1", 10*time.Second)
					break
				}
			}
		}

		if flushRoutes {
			_, _ = d.exec.Run(fmt.Sprintf("ip route flush dev %s proto static >/dev/null 2>&1", iface), 10*time.Second)
			d.cleanupStaticRoutesByHosts(endpointHosts)
		}
		_ = d.deleteOpenWrtVpnRoutesHotplugScript(iface)

		return map[string]interface{}{
			"interface":    iface,
			"flush_routes": flushRoutes,
			"distro":       "openwrt",
		}, nil
	}

	_, _ = d.exec.Run(fmt.Sprintf("wg-quick down %s >/dev/null 2>&1", iface), 30*time.Second)
	_, _ = d.exec.Run(fmt.Sprintf("rm -f /etc/wireguard/%s.conf", iface), 5*time.Second)
	if flushRoutes {
		_, _ = d.exec.Run(fmt.Sprintf("ip route flush dev %s proto static >/dev/null 2>&1", iface), 10*time.Second)
	}

	return map[string]interface{}{
		"interface":    iface,
		"flush_routes": flushRoutes,
		"distro":       "generic",
	}, nil
}

func (d *Dispatcher) handleReloadNetworkAsync(req json.RawMessage) (interface{}, error) {
	if d == nil || d.exec == nil {
		return nil, fmt.Errorf("executor unavailable")
	}

	const command = "/etc/init.d/network reload >/dev/null 2>&1"
	go func() {
		if _, err := d.exec.Run(command, 20*time.Second); err != nil {
			log.Printf("reload_network_async failed: %v", err)
		}
	}()

	return map[string]interface{}{
		"scheduled": true,
		"async":     true,
		"op":        "reload_network_async",
	}, nil
}

func (d *Dispatcher) cleanupStaticRoutesByHosts(hosts []string) {
	seen := make(map[string]struct{})
	for _, rawHost := range hosts {
		for _, cidr := range endpointHostToCIDRs(rawHost) {
			if _, ok := seen[cidr]; ok {
				continue
			}
			seen[cidr] = struct{}{}
			_, _ = d.exec.Run(fmt.Sprintf("ip route del %s proto static >/dev/null 2>&1", cidr), 10*time.Second)
		}
	}
}

func endpointHostToCIDRs(rawHost string) []string {
	host := strings.TrimSpace(rawHost)
	if host == "" {
		return nil
	}

	if ip := net.ParseIP(host); ip != nil {
		if ip.To4() != nil {
			return []string{ip.String() + "/32"}
		}
		return []string{ip.String() + "/128"}
	}

	if strings.Count(host, ":") == 1 && !strings.Contains(host, "]") {
		parts := strings.SplitN(host, ":", 2)
		if len(parts) == 2 {
			host = parts[0]
		}
	}

	ips, err := lookupDomainIPs(host)
	if err != nil {
		return nil
	}

	seen := make(map[string]struct{})
	out := make([]string, 0, len(ips))
	for _, ip := range ips {
		if ip == nil {
			continue
		}
		cidr := ""
		if ip.To4() != nil {
			cidr = ip.String() + "/32"
		} else {
			cidr = ip.String() + "/128"
		}
		if _, ok := seen[cidr]; ok {
			continue
		}
		seen[cidr] = struct{}{}
		out = append(out, cidr)
	}

	return out
}

// handleSetWireguardVpnOpenWrt configures WireGuard via UCI (OpenWrt native).
func (d *Dispatcher) handleSetWireguardVpnOpenWrt(req json.RawMessage) (interface{}, error) {
	var payload struct {
		Data struct {
			Interface map[string]interface{}   `json:"interface"`
			Peers     []map[string]interface{} `json:"peers"`
		} `json:"data"`
	}
	if err := json.Unmarshal(req, &payload); err != nil {
		return nil, err
	}
	if payload.Data.Interface == nil {
		return nil, fmt.Errorf("missing data.interface")
	}
	if err := validateWireguardPeerRoutingPolicy(payload.Data.Peers); err != nil {
		return nil, err
	}

	privKey, _ := d.uci.Get("network", "wg0", "private_key")
	if pk, ok := payload.Data.Interface["private_key"].(string); ok && pk != "" {
		privKey = pk
	}

	_ = d.uci.Delete("network", "wg0", "")
	peerSections, _ := d.uci.GetSections("network", "wireguard_wg0")
	for _, peer := range peerSections {
		_ = d.uci.Delete("network", peer, "")
	}

	if err := d.uci.Set("network", "wg0", "", "interface"); err != nil {
		return nil, err
	}
	if err := d.uci.Set("network", "wg0", "proto", "wireguard"); err != nil {
		return nil, err
	}
	for k, v := range payload.Data.Interface {
		if k == "_name" || k == "_type" || k == "proto" || k == "private_key" {
			continue
		}
		if slice, ok := toStringSlice(v); ok {
			if err := d.uci.SetList("network", "wg0", k, slice); err != nil {
				return nil, err
			}
		} else {
			if err := d.uci.Set("network", "wg0", k, fmt.Sprintf("%v", v)); err != nil {
				return nil, err
			}
		}
	}
	if privKey != "" {
		if err := d.uci.Set("network", "wg0", "private_key", privKey); err != nil {
			return nil, err
		}
	}

	for _, peer := range payload.Data.Peers {
		name, err := d.uci.Add("network", "wireguard_wg0")
		if err != nil {
			return nil, err
		}
		for k, v := range peer {
			if k == "_name" || k == "_type" || k == "interface" {
				continue
			}
			if slice, ok := toStringSlice(v); ok {
				if err := d.uci.SetList("network", name, k, slice); err != nil {
					return nil, err
				}
			} else {
				if err := d.uci.Set("network", name, k, fmt.Sprintf("%v", v)); err != nil {
					return nil, err
				}
			}
		}
	}

	if err := d.uci.Commit("network"); err != nil {
		return nil, err
	}

	// Ensure wg0 is in the 'wan' firewall zone
	zones, _ := d.uci.GetSections("firewall", "zone")
	for _, zone := range zones {
		name, _ := d.uci.Get("firewall", zone, "name")
		if name == "wan" {
			currentNetworks, _ := d.uci.GetList("firewall", zone, "network")
			alreadyExists := false
			for _, net := range currentNetworks {
				if net == "wg0" {
					alreadyExists = true
					break
				}
			}
			if !alreadyExists {
				_ = d.uci.AddList("firewall", zone, "network", "wg0")
				_ = d.uci.Commit("firewall")
				_, _ = d.exec.Run("/etc/init.d/firewall reload", 10*time.Second)
			}
			break
		}
	}

	out, err := d.exec.Run("ifdown wg0 >/dev/null 2>&1; ifup wg0 >/dev/null 2>&1", 30*time.Second)
	resp := map[string]interface{}{}
	if err != nil {
		resp["ifup_exit_code"] = 1
		resp["apply_output"] = out
	}
	return resp, nil
}

// handleSetWireguardVpnGeneric configures WireGuard via wg-quick conf (Ubuntu/CentOS).
func (d *Dispatcher) handleSetWireguardVpnGeneric(req json.RawMessage) (interface{}, error) {
	var payload struct {
		Data struct {
			Interface map[string]interface{}   `json:"interface"`
			Peers     []map[string]interface{} `json:"peers"`
		} `json:"data"`
	}
	if err := json.Unmarshal(req, &payload); err != nil {
		return nil, err
	}
	if payload.Data.Interface == nil {
		return nil, fmt.Errorf("missing data.interface")
	}
	if err := validateWireguardPeerRoutingPolicy(payload.Data.Peers); err != nil {
		return nil, err
	}

	// Build wg-quick style config
	conf := buildWireguardConf(payload.Data.Interface, payload.Data.Peers)

	// Ensure config directory exists
	_, _ = d.exec.Run("mkdir -p /etc/wireguard", 5*time.Second)

	// Write config file (use printf to avoid shell escaping issues with heredoc)
	escapedConf := strings.ReplaceAll(conf, "'", "'\\''")
	_, err := d.exec.Run(fmt.Sprintf("printf '%s' > /etc/wireguard/wg0.conf", escapedConf), 5*time.Second)
	if err != nil {
		return nil, fmt.Errorf("failed to write wg0.conf: %v", err)
	}

	// Apply: down then up
	out, applyErr := d.exec.Run("wg-quick down wg0 2>/dev/null; wg-quick up wg0 2>&1", 30*time.Second)
	resp := map[string]interface{}{}
	if applyErr != nil {
		resp["wg_quick_exit_code"] = 1
		resp["apply_output"] = out
	}
	return resp, nil
}

func (d *Dispatcher) handleGetWireguardVpnStatus(req json.RawMessage) (interface{}, error) {
	out, err := d.exec.Run("wg show 2>&1", 10*time.Second)
	return map[string]string{"status": out}, err
}

func validateWireguardPeerRoutingPolicy(peers []map[string]interface{}) error {
	for i, peer := range peers {
		disabled, explicit := parseRouteAllowedIPsDisabled(peer["route_allowed_ips"])
		if !explicit || !disabled {
			continue
		}

		allowed := normalizeAllowedIPsFromPeer(peer["allowed_ips"])
		if len(allowed) == 1 && isHostOnlyCIDR(allowed[0]) {
			return fmt.Errorf(
				"invalid peer[%d] config: route_allowed_ips=0 with single host allowed_ips=%q is forbidden; use allowed_ips=0.0.0.0/0 and control traffic via set_vpn_routes",
				i,
				allowed[0],
			)
		}
	}

	return nil
}

func parseRouteAllowedIPsDisabled(value interface{}) (disabled bool, explicit bool) {
	switch v := value.(type) {
	case nil:
		return false, false
	case bool:
		return !v, true
	case float64:
		return v == 0, true
	case int:
		return v == 0, true
	case string:
		normalized := strings.TrimSpace(strings.ToLower(v))
		switch normalized {
		case "", "0", "false", "off", "no":
			return true, true
		case "1", "true", "on", "yes":
			return false, true
		default:
			return false, true
		}
	default:
		return false, true
	}
}

func normalizeAllowedIPsFromPeer(value interface{}) []string {
	raw := make([]string, 0)
	if arr, ok := toStringSlice(value); ok {
		raw = append(raw, arr...)
	} else if s, ok := value.(string); ok {
		raw = append(raw, strings.FieldsFunc(s, func(r rune) bool {
			return r == ',' || r == ' ' || r == '\t' || r == '\n'
		})...)
	}

	out := make([]string, 0, len(raw))
	for _, item := range raw {
		norm := normalizeCIDR(item)
		if norm != "" {
			out = append(out, norm)
		}
	}
	return out
}

func isHostOnlyCIDR(cidr string) bool {
	parts := strings.Split(strings.TrimSpace(cidr), "/")
	if len(parts) != 2 {
		return false
	}
	prefix, err := strconv.Atoi(parts[1])
	if err != nil {
		return false
	}
	return prefix == 32 || prefix == 128
}

func (d *Dispatcher) handleGenerateWireguardKeys(req json.RawMessage) (interface{}, error) {
	if d.distro.IsOpenWrt() {
		return d.handleGenerateWireguardKeysOpenWrt()
	}
	return d.handleGenerateWireguardKeysGeneric()
}

// handleGenerateWireguardKeysOpenWrt generates keys once and stores them under /etc/wireguard.
func (d *Dispatcher) handleGenerateWireguardKeysOpenWrt() (interface{}, error) {
	const privKeyPath = "/etc/wireguard/wg0_private.key"
	const pubKeyPath = "/etc/wireguard/wg0_public.key"
	syncWireguardPrivateKey := func(privateKey string) error {
		if d.uci == nil {
			return nil
		}
		if err := d.uci.Set("network", "wg0", "", "interface"); err != nil {
			return err
		}
		if err := d.uci.Set("network", "wg0", "proto", "wireguard"); err != nil {
			return err
		}
		if err := d.uci.Set("network", "wg0", "private_key", privateKey); err != nil {
			return err
		}
		return d.uci.Commit("network")
	}

	if _, err := d.exec.Run("mkdir -p /etc/wireguard", 5*time.Second); err != nil {
		return nil, err
	}

	readKey := func(path string) (string, error) {
		out, err := d.exec.Run(fmt.Sprintf("cat %s 2>/dev/null", path), 5*time.Second)
		if err != nil {
			return "", err
		}
		key := strings.TrimSpace(out)
		if key == "" {
			return "", fmt.Errorf("empty key file: %s", path)
		}
		return key, nil
	}

	priv, privErr := readKey(privKeyPath)
	pub, pubErr := readKey(pubKeyPath)
	if privErr == nil && pubErr == nil {
		if err := syncWireguardPrivateKey(priv); err != nil {
			return nil, err
		}
		return map[string]string{"public_key": pub}, nil
	}

	priv, err := d.exec.Run("wg genkey", 5*time.Second)
	if err != nil {
		return nil, err
	}
	priv = strings.TrimSpace(priv)

	pub, err = d.exec.Run(fmt.Sprintf("printf '%%s' '%s' | wg pubkey", priv), 5*time.Second)
	if err != nil {
		return nil, err
	}
	pub = strings.TrimSpace(pub)

	escapedPriv := strings.ReplaceAll(priv, "'", "'\\''")
	escapedPub := strings.ReplaceAll(pub, "'", "'\\''")
	if _, err := d.exec.Run(fmt.Sprintf("printf '%%s\n' '%s' > %s", escapedPriv, privKeyPath), 5*time.Second); err != nil {
		return nil, fmt.Errorf("failed to write private key file: %v", err)
	}
	if _, err := d.exec.Run(fmt.Sprintf("printf '%%s\n' '%s' > %s", escapedPub, pubKeyPath), 5*time.Second); err != nil {
		return nil, fmt.Errorf("failed to write public key file: %v", err)
	}

	if err := syncWireguardPrivateKey(priv); err != nil {
		return nil, err
	}

	return map[string]string{"public_key": pub}, nil
}

// handleGenerateWireguardKeysGeneric generates keys and stores private key in wg0.conf (Ubuntu/CentOS).
func (d *Dispatcher) handleGenerateWireguardKeysGeneric() (interface{}, error) {
	priv, err := d.exec.Run("wg genkey", 5*time.Second)
	if err != nil {
		return nil, err
	}
	priv = strings.TrimSpace(priv)

	pub, err := d.exec.Run(fmt.Sprintf("printf '%%s' '%s' | wg pubkey", priv), 5*time.Second)
	if err != nil {
		return nil, err
	}
	pub = strings.TrimSpace(pub)

	// Ensure config directory exists
	_, _ = d.exec.Run("mkdir -p /etc/wireguard", 5*time.Second)

	// Write minimal config with private key
	escapedPriv := strings.ReplaceAll(priv, "'", "'\\''")
	_, err = d.exec.Run(fmt.Sprintf("printf '[Interface]\\nPrivateKey = %s\\n' > /etc/wireguard/wg0.conf", escapedPriv), 5*time.Second)
	if err != nil {
		return nil, fmt.Errorf("failed to write wg0.conf: %v", err)
	}

	return map[string]string{"public_key": pub}, nil
}

func (d *Dispatcher) handleGetIpsecVpn(req json.RawMessage) (interface{}, error) {
	return nil, fmt.Errorf("ipsec vpn is not supported yet")
}

func (d *Dispatcher) handleSetIpsecVpn(req json.RawMessage) (interface{}, error) {
	return nil, fmt.Errorf("ipsec vpn is not supported yet")
}

func (d *Dispatcher) handleGetIpsecVpnStatus(req json.RawMessage) (interface{}, error) {
	return nil, fmt.Errorf("ipsec vpn is not supported yet")
}

func (d *Dispatcher) handleGetVpnRoutes(req json.RawMessage) (interface{}, error) {
	var payload struct {
		Data struct {
			Interface string `json:"interface"`
		} `json:"data"`
	}
	_ = json.Unmarshal(req, &payload)

	iface := payload.Data.Interface
	if iface == "" {
		iface = "wg0"
	}

	out, err := d.exec.Run(fmt.Sprintf("ip route show dev %s proto static", iface), 10*time.Second)
	if err != nil && strings.TrimSpace(out) == "" {
		return nil, err
	}

	return map[string]interface{}{
		"interface": iface,
		"routes":    parseRouteTable(out),
	}, nil
}

func (d *Dispatcher) handleSetVpnRoutes(req json.RawMessage) (interface{}, error) {
	var payload struct {
		Data struct {
			Interface string          `json:"interface"`
			Mode      string          `json:"mode"`
			Routes    json.RawMessage `json:"routes"`
		} `json:"data"`
	}
	if err := json.Unmarshal(req, &payload); err != nil {
		log.Printf("handleSetVpnRoutes: unmarshal failed: %v", err)
		return nil, err
	}

	iface := payload.Data.Interface
	if iface == "" {
		iface = "wg0"
	}
	mode := payload.Data.Mode
	if mode == "" {
		mode = "selective"
	}

	log.Printf(
		"handleSetVpnRoutes: start interface=%s mode=%s raw_routes_bytes=%d",
		iface,
		mode,
		len(payload.Data.Routes),
	)

	if mode != "selective" {
		log.Printf("handleSetVpnRoutes: unsupported mode interface=%s mode=%s", iface, mode)
		return nil, fmt.Errorf("unsupported mode: %s", mode)
	}

	isOpenWrt := d.distro != nil && d.distro.IsOpenWrt()
	if _, err := d.exec.Run(fmt.Sprintf("ip route flush dev %s proto static", iface), 10*time.Second); err != nil {
		log.Printf("handleSetVpnRoutes: flush existing routes failed interface=%s err=%v", iface, err)
	} else {
		log.Printf("handleSetVpnRoutes: flushed existing routes interface=%s", iface)
	}

	added := 0
	failed := 0

	routes, err := parseRouteTargets(payload.Data.Routes)
	if err != nil {
		log.Printf("handleSetVpnRoutes: parse routes failed interface=%s err=%v", iface, err)
		return nil, err
	}
	if len(routes) == 0 {
		log.Printf("handleSetVpnRoutes: missing routes interface=%s", iface)
		return nil, fmt.Errorf("missing routes")
	}
	log.Printf("handleSetVpnRoutes: selective routes parsed interface=%s count=%d", iface, len(routes))

	for _, route := range routes {
		if _, err := d.exec.Run(fmt.Sprintf("ip route add %s dev %s proto static", route.dest, iface), 10*time.Second); err == nil {
			added++
		} else {
			failed++
			log.Printf("handleSetVpnRoutes: add selective route failed interface=%s dest=%s err=%v", iface, route.dest, err)
		}
	}

	if isOpenWrt {
		if err := d.writeOpenWrtVpnRoutesHotplugScript(iface, routes); err != nil {
			log.Printf("handleSetVpnRoutes: write hotplug script failed interface=%s err=%v", iface, err)
			return nil, err
		}
		log.Printf("handleSetVpnRoutes: wrote hotplug script interface=%s routes=%d", iface, len(routes))
	}

	log.Printf("handleSetVpnRoutes: completed interface=%s mode=%s added=%d failed=%d", iface, mode, added, failed)

	return map[string]interface{}{
		"interface": iface,
		"mode":      mode,
		"added":     added,
		"failed":    failed,
	}, nil
}

func (d *Dispatcher) writeOpenWrtVpnRoutesHotplugScript(iface string, routes []routeTarget) error {
	if d == nil || d.exec == nil {
		return fmt.Errorf("executor unavailable")
	}

	scriptPath := openWrtVpnRoutesHotplugScriptPath(iface)
	var script strings.Builder
	script.WriteString("#!/bin/sh\n")
	script.WriteString("[ \"$ACTION\" = \"ifup\" ] || exit 0\n")
	script.WriteString(fmt.Sprintf("[ \"$INTERFACE\" = \"%s\" ] || exit 0\n", iface))
	for _, route := range routes {
		script.WriteString(fmt.Sprintf("ip route replace %s dev %s proto static\n", route.dest, iface))
	}

	command := fmt.Sprintf(
		"mkdir -p /etc/hotplug.d/iface && cat <<'EOF' > %s\n%sEOF\nchmod 755 %s",
		scriptPath,
		script.String(),
		scriptPath,
	)
	_, err := d.exec.Run(command, 5*time.Second)
	return err
}

func (d *Dispatcher) deleteOpenWrtVpnRoutesHotplugScript(iface string) error {
	if d == nil || d.exec == nil {
		return fmt.Errorf("executor unavailable")
	}

	scriptPath := openWrtVpnRoutesHotplugScriptPath(iface)
	_, err := d.exec.Run(fmt.Sprintf("rm -f %s", scriptPath), 5*time.Second)
	return err
}

func openWrtVpnRoutesHotplugScriptPath(iface string) string {
	return fmt.Sprintf("/etc/hotplug.d/iface/99-clawwrt-wg-vpn-routes-%s", iface)
}

func (d *Dispatcher) handleSetVpnDomainRoutes(req json.RawMessage) (interface{}, error) {
	var payload struct {
		Data struct {
			Interface string   `json:"interface"`
			Domains   []string `json:"domains"`
		} `json:"data"`
	}
	if err := json.Unmarshal(req, &payload); err != nil {
		return nil, err
	}

	iface := strings.TrimSpace(payload.Data.Interface)
	if iface == "" {
		iface = "wg0"
	}

	domains := make([]string, 0, len(payload.Data.Domains))
	seenDomains := make(map[string]struct{}, len(payload.Data.Domains))
	for _, domain := range payload.Data.Domains {
		domain = strings.TrimSpace(domain)
		if domain == "" {
			continue
		}
		key := strings.ToLower(domain)
		if _, ok := seenDomains[key]; ok {
			continue
		}
		seenDomains[key] = struct{}{}
		domains = append(domains, domain)
	}
	if len(domains) == 0 {
		return nil, fmt.Errorf("missing domains")
	}

	resolvedRoutes := make([]string, 0)
	seenRoutes := make(map[string]struct{})
	failedDomains := make([]string, 0)

	for _, domain := range domains {
		ips, err := lookupDomainIPs(domain)
		if err != nil {
			failedDomains = append(failedDomains, domain)
			continue
		}

		addedForDomain := 0
		for _, ip := range ips {
			ipv4 := ip.To4()
			if ipv4 == nil {
				continue
			}
			route := ipv4.String() + "/32"
			if _, ok := seenRoutes[route]; ok {
				continue
			}
			if _, err := d.exec.Run(fmt.Sprintf("ip route replace %s dev %s proto static", route, iface), 10*time.Second); err != nil {
				continue
			}
			seenRoutes[route] = struct{}{}
			resolvedRoutes = append(resolvedRoutes, route)
			addedForDomain++
		}

		if addedForDomain == 0 {
			failedDomains = append(failedDomains, domain)
		}
	}

	sort.Strings(resolvedRoutes)
	if len(resolvedRoutes) == 0 {
		return nil, fmt.Errorf("no IPv4 addresses resolved from domains")
	}

	return map[string]interface{}{
		"interface":       iface,
		"domains":         domains,
		"resolved_routes": resolvedRoutes,
		"added":           len(resolvedRoutes),
		"failed":          len(failedDomains),
		"failed_domains":  failedDomains,
	}, nil
}

func (d *Dispatcher) handleDeleteVpnRoutes(req json.RawMessage) (interface{}, error) {
	var payload struct {
		Data struct {
			Interface string          `json:"interface"`
			FlushAll  bool            `json:"flush_all"`
			Routes    json.RawMessage `json:"routes"`
		} `json:"data"`
	}
	if err := json.Unmarshal(req, &payload); err != nil {
		return nil, err
	}

	iface := payload.Data.Interface
	if iface == "" {
		iface = "wg0"
	}

	deleted := 0
	failed := 0
	if payload.Data.FlushAll {
		if _, err := d.exec.Run(fmt.Sprintf("ip route flush dev %s proto static", iface), 10*time.Second); err != nil {
			failed = 1
		} else {
			deleted = -1
		}
	} else {
		routes, err := parseRouteTargets(payload.Data.Routes)
		if err != nil {
			return nil, err
		}
		if len(routes) == 0 {
			return nil, fmt.Errorf("missing routes")
		}

		for _, route := range routes {
			if _, err := d.exec.Run(fmt.Sprintf("ip route del %s dev %s proto static", route.dest, iface), 10*time.Second); err == nil {
				deleted++
			} else {
				failed++
			}
		}
	}

	_ = d.deleteOpenWrtVpnRoutesHotplugScript(iface)

	return map[string]interface{}{
		"interface": iface,
		"deleted":   deleted,
		"failed":    failed,
		"flush_all": payload.Data.FlushAll,
	}, nil
}
