package handler

import (
	"encoding/json"
	"fmt"
	"net"
	"strings"
	"time"
)

// netmaskToPrefixLen converts a dotted-decimal netmask (e.g. "255.255.255.0")
// to a prefix length (e.g. 24). Returns an error if the string is not a valid
// IPv4 netmask.
func netmaskToPrefixLen(netmask string) (int, error) {
	ip := net.ParseIP(netmask)
	if ip == nil {
		return 0, fmt.Errorf("invalid netmask: %s", netmask)
	}
	ip4 := ip.To4()
	if ip4 == nil {
		return 0, fmt.Errorf("not an IPv4 netmask: %s", netmask)
	}
	ones, bits := net.IPMask(ip4).Size()
	if bits == 0 {
		return 0, fmt.Errorf("non-contiguous netmask: %s", netmask)
	}
	return ones, nil
}

// prefixLenToNetmask converts a prefix length (e.g. 24) to a dotted-decimal
// netmask string (e.g. "255.255.255.0").
func prefixLenToNetmask(prefix int) string {
	mask := net.CIDRMask(prefix, 32)
	return fmt.Sprintf("%d.%d.%d.%d", mask[0], mask[1], mask[2], mask[3])
}

// networkAddress computes the network address for a given host IP and prefix length.
func networkAddress(ipStr string, prefix int) string {
	ip := net.ParseIP(ipStr)
	if ip == nil {
		return ipStr
	}
	ip4 := ip.To4()
	if ip4 == nil {
		return ipStr
	}
	masked := ip4.Mask(net.CIDRMask(prefix, 32))
	return masked.String()
}

// handleGetBrLan returns the current br-lan (LAN) IP address, netmask, and
// computed CIDR for the router.
func (d *Dispatcher) handleGetBrLan(req json.RawMessage) (interface{}, error) {
	ipaddr, _ := d.uci.Get("network", "lan", "ipaddr")
	netmask, _ := d.uci.Get("network", "lan", "netmask")

	ipaddr = strings.TrimSpace(ipaddr)
	netmask = strings.TrimSpace(netmask)

	if ipaddr == "" {
		return nil, fmt.Errorf("br-lan ipaddr not found in UCI (network.lan.ipaddr)")
	}

	// Default netmask when not explicitly set.
	if netmask == "" {
		netmask = "255.255.255.0"
	}

	prefix, err := netmaskToPrefixLen(netmask)
	if err != nil {
		return nil, fmt.Errorf("invalid br-lan netmask %q: %w", netmask, err)
	}

	netAddr := networkAddress(ipaddr, prefix)
	cidr := fmt.Sprintf("%s/%d", netAddr, prefix)

	return map[string]interface{}{
		"ipaddr":  ipaddr,
		"netmask": netmask,
		"prefix":  prefix,
		"cidr":    cidr,
	}, nil
}

// handleSetBrLan updates the br-lan LAN interface IP address and optional
// netmask, then commits and reloads the network configuration.
//
// ⚠️ This operation changes the router's LAN subnet. All connected LAN clients
// will lose their current IP leases. This should only be called when the user
// has explicitly confirmed the change.
func (d *Dispatcher) handleSetBrLan(req json.RawMessage) (interface{}, error) {
	var payload struct {
		Ipaddr  string `json:"ipaddr"`
		Netmask string `json:"netmask"`
		// prefix_len is an alternative to netmask; takes precedence if both provided.
		PrefixLen *int `json:"prefix_len"`
	}
	if err := json.Unmarshal(req, &payload); err != nil {
		return nil, fmt.Errorf("invalid request: %w", err)
	}

	ipaddr := strings.TrimSpace(payload.Ipaddr)
	if ipaddr == "" {
		return nil, fmt.Errorf("ipaddr is required")
	}
	if net.ParseIP(ipaddr) == nil {
		return nil, fmt.Errorf("invalid ipaddr: %q", ipaddr)
	}

	// Resolve netmask: prefix_len takes priority, then netmask field, then default /24.
	var prefix int
	switch {
	case payload.PrefixLen != nil:
		p := *payload.PrefixLen
		if p < 1 || p > 30 {
			return nil, fmt.Errorf("prefix_len must be between 1 and 30, got %d", p)
		}
		prefix = p
	case payload.Netmask != "":
		var err error
		prefix, err = netmaskToPrefixLen(strings.TrimSpace(payload.Netmask))
		if err != nil {
			return nil, fmt.Errorf("invalid netmask %q: %w", payload.Netmask, err)
		}
	default:
		prefix = 24
	}
	netmask := prefixLenToNetmask(prefix)

	if err := d.uci.Set("network", "lan", "ipaddr", ipaddr); err != nil {
		return nil, fmt.Errorf("uci set network.lan.ipaddr failed: %w", err)
	}
	if err := d.uci.Set("network", "lan", "netmask", netmask); err != nil {
		return nil, fmt.Errorf("uci set network.lan.netmask failed: %w", err)
	}
	if err := d.uci.Commit("network"); err != nil {
		return nil, fmt.Errorf("uci commit network failed: %w", err)
	}

	// Reload network in background; the LAN IP change takes effect after reload.
	go func() {
		time.Sleep(200 * time.Millisecond)
		_, _ = d.exec.Run("/etc/init.d/network reload", 30*time.Second)
	}()

	netAddr := networkAddress(ipaddr, prefix)
	cidr := fmt.Sprintf("%s/%d", netAddr, prefix)

	return map[string]interface{}{
		"ipaddr":   ipaddr,
		"netmask":  netmask,
		"prefix":   prefix,
		"cidr":     cidr,
		"reloaded": true,
	}, nil
}
