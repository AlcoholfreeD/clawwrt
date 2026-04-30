package handler

import (
	"encoding/json"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"
)

type routeTarget struct {
	dest string
}

// toStringSlice converts a JSON-decoded value to []string if it is a slice,
// returning (nil, false) for scalar values. This is used to distinguish UCI
// list fields (e.g. allowed_ips, addresses) from plain option fields so that
// list entries are written with uci add_list instead of uci set.
func toStringSlice(v interface{}) ([]string, bool) {
	arr, ok := v.([]interface{})
	if !ok {
		return nil, false
	}
	out := make([]string, 0, len(arr))
	for _, item := range arr {
		out = append(out, fmt.Sprintf("%v", item))
	}
	return out, true
}

func parseUCIShowSection(out string) map[string]interface{} {
	res := make(map[string]interface{})
	lines := strings.Split(out, "\n")
	for _, line := range lines {
		parts := strings.SplitN(line, "=", 2)
		if len(parts) != 2 {
			continue
		}

		keyParts := strings.Split(parts[0], ".")
		if len(keyParts) < 3 {
			continue
		}

		key := keyParts[2]
		val := strings.Trim(parts[1], "'")
		res[key] = val
	}
	return res
}

func asStringMap(raw map[string]interface{}) map[string]string {
	out := make(map[string]string, len(raw))
	for k, v := range raw {
		out[k] = fmt.Sprintf("%v", v)
	}
	return out
}

func parseQuotedKVFile(content string) map[string]string {
	result := make(map[string]string)
	for _, line := range strings.Split(content, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}

		parts := strings.SplitN(line, "=", 2)
		if len(parts) != 2 {
			continue
		}

		result[parts[0]] = strings.Trim(parts[1], "'")
	}
	return result
}

func formatDurationCompact(d time.Duration) string {
	if d < 0 {
		d = 0
	}

	total := int64(d.Seconds())
	days := total / 86400
	total %= 86400
	hours := total / 3600
	total %= 3600
	minutes := total / 60
	seconds := total % 60

	parts := make([]string, 0, 4)
	if days > 0 {
		parts = append(parts, fmt.Sprintf("%dd", days))
	}
	if hours > 0 || len(parts) > 0 {
		parts = append(parts, fmt.Sprintf("%dh", hours))
	}
	if minutes > 0 || len(parts) > 0 {
		parts = append(parts, fmt.Sprintf("%dm", minutes))
	}
	parts = append(parts, fmt.Sprintf("%ds", seconds))
	return strings.Join(parts, " ")
}

func normalizeCIDR(dest string) string {
	dest = strings.TrimSpace(dest)
	if dest == "" {
		return ""
	}
	if strings.Contains(dest, "/") {
		return dest
	}
	if strings.Contains(dest, ":") {
		return dest + "/128"
	}
	return dest + "/32"
}

func parseRouteTargets(raw json.RawMessage) ([]routeTarget, error) {
	var stringsOnly []string
	if err := json.Unmarshal(raw, &stringsOnly); err == nil {
		out := make([]routeTarget, 0, len(stringsOnly))
		for _, v := range stringsOnly {
			if normalized := normalizeCIDR(v); normalized != "" {
				out = append(out, routeTarget{dest: normalized})
			}
		}
		return out, nil
	}

	var objects []map[string]interface{}
	if err := json.Unmarshal(raw, &objects); err == nil {
		out := make([]routeTarget, 0, len(objects))
		for _, item := range objects {
			dest := ""
			if v, ok := item["destination"].(string); ok {
				dest = v
			} else if v, ok := item["dest"].(string); ok {
				dest = v
			}
			if normalized := normalizeCIDR(dest); normalized != "" {
				out = append(out, routeTarget{dest: normalized})
			}
		}
		return out, nil
	}

	return nil, fmt.Errorf("invalid route list")
}

func parseRouteTable(out string) []string {
	routes := make([]string, 0)
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) > 0 {
			routes = append(routes, fields[0])
		}
	}
	sort.Strings(routes)
	return routes
}

func atoiDefault(s string, fallback int) int {
	if v, err := strconv.Atoi(strings.TrimSpace(s)); err == nil {
		return v
	}
	return fallback
}

// parseWireguardConf parses a wg-quick style WireGuard config into an interface map and peer list.
func parseWireguardConf(content string) (map[string]interface{}, []map[string]interface{}) {
	iface := make(map[string]interface{})
	var peers []map[string]interface{}

	var current *map[string]interface{}
	for _, line := range strings.Split(content, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}

		if strings.HasPrefix(line, "[Interface]") {
			m := make(map[string]interface{})
			iface = m
			current = &m
			continue
		}
		if strings.HasPrefix(line, "[Peer]") {
			m := make(map[string]interface{})
			peers = append(peers, m)
			current = &m
			continue
		}

		if current == nil {
			continue
		}

		parts := strings.SplitN(line, "=", 2)
		if len(parts) != 2 {
			continue
		}
		key := strings.TrimSpace(parts[0])
		val := strings.TrimSpace(parts[1])
		(*current)[key] = val
	}

	if peers == nil {
		peers = make([]map[string]interface{}, 0)
	}
	return iface, peers
}

// buildWireguardConf builds a wg-quick style config string from an interface map and peer list.
func buildWireguardConf(iface map[string]interface{}, peers []map[string]interface{}) string {
	var sb strings.Builder

	sb.WriteString("[Interface]\n")
	// Order keys for consistency: PrivateKey, Address, ListenPort, DNS, MTU
	for _, key := range []string{"PrivateKey", "Address", "ListenPort", "DNS", "MTU"} {
		if v, ok := iface[key]; ok && v != "" {
			sb.WriteString(fmt.Sprintf("%s = %s\n", key, v))
		}
	}
	// Append any remaining keys not in the standard order
	for k, v := range iface {
		if k == "PrivateKey" || k == "Address" || k == "ListenPort" || k == "DNS" || k == "MTU" ||
			k == "_name" || k == "_type" || k == "proto" {
			continue
		}
		if v != "" {
			sb.WriteString(fmt.Sprintf("%s = %s\n", k, v))
		}
	}

	for _, peer := range peers {
		sb.WriteString("\n[Peer]\n")
		for _, key := range []string{"PublicKey", "PresharedKey", "Endpoint", "PersistentKeepalive"} {
			if v, ok := peer[key]; ok && v != "" {
				sb.WriteString(fmt.Sprintf("%s = %s\n", key, v))
			}
		}
		// AllowedIPs can have multiple values
		if allowedIPs, ok := peer["allowed_ips"]; ok {
			switch v := allowedIPs.(type) {
			case string:
				if v != "" {
					for _, ip := range strings.Split(v, ",") {
						ip = strings.TrimSpace(ip)
						if ip != "" {
							sb.WriteString(fmt.Sprintf("AllowedIPs = %s\n", ip))
						}
					}
				}
			case []interface{}:
				for _, ip := range v {
					if s, ok := ip.(string); ok && s != "" {
						sb.WriteString(fmt.Sprintf("AllowedIPs = %s\n", s))
					}
				}
			}
		}
		// Append any remaining peer keys
		for k, v := range peer {
			if k == "PublicKey" || k == "PresharedKey" || k == "Endpoint" ||
				k == "PersistentKeepalive" || k == "allowed_ips" ||
				k == "_name" || k == "_type" || k == "interface" {
				continue
			}
			if v != "" {
				sb.WriteString(fmt.Sprintf("%s = %s\n", k, v))
			}
		}
	}

	return sb.String()
}
