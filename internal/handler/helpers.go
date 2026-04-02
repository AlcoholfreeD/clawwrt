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
