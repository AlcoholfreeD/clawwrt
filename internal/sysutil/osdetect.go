package sysutil

import (
	"os"
	"strings"
)

// Distro represents the detected Linux distribution.
type Distro string

const (
	DistroOpenWrt Distro = "openwrt"
	DistroUbuntu  Distro = "ubuntu"
	DistroCentOS  Distro = "centos"
	DistroUnknown Distro = "unknown"
)

// DistroInfo holds detected distribution details.
type DistroInfo struct {
	ID      Distro
	IDLike  string // parent distro, e.g. ubuntu for Linux Mint
	Version string
	Name    string // human-readable name
}

// DetectDistro identifies the Linux distribution by checking
// well-known release info files in order of priority.
func DetectDistro() *DistroInfo {
	// 1. OpenWrt: /etc/openwrt_release (unique to OpenWrt)
	if data, err := os.ReadFile("/etc/openwrt_release"); err == nil {
		info := parseKVFile(string(data))
		return &DistroInfo{
			ID:      DistroOpenWrt,
			Version: info["DISTRIB_RELEASE"],
			Name:    info["DISTRIB_DESCRIPTION"],
		}
	}

	// 2. Standard /etc/os-release (Ubuntu, CentOS, Debian, etc.)
	if data, err := os.ReadFile("/etc/os-release"); err == nil {
		info := parseKVFile(string(data))
		id := strings.ToLower(strings.TrimSpace(info["ID"]))
		idLike := strings.ToLower(strings.TrimSpace(info["ID_LIKE"]))
		version := strings.TrimSpace(info["VERSION_ID"])
		name := strings.TrimSpace(info["PRETTY_NAME"])

		d := mapDistro(id, idLike)
		return &DistroInfo{
			ID:      d,
			IDLike:  idLike,
			Version: version,
			Name:    name,
		}
	}

	// 3. Legacy /etc/redhat-release (older CentOS/RHEL)
	if data, err := os.ReadFile("/etc/redhat-release"); err == nil {
		content := strings.ToLower(string(data))
		if strings.Contains(content, "centos") {
			return &DistroInfo{ID: DistroCentOS, Name: strings.TrimSpace(string(data))}
		}
		return &DistroInfo{ID: DistroCentOS, Name: strings.TrimSpace(string(data))}
	}

	return &DistroInfo{ID: DistroUnknown}
}

// IsOpenWrt returns true if the system is detected as OpenWrt.
func (d *DistroInfo) IsOpenWrt() bool {
	return d.ID == DistroOpenWrt
}

// parseKVFile parses KEY="VALUE" or KEY=VALUE format files.
func parseKVFile(content string) map[string]string {
	result := make(map[string]string)
	for _, line := range strings.Split(content, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		parts := strings.SplitN(line, "=", 2)
		if len(parts) != 2 {
			continue
		}
		key := strings.TrimSpace(parts[0])
		val := strings.Trim(parts[1], "\"'")
		result[key] = val
	}
	return result
}

// mapDistro maps ID/ID_LIKE to a known Distro constant.
func mapDistro(id, idLike string) Distro {
	known := map[Distro]bool{
		DistroUbuntu: true,
		DistroCentOS: true,
	}

	// Direct match
	if known[Distro(id)] {
		return Distro(id)
	}

	// Match via ID_LIKE (e.g. "ubuntu" for Linux Mint, "rhel fedora" for CentOS Stream)
	for _, parent := range strings.Fields(idLike) {
		if known[Distro(parent)] {
			return Distro(parent)
		}
	}

	return DistroUnknown
}
