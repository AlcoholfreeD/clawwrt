package config

import (
	"flag"
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"strings"
)

type Config struct {
	ServerAddr        string
	ServerPort        int
	WSPath            string
	UseSSL            bool
	TLSSkipVerify     bool
	TLSCAFile         string
	TLSServerName     string
	Protocol          string
	Token             string
	DeviceID          string
	HeartbeatInterval int
	LogLevel          string
	Daemon            bool
	ShowVersion       bool
}

func New() *Config {
	return &Config{
		ServerAddr:        "127.0.0.1",
		ServerPort:        8001,
		WSPath:            "/ws/clawwrt",
		UseSSL:            false,
		TLSSkipVerify:     false,
		Protocol:          "websocket",
		HeartbeatInterval: 60,
		LogLevel:          "info",
		ShowVersion:       false,
	}
}

func (c *Config) Load() error {
	// 1. First, set defaults from UCI if possible
	c.loadFromUCI()

	// 2. Override with command line flags
	c.loadFromFlags()

	// 3. Auto-detect DeviceID if empty
	if c.DeviceID == "" {
		c.DeviceID = getDeviceID()
	}

	return nil
}

func (c *Config) loadFromUCI() {
	// Helper to get UCI option
	getUCIOption := func(section, option string) string {
		cmd := exec.Command("uci", "-q", "get", "clawwrt."+section+"."+option)
		out, err := cmd.Output()
		if err != nil {
			return ""
		}
		return strings.TrimSpace(string(out))
	}

	if val := getUCIOption("main", "server_addr"); val != "" {
		c.ServerAddr = val
	}
	if val := getUCIOption("main", "server_port"); val != "" {
		if p, err := strconv.Atoi(val); err == nil {
			c.ServerPort = p
		}
	}
	if val := getUCIOption("main", "ws_path"); val != "" {
		c.WSPath = val
	}
	if val := getUCIOption("main", "use_ssl"); val != "" {
		c.UseSSL = val == "1" || val == "on" || val == "true"
	}
	if val := getUCIOption("main", "tls_skip_verify"); val != "" {
		c.TLSSkipVerify = val == "1" || val == "on" || val == "true"
	}
	if val := getUCIOption("main", "tls_ca_file"); val != "" {
		c.TLSCAFile = val
	}
	if val := getUCIOption("main", "tls_server_name"); val != "" {
		c.TLSServerName = val
	}
	if val := getUCIOption("main", "protocol"); val != "" {
		c.Protocol = strings.ToLower(val)
	}
	if val := getUCIOption("main", "token"); val != "" {
		c.Token = val
	}
	if val := getUCIOption("main", "device_id"); val != "" {
		c.DeviceID = val
	}
	if val := getUCIOption("main", "heartbeat_interval"); val != "" {
		if i, err := strconv.Atoi(val); err == nil {
			c.HeartbeatInterval = i
		}
	}
	if val := getUCIOption("main", "log_level"); val != "" {
		c.LogLevel = val
	}
}

func (c *Config) loadFromFlags() {
	var (
		serverAddr = flag.String("a", c.ServerAddr, "Server Address")
		serverPort = flag.Int("p", c.ServerPort, "Server Port")
		wsPath     = flag.String("path", c.WSPath, "WebSocket Path")
		useSSL     = flag.Bool("ssl", c.UseSSL, "Use SSL")
		tlsSkip    = flag.Bool("tls-skip-verify", c.TLSSkipVerify, "Skip TLS certificate verification")
		tlsCAFile  = flag.String("tls-ca-file", c.TLSCAFile, "CA certificate file for TLS verification")
		tlsServer  = flag.String("tls-server-name", c.TLSServerName, "TLS server name override")
		protocol   = flag.String("protocol", c.Protocol, "Transport protocol: websocket or mqtt")
		token      = flag.String("t", c.Token, "Auth Token")
		deviceID   = flag.String("id", c.DeviceID, "Device ID")
		hbInterval = flag.Int("hb", c.HeartbeatInterval, "Heartbeat Interval")
		logLevel   = flag.String("l", c.LogLevel, "Log Level")
		daemon     = flag.Bool("d", c.Daemon, "Run as daemon")
		version    = flag.Bool("v", false, "Show version")
		versionL   = flag.Bool("version", false, "Show version")
	)

	if !flag.Parsed() {
		flag.Parse()
	}

	c.ServerAddr = *serverAddr
	c.ServerPort = *serverPort
	c.WSPath = *wsPath
	c.UseSSL = *useSSL
	c.TLSSkipVerify = *tlsSkip
	c.TLSCAFile = strings.TrimSpace(*tlsCAFile)
	c.TLSServerName = strings.TrimSpace(*tlsServer)
	c.Protocol = strings.ToLower(*protocol)
	c.Token = *token
	c.DeviceID = *deviceID
	c.HeartbeatInterval = *hbInterval
	c.LogLevel = *logLevel
	c.Daemon = *daemon
	c.ShowVersion = *version || *versionL

	if err := c.Validate(); err != nil {
		fmt.Fprintf(os.Stderr, "invalid configuration: %v\n", err)
		os.Exit(2)
	}
}

func (c *Config) Validate() error {
	if !c.UseSSL {
		return nil
	}
	if c.TLSCAFile != "" {
		if _, err := os.Stat(c.TLSCAFile); err != nil {
			return fmt.Errorf("tls_ca_file: %w", err)
		}
	}
	return nil
}

func getDeviceID() string {
	// Try br-lan first
	if id := getMAC("br-lan"); id != "" {
		return id
	}
	// Then eth0
	if id := getMAC("eth0"); id != "" {
		return id
	}
	return "unknown"
}

func getMAC(iface string) string {
	path := "/sys/class/net/" + iface + "/address"
	data, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	mac := strings.TrimSpace(string(data))
	return strings.ReplaceAll(strings.ToLower(mac), ":", "")
}
