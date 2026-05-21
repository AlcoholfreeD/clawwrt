package handler

import (
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
	"time"
)

type XfrpcCommonConfig struct {
	Enabled    string `json:"enabled"`
	LogLevel   string `json:"loglevel"`
	ServerAddr string `json:"server_addr"`
	ServerPort string `json:"server_port"`
	Token      string `json:"token"`
}

type XfrpcTcpServiceConfig struct {
	Name       string `json:"name"`
	Enabled    string `json:"enabled"`
	LocalIp    string `json:"local_ip"`
	LocalPort  string `json:"local_port"`
	RemotePort string `json:"remote_port"`
	StartTime  string `json:"start_time"`
	EndTime    string `json:"end_time"`
}

var xfrpcServiceNamePattern = regexp.MustCompile(`^[A-Za-z0-9_]+$`)

func validateXfrpcServiceName(name string) error {
	if name == "" {
		return fmt.Errorf("tcp service name is required")
	}
	if !xfrpcServiceNamePattern.MatchString(name) {
		return fmt.Errorf("invalid tcp service name %q: only letters, numbers, and underscore are allowed", name)
	}
	return nil
}

func (d *Dispatcher) handleSetXfrpcCommon(req json.RawMessage) (interface{}, error) {
	var payload struct {
		Data XfrpcCommonConfig `json:"data"`
	}
	if err := json.Unmarshal(req, &payload); err != nil {
		return nil, err
	}
	cfg := payload.Data

	if strings.TrimSpace(cfg.ServerAddr) == "" {
		return nil, fmt.Errorf("server_addr is required")
	}
	if strings.TrimSpace(cfg.ServerPort) == "" {
		return nil, fmt.Errorf("server_port is required")
	}
	if strings.TrimSpace(cfg.Token) == "" {
		return nil, fmt.Errorf("token is required")
	}

	config := "xfrpc"
	section := "common"

	// Ensure section exists. Avoid delete-and-recreate to prevent dropping existing keys on partial failures.
	err := d.uci.Set(config, section, "", "xfrpc")
	if err != nil {
		return nil, fmt.Errorf("failed to create xfrpc common section: %v", err)
	}

	if cfg.Enabled != "" {
		d.uci.Set(config, section, "enabled", cfg.Enabled)
	}
	if cfg.LogLevel != "" {
		d.uci.Set(config, section, "loglevel", cfg.LogLevel)
	}
	if cfg.ServerAddr != "" {
		d.uci.Set(config, section, "server_addr", cfg.ServerAddr)
	}
	if cfg.ServerPort != "" {
		d.uci.Set(config, section, "server_port", cfg.ServerPort)
	}
	if cfg.Token != "" {
		d.uci.Set(config, section, "token", cfg.Token)
	}

	if err := d.uci.Commit(config); err != nil {
		return nil, err
	}

	return "ok", nil
}

func (d *Dispatcher) handleAddXfrpcTcpService(req json.RawMessage) (interface{}, error) {
	var payload struct {
		Data XfrpcTcpServiceConfig `json:"data"`
	}
	if err := json.Unmarshal(req, &payload); err != nil {
		return nil, err
	}
	cfg := payload.Data

	if err := validateXfrpcServiceName(cfg.Name); err != nil {
		return nil, err
	}

	config := "xfrpc"
	section := cfg.Name

	// Create section of type 'tcp'
	_ = d.uci.Delete(config, section, "")
	err := d.uci.Set(config, section, "", "tcp")
	if err != nil {
		return nil, fmt.Errorf("failed to create xfrpc tcp section: %v", err)
	}

	if cfg.Enabled != "" {
		d.uci.Set(config, section, "enabled", cfg.Enabled)
	}
	if cfg.LocalIp != "" {
		d.uci.Set(config, section, "local_ip", cfg.LocalIp)
	}
	if cfg.LocalPort != "" {
		d.uci.Set(config, section, "local_port", cfg.LocalPort)
	}
	if cfg.RemotePort != "" {
		d.uci.Set(config, section, "remote_port", cfg.RemotePort)
	}
	if cfg.StartTime != "" {
		d.uci.Set(config, section, "start_time", cfg.StartTime)
	}
	if cfg.EndTime != "" {
		d.uci.Set(config, section, "end_time", cfg.EndTime)
	}

	if err := d.uci.Commit(config); err != nil {
		return nil, err
	}

	return "ok", nil
}

func (d *Dispatcher) handleGetXfrpcCommonConfig(req json.RawMessage) (interface{}, error) {
	config := "xfrpc"

	// Get common config
	common := make(map[string]string)
	keys := []string{"enabled", "loglevel", "server_addr", "server_port", "token"}
	for _, k := range keys {
		val, _ := d.uci.Get(config, "common", k)
		common[k] = val
	}

	return common, nil
}

func (d *Dispatcher) handleRestartXfrpc(req json.RawMessage) (interface{}, error) {
	out, err := d.exec.Run("/etc/init.d/xfrpc restart", 20*time.Second)
	trimmedOut := strings.TrimSpace(out)
	if err != nil {
		if trimmedOut != "" {
			return nil, fmt.Errorf("failed to restart xfrpc: %v (output: %s)", err, trimmedOut)
		}
		return nil, fmt.Errorf("failed to restart xfrpc: %v", err)
	}

	return map[string]interface{}{
		"status": "ok",
		"output": trimmedOut,
	}, nil
}

func (d *Dispatcher) handleGetXfrpcTcpService(req json.RawMessage) (interface{}, error) {
	var payload struct {
		Data struct {
			Name string `json:"name"`
		} `json:"data"`
	}
	if err := json.Unmarshal(req, &payload); err != nil {
		return nil, err
	}
	params := payload.Data

	config := "xfrpc"
	sections, err := d.uci.GetSections(config, "tcp")
	if err != nil {
		return nil, err
	}
	keys := []string{"enabled", "local_ip", "local_port", "remote_port", "start_time", "end_time"}

	if params.Name == "" {
		services := make([]map[string]string, 0, len(sections))
		for _, sec := range sections {
			svc := map[string]string{"name": sec}
			for _, k := range keys {
				val, _ := d.uci.Get(config, sec, k)
				svc[k] = val
			}
			services = append(services, svc)
		}
		return services, nil
	}

	if err := validateXfrpcServiceName(params.Name); err != nil {
		return nil, err
	}

	found := false
	for _, sec := range sections {
		if sec == params.Name {
			found = true
			break
		}
	}
	if !found {
		return nil, fmt.Errorf("tcp service '%s' not found", params.Name)
	}

	svc := make(map[string]string)
	svc["name"] = params.Name
	for _, k := range keys {
		val, _ := d.uci.Get(config, params.Name, k)
		svc[k] = val
	}
	return svc, nil
}

func (d *Dispatcher) handleDelXfrpcTcpService(req json.RawMessage) (interface{}, error) {
	var payload struct {
		Data struct {
			Name string `json:"name"`
		} `json:"data"`
	}
	if err := json.Unmarshal(req, &payload); err != nil {
		return nil, err
	}
	params := payload.Data

	config := "xfrpc"
	sections, err := d.uci.GetSections(config, "tcp")
	if err != nil {
		return nil, err
	}

	if params.Name == "" {
		// Delete all TCP services
		for _, sec := range sections {
			_ = d.uci.Delete(config, sec, "")
		}
		if err := d.uci.Commit(config); err != nil {
			return nil, err
		}
		return "ok", nil
	}
	if err := validateXfrpcServiceName(params.Name); err != nil {
		return nil, err
	}

	found := false
	for _, sec := range sections {
		if sec == params.Name {
			found = true
			break
		}
	}
	if !found {
		return nil, fmt.Errorf("tcp service '%s' not found", params.Name)
	}

	if err := d.uci.Delete(config, params.Name, ""); err != nil {
		return nil, err
	}

	if err := d.uci.Commit(config); err != nil {
		return nil, err
	}

	return "ok", nil
}

func (d *Dispatcher) handleDisableXfrpcTcpService(req json.RawMessage) (interface{}, error) {
	var payload struct {
		Data struct {
			Name string `json:"name"`
		} `json:"data"`
	}
	if err := json.Unmarshal(req, &payload); err != nil {
		return nil, err
	}
	params := payload.Data
	if err := validateXfrpcServiceName(params.Name); err != nil {
		return nil, err
	}

	config := "xfrpc"
	sections, err := d.uci.GetSections(config, "tcp")
	if err != nil {
		return nil, err
	}
	found := false
	for _, sec := range sections {
		if sec == params.Name {
			found = true
			break
		}
	}
	if !found {
		return nil, fmt.Errorf("tcp service '%s' not found", params.Name)
	}

	if err := d.uci.Set(config, params.Name, "enabled", "0"); err != nil {
		return nil, err
	}

	if err := d.uci.Commit(config); err != nil {
		return nil, err
	}

	return "ok", nil
}

func (d *Dispatcher) handleDisableXfrpcService(req json.RawMessage) (interface{}, error) {
	config := "xfrpc"
	if err := d.uci.Set(config, "common", "enabled", "0"); err != nil {
		return nil, err
	}

	if err := d.uci.Commit(config); err != nil {
		return nil, err
	}

	return "ok", nil
}

func (d *Dispatcher) handleGetAllXfrpcTcpServices(req json.RawMessage) (interface{}, error) {
	config := "xfrpc"
	sections, err := d.uci.GetSections(config, "tcp")
	if err != nil {
		return nil, err
	}
	return sections, nil
}

