package handler

import (
	"encoding/json"
	"fmt"
	"github.com/showwin/speedtest-go/speedtest"
)

func (d *Dispatcher) handleGetSpeedtestServers(req json.RawMessage) (interface{}, error) {
	var client = speedtest.New()
	serverList, err := client.FetchServers()
	if err != nil {
		return nil, err
	}

	result := make([]map[string]interface{}, 0)
	for _, s := range serverList {
		result = append(result, map[string]interface{}{
			"id":      s.ID,
			"name":    s.Name,
			"country": s.Country,
			"sponsor": s.Sponsor,
			"host":    s.Host,
		})
	}

	return result, nil
}

func (d *Dispatcher) handleRunSpeedtest(req json.RawMessage) (interface{}, error) {
	var payload struct {
		Data struct {
			ServerID string `json:"server_id"`
		} `json:"data"`
	}
	_ = json.Unmarshal(req, &payload)
	p := payload.Data

	var client = speedtest.New()
	serverList, err := client.FetchServers()
	if err != nil {
		return nil, err
	}

	var targets []*speedtest.Server
	if p.ServerID != "" {
		for _, s := range serverList {
			if s.ID == p.ServerID {
				targets = append(targets, s)
				break
			}
		}
		if len(targets) == 0 {
			return nil, fmt.Errorf("server not found: %s", p.ServerID)
		}
	} else {
		// Find best servers by latency
		targets, err = serverList.FindServer([]int{})
		if err != nil {
			return nil, err
		}
	}

	if len(targets) == 0 {
		return nil, fmt.Errorf("no available servers found")
	}

	// For standard speedtest, we usually pick the first target (best)
	s := targets[0]
	err = s.PingTest(nil)
	if err != nil {
		return nil, fmt.Errorf("ping test failed: %v", err)
	}

	err = s.DownloadTest()
	if err != nil {
		return nil, fmt.Errorf("download test failed: %v", err)
	}

	err = s.UploadTest()
	if err != nil {
		return nil, fmt.Errorf("upload test failed: %v", err)
	}

	return map[string]interface{}{
		"server_id":   s.ID,
		"server_name": s.Name,
		"sponsor":     s.Sponsor,
		"latency":     s.Latency.String(),
		"download":    s.DLSpeed.Mbps(),
		"upload":      s.ULSpeed.Mbps(),
		"unit":        "Mbps",
	}, nil
}
