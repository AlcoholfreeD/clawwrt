package transport

import (
	"context"
	"fmt"
	"strings"

	"github.com/liudf0716/clawwrt/internal/config"
)

type Client interface {
	Run(ctx context.Context) error
}

func NewClient(cfg *config.Config, d Dispatcher) (Client, error) {
	switch strings.ToLower(cfg.Protocol) {
	case "", "websocket", "ws":
		return NewWSClient(cfg, d), nil
	case "mqtt":
		return NewMQTTClient(cfg, d), nil
	default:
		return nil, fmt.Errorf("unsupported transport protocol: %s", cfg.Protocol)
	}
}
