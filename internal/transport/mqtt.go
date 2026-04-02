package transport

import (
	"context"
	"fmt"

	"github.com/liudf0716/clawwrt/internal/config"
)

// MQTTClient is a placeholder for future MQTT parity with apfree-wifidog.
type MQTTClient struct {
	cfg *config.Config
}

func NewMQTTClient(cfg *config.Config, _ Dispatcher) *MQTTClient {
	return &MQTTClient{cfg: cfg}
}

func (c *MQTTClient) Run(ctx context.Context) error {
	select {
	case <-ctx.Done():
		return ctx.Err()
	default:
	}

	return fmt.Errorf("mqtt transport is not implemented yet")
}
