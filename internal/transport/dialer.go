package transport

import (
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"os"

	"github.com/gorilla/websocket"
	"github.com/liudf0716/clawwrt/internal/config"
)

func newWebSocketDialer(cfg *config.Config) (*websocket.Dialer, error) {
	dialer := websocket.DefaultDialer
	if !cfg.UseSSL {
		return dialer, nil
	}

	tlsConfig := &tls.Config{
		InsecureSkipVerify: cfg.TLSSkipVerify,
	}
	if cfg.TLSServerName != "" {
		tlsConfig.ServerName = cfg.TLSServerName
	}
	if cfg.TLSCAFile != "" {
		caCert, err := os.ReadFile(cfg.TLSCAFile)
		if err != nil {
			return nil, fmt.Errorf("read tls ca file: %w", err)
		}
		pool, err := x509.SystemCertPool()
		if err != nil || pool == nil {
			pool = x509.NewCertPool()
		}
		if !pool.AppendCertsFromPEM(caCert) {
			return nil, fmt.Errorf("parse tls ca file: no certificates found")
		}
		tlsConfig.RootCAs = pool
	}

	cloneValue := *dialer
	clone := &cloneValue
	clone.TLSClientConfig = tlsConfig
	return clone, nil
}