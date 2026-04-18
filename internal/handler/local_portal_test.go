package handler

import (
	"testing"

	"github.com/liudf0716/clawwrt/internal/sysutil"
)

func TestResolveLocalPortalURL(t *testing.T) {
	tests := []struct {
		name   string
		config map[string]string
		want   string
	}{
		{
			name: "uses https when ssl enabled",
			config: map[string]string{
				"server_addr": "portal.example.com",
				"server_port": "8443",
				"use_ssl":     "1",
			},
			want: "https://portal.example.com:8443/page.html",
		},
		{
			name:   "falls back to defaults when config is empty",
			config: map[string]string{},
			want:   "http://127.0.0.1:8001/page.html",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := resolveLocalPortalURL(func(_ string, _ string, option string) (string, error) {
				if value, ok := tt.config[option]; ok {
					return value, nil
				}
				return "", nil
			})
			if got != tt.want {
				t.Fatalf("unexpected portal URL: got %q want %q", got, tt.want)
			}
		})
	}
}

func TestDispatcherRegistersLocalPortalRoutes(t *testing.T) {
	d := NewDispatcher(sysutil.NewUCI(), &recordingRunner{}, sysutil.NewWdctlxClient())

	if d.routes["set_local_portal"] == nil {
		t.Fatalf("set_local_portal route was not registered")
	}
	if d.routes["get_local_portal"] == nil {
		t.Fatalf("get_local_portal route was not registered")
	}
}
