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

func TestWdctlxSuccessResponseClassification(t *testing.T) {
	tests := []struct {
		name     string
		response string
		want     bool
	}{
		{name: "accepts yes", response: "Yes", want: true},
		{name: "accepts ok", response: "OK", want: true},
		{name: "rejects unsupported", response: "not support", want: false},
		{name: "rejects error", response: "Error: failed", want: false},
		{name: "rejects empty", response: "   ", want: false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := isWdctlxSuccessResponse(tt.response)
			if got != tt.want {
				t.Fatalf("unexpected classification for %q: got %v want %v", tt.response, got, tt.want)
			}
		})
	}
}

func TestBuildSetLocalPortalCommand(t *testing.T) {
	got := buildSetLocalPortalCommand("http://portal.example.com/page.html")
	want := "set_local_portal http://portal.example.com/page.html"
	if got != want {
		t.Fatalf("unexpected command: got %q want %q", got, want)
	}
}
