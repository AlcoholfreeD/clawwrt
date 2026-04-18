package handler

import (
	"encoding/json"
	"testing"

	"github.com/liudf0716/clawwrt/internal/sysutil"
)

func TestParseLocalPortalRequest(t *testing.T) {
	tests := []struct {
		name    string
		req     string
		want    string
		wantErr bool
	}{
		{
			name: "portal field",
			req:  `{"portal":"http://portal.example.com"}`,
			want: "http://portal.example.com",
		},
		{
			name: "local_portal field",
			req:  `{"local_portal":"http://portal.example.com/path"}`,
			want: "http://portal.example.com/path",
		},
		{
			name:    "missing portal",
			req:     `{}`,
			wantErr: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := parseLocalPortalRequest(json.RawMessage(tt.req))
			if tt.wantErr {
				if err == nil {
					t.Fatalf("expected error, got nil")
				}
				return
			}
			if err != nil {
				t.Fatalf("parseLocalPortalRequest returned error: %v", err)
			}
			if got != tt.want {
				t.Fatalf("unexpected portal: got %q want %q", got, tt.want)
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
