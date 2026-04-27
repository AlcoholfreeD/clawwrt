package main

import "testing"

func TestResolveCLICommand(t *testing.T) {
	tests := []struct {
		name        string
		args        []string
		wantOp      string
		wantPayload string
		wantErr     bool
	}{
		{
			name:        "xfrpc get maps to get_xfrpc_config",
			args:        []string{"xfrpc", "get"},
			wantOp:      "get_xfrpc_config",
			wantPayload: "{}",
		},
		{
			name:        "xfrpc restart maps to restart_xfrpc",
			args:        []string{"xfrpc", "restart"},
			wantOp:      "restart_xfrpc",
			wantPayload: "{}",
		},
		{
			name:        "xfrpc set-common requires payload and maps op",
			args:        []string{"xfrpc", "set-common", `{"enabled":"1"}`},
			wantOp:      "set_xfrpc_common",
			wantPayload: `{"enabled":"1"}`,
		},
		{
			name:        "xfrpc add-tcp requires payload and maps op",
			args:        []string{"xfrpc", "add-tcp", `{"name":"ssh"}`},
			wantOp:      "add_xfrpc_tcp_service",
			wantPayload: `{"name":"ssh"}`,
		},
		{
			name:        "xfrpc command is case-insensitive",
			args:        []string{"XFRPC", "get"},
			wantOp:      "get_xfrpc_config",
			wantPayload: "{}",
		},
		{
			name:        "generic op keeps explicit payload",
			args:        []string{"get_status", `{"k":"v"}`},
			wantOp:      "get_status",
			wantPayload: `{"k":"v"}`,
		},
		{
			name:        "generic op defaults payload",
			args:        []string{"get_status"},
			wantOp:      "get_status",
			wantPayload: "{}",
		},
		{
			name:    "missing command returns error",
			args:    []string{},
			wantErr: true,
		},
		{
			name:    "missing xfrpc subcommand returns error",
			args:    []string{"xfrpc"},
			wantErr: true,
		},
		{
			name:    "unknown xfrpc subcommand returns error",
			args:    []string{"xfrpc", "unknown"},
			wantErr: true,
		},
		{
			name:    "set-common without payload returns error",
			args:    []string{"xfrpc", "set-common"},
			wantErr: true,
		},
		{
			name:    "add-tcp without payload returns error",
			args:    []string{"xfrpc", "add-tcp"},
			wantErr: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			gotOp, gotPayload, err := resolveCLICommand(tc.args)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("expected error, got op=%q payload=%q", gotOp, gotPayload)
				}
				return
			}

			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if gotOp != tc.wantOp {
				t.Fatalf("unexpected op: got %q, want %q", gotOp, tc.wantOp)
			}
			if gotPayload != tc.wantPayload {
				t.Fatalf("unexpected payload: got %q, want %q", gotPayload, tc.wantPayload)
			}
		})
	}
}
