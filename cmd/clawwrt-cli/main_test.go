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
			name:        "diagnose dhcp maps to dhcp_diagnose",
			args:        []string{"diagnose", "dhcp"},
			wantOp:      "dhcp_diagnose",
			wantPayload: "{}",
		},
		{
			name:        "diag dns with payload maps to dns_diagnose",
			args:        []string{"diag", "dns", `{"data":{"dns_server":"127.0.0.1"}}`},
			wantOp:      "dns_diagnose",
			wantPayload: `{"data":{"dns_server":"127.0.0.1"}}`,
		},
		{
			name:        "diagnose dhcp supports flag style payload",
			args:        []string{"diagnose", "dhcp", "--interface", "br-lan", "--probe-count", "3"},
			wantOp:      "dhcp_diagnose",
			wantPayload: `{"data":{"interface":"br-lan","probe_count":3}}`,
		},
		{
			name:        "diagnose dns supports repeated domain flags",
			args:        []string{"diagnose", "dns", "--dns-server", "127.0.0.1", "--domain", "captive.apple.com", "--domain", "www.gstatic.com"},
			wantOp:      "dns_diagnose",
			wantPayload: `{"data":{"dns_server":"127.0.0.1","domains":["captive.apple.com","www.gstatic.com"]}}`,
		},
		{
			name:        "direct https shortcut supports flag style payload",
			args:        []string{"https", "--host", "127.0.0.1", "--port", "8443", "--path", "/"},
			wantOp:      "https_service_diagnose",
			wantPayload: `{"data":{"host":"127.0.0.1","path":"/","port":8443}}`,
		},
		{
			name:        "direct http shortcut maps to http_service_diagnose",
			args:        []string{"http"},
			wantOp:      "http_service_diagnose",
			wantPayload: "{}",
		},
		{
			name:        "direct https shortcut keeps explicit payload",
			args:        []string{"https", `{"data":{"host":"127.0.0.1"}}`},
			wantOp:      "https_service_diagnose",
			wantPayload: `{"data":{"host":"127.0.0.1"}}`,
		},
		{
			name:        "direct dhcp shortcut maps to dhcp_diagnose",
			args:        []string{"dhcp", `{"data":{"interface":"br-lan"}}`},
			wantOp:      "dhcp_diagnose",
			wantPayload: `{"data":{"interface":"br-lan"}}`,
		},
		{
			name:        "direct dns shortcut maps to dns_diagnose",
			args:        []string{"dns"},
			wantOp:      "dns_diagnose",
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
			name:    "missing diagnose subcommand returns error",
			args:    []string{"diagnose"},
			wantErr: true,
		},
		{
			name:    "unknown diagnose subcommand returns error",
			args:    []string{"diagnose", "foo"},
			wantErr: true,
		},
		{
			name:    "diagnose flag missing value returns error",
			args:    []string{"diagnose", "http", "--host"},
			wantErr: true,
		},
		{
			name:    "diagnose unknown flag returns error",
			args:    []string{"diagnose", "http", "--unknown", "x"},
			wantErr: true,
		},
		{
			name:    "diagnose integer flag parse error returns error",
			args:    []string{"diagnose", "http", "--port", "abc"},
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
