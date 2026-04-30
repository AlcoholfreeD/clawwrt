package handler

import (
	"testing"
)

func TestValidateWireguardPeerRoutingPolicyRejectsHostOnlyWhenRouteAllowedIPsDisabled(t *testing.T) {
	peers := []map[string]interface{}{
		{
			"route_allowed_ips": "0",
			"allowed_ips":       []interface{}{"10.0.0.1/32"},
		},
	}

	err := validateWireguardPeerRoutingPolicy(peers)
	if err == nil {
		t.Fatalf("expected validation error, got nil")
	}
}

func TestValidateWireguardPeerRoutingPolicyAllowsDefaultControlledRouting(t *testing.T) {
	peers := []map[string]interface{}{
		{
			"route_allowed_ips": false,
			"allowed_ips":       []interface{}{"0.0.0.0/0"},
		},
	}

	if err := validateWireguardPeerRoutingPolicy(peers); err != nil {
		t.Fatalf("expected no error, got %v", err)
	}
}

func TestValidateWireguardPeerRoutingPolicyAllowsWhenRouteAllowedIPsEnabled(t *testing.T) {
	peers := []map[string]interface{}{
		{
			"route_allowed_ips": "1",
			"allowed_ips":       "10.0.0.1/32",
		},
	}

	if err := validateWireguardPeerRoutingPolicy(peers); err != nil {
		t.Fatalf("expected no error, got %v", err)
	}
}
