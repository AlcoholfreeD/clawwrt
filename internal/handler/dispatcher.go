package handler

import (
	"encoding/json"
	"fmt"
	"log"
	"sync"
	"time"

	"github.com/liudf0716/clawwrt/internal/sysutil"
	"github.com/liudf0716/clawwrt/internal/transport"
)

type HandlerFunc func(req json.RawMessage) (interface{}, error)

type CommandRunner interface {
	Run(command string, timeout time.Duration) (string, error)
}

type Dispatcher struct {
	routes map[string]HandlerFunc
	uci    *sysutil.UCI
	exec   CommandRunner
	wdctlx *sysutil.WdctlxClient
	distro *sysutil.DistroInfo
	start  time.Time
	firmwareUpgradeMu       sync.Mutex
	firmwareUpgradeInFlight bool
}

func NewDispatcher(uci *sysutil.UCI, exec CommandRunner, wdctlx *sysutil.WdctlxClient) *Dispatcher {
	d := &Dispatcher{
		routes: make(map[string]HandlerFunc),
		uci:    uci,
		exec:   exec,
		wdctlx: wdctlx,
		distro: sysutil.DetectDistro(),
		start:  time.Now(),
	}

	d.registerRoutes()
	return d
}

func (d *Dispatcher) registerRoutes() {
	// P0: Sys
	d.routes["get_sys_info"] = d.handleGetSysInfo
	d.routes["get_status"] = d.handleGetStatus
	d.routes["shell"] = d.handleShell
	d.routes["reboot_device"] = d.handleRebootDevice
	d.routes["version"] = d.handleVersion

	// P0: Firmware
	d.routes["get_firmware_info"] = d.handleGetFirmwareInfo
	d.routes["firmware_upgrade"] = d.handleFirmwareUpgrade
	d.routes["ota"] = d.handleFirmwareUpgrade

	// P0: Device
	d.routes["get_device_info"] = d.handleGetDeviceInfo
	d.routes["update_device_info"] = d.handleUpdateDeviceInfo
	d.routes["set_auth_server"] = d.handleSetAuthServer
	d.routes["get_auth_server"] = d.handleGetAuthServer
	d.routes["set_local_portal"] = d.handleSetLocalPortal
	d.routes["get_local_portal"] = d.handleGetLocalPortal
	d.routes["set_mqtt_server"] = d.handleSetMqttServer
	d.routes["get_mqtt_server"] = d.handleGetMqttServer
	d.routes["set_websocket_server"] = d.handleSetWebsocketServer
	d.routes["get_websocket_server"] = d.handleGetWebsocketServer

	// Aliases for compatibility
	d.routes["set_auth_serv"] = d.handleSetAuthServer
	d.routes["get_auth_serv"] = d.handleGetAuthServer
	d.routes["set_mqtt_serv"] = d.handleSetMqttServer
	d.routes["get_mqtt_serv"] = d.handleGetMqttServer
	d.routes["set_websocket_serv"] = d.handleSetWebsocketServer
	d.routes["get_websocket_serv"] = d.handleGetWebsocketServer

	// P1: WiFi
	d.routes["get_wifi_info"] = d.handleGetWifiInfo
	d.routes["set_wifi_info"] = d.handleSetWifiInfo
	d.routes["scan_wifi"] = d.handleScanWifi
	d.routes["set_wifi_relay"] = d.handleSetWifiRelay
	d.routes["delete_wifi_relay"] = d.handleDeleteWifiRelay
	d.routes["unset_wifi_relay"] = d.handleDeleteWifiRelay

	// P1: VPN
	d.routes["get_wireguard_vpn"] = d.handleGetWireguardVpn
	d.routes["set_wireguard_vpn"] = d.handleSetWireguardVpn
	d.routes["reset_wireguard_vpn"] = d.handleResetWireguardVpn
	d.routes["get_wireguard_vpn_status"] = d.handleGetWireguardVpnStatus
	d.routes["generate_wireguard_keys"] = d.handleGenerateWireguardKeys
	d.routes["get_ipsec_vpn"] = d.handleGetIpsecVpn
	d.routes["set_ipsec_vpn"] = d.handleSetIpsecVpn
	d.routes["get_ipsec_vpn_status"] = d.handleGetIpsecVpnStatus
	d.routes["get_vpn_routes"] = d.handleGetVpnRoutes
	d.routes["set_vpn_domain_routes"] = d.handleSetVpnDomainRoutes
	d.routes["set_vpn_routes"] = d.handleSetVpnRoutes
	d.routes["delete_vpn_routes"] = d.handleDeleteVpnRoutes

	// P1: BPF (with aliases)
	d.routes["bpf_add"] = d.handleBpfAdd
	d.routes["qos_monitor_add_by_ipv4"] = d.handleBpfAdd
	d.routes["qos_monitor_add_by_ipv6"] = d.handleBpfAdd
	d.routes["qos_monitor_add_by_mac"] = d.handleBpfAdd

	d.routes["bpf_del"] = d.handleBpfDel
	d.routes["qos_monitor_del_by_ipv4"] = d.handleBpfDel
	d.routes["qos_monitor_del_by_ipv6"] = d.handleBpfDel
	d.routes["qos_monitor_del_by_mac"] = d.handleBpfDel

	d.routes["bpf_flush"] = d.handleBpfFlush
	d.routes["qos_monitor_flush_by_ipv4"] = d.handleBpfFlush
	d.routes["qos_monitor_flush_by_ipv6"] = d.handleBpfFlush
	d.routes["qos_monitor_flush_by_mac"] = d.handleBpfFlush

	d.routes["bpf_json"] = d.handleBpfJson
	d.routes["qos_get_traffic_json_by_ipv4"] = d.handleBpfJson
	d.routes["qos_get_traffic_json_by_ipv6"] = d.handleBpfJson
	d.routes["qos_get_traffic_json_by_mac"] = d.handleBpfJson
	d.routes["qos_get_l7_traffic_json"] = d.handleBpfJson
	d.routes["qos_get_supported_l7_lib_json"] = d.handleBpfJson

	d.routes["bpf_update"] = d.handleBpfUpdate
	d.routes["qos_rule_update_by_ipv4"] = d.handleBpfUpdate
	d.routes["qos_rule_update_by_ipv6"] = d.handleBpfUpdate
	d.routes["qos_rule_update_by_mac"] = d.handleBpfUpdate

	d.routes["bpf_update_all"] = d.handleBpfUpdateAll
	d.routes["qos_update_all_by_ipv4"] = d.handleBpfUpdateAll
	d.routes["qos_update_all_by_ipv6"] = d.handleBpfUpdateAll
	d.routes["qos_update_all_by_mac"] = d.handleBpfUpdateAll

	// P1: Trusted Domain/MAC
	d.routes["sync_trusted_domain"] = d.handleSyncTrustedDomain
	d.routes["get_trusted_domains"] = d.handleGetTrustedDomains
	d.routes["sync_trusted_wildcard_domains"] = d.handleSyncTrustedWildcardDomains
	d.routes["get_trusted_wildcard_domains"] = d.handleGetTrustedWildcardDomains
	d.routes["sync_trusted_mac"] = d.handleSyncTrustedMac
	d.routes["get_trusted_mac"] = d.handleGetTrustedMac

	// P2: Speedtest
	d.routes["get_speedtest_servers"] = d.handleGetSpeedtestServers
	d.routes["speedtest"] = d.handleRunSpeedtest

	// P2: Network
	d.routes["get_network_interfaces"] = d.handleGetNetworkInterfaces
	d.routes["get_br_lan"] = d.handleGetBrLan
	d.routes["set_br_lan"] = d.handleSetBrLan
	d.routes["reload_network_async"] = d.handleReloadNetworkAsync
	d.routes["network_reload_async"] = d.handleReloadNetworkAsync
	d.routes["dhcp_diagnose"] = d.handleDHCPDiagnose
	d.routes["dns_diagnose"] = d.handleDNSDiagnose
	d.routes["http_service_diagnose"] = d.handleHTTPServiceDiagnose
	d.routes["https_service_diagnose"] = d.handleHTTPSServiceDiagnose

	// P2: Auth (wdctlx required)
	d.routes["gateway_heartbeat"] = d.handleGatewayHeartbeat
	d.routes["kickoff"] = d.handleKickoff
	d.routes["get_clients"] = d.handleGetClients
	d.routes["get_client_info"] = d.handleGetClientInfo
	d.routes["auth_client"] = d.handleAuthClient
	d.routes["tmp_pass_client"] = d.handleTmpPassClient

	// P1: XFRPC
	d.routes["set_xfrpc_common"] = d.handleSetXfrpcCommon
	d.routes["add_xfrpc_tcp_service"] = d.handleAddXfrpcTcpService
	d.routes["get_xfrpc_common_config"] = d.handleGetXfrpcCommonConfig
	d.routes["restart_xfrpc"] = d.handleRestartXfrpc
	d.routes["get_xfrpc_common"] = d.handleGetXfrpcCommonConfig
	d.routes["get_xfrpc_tcp_service"] = d.handleGetXfrpcTcpService
	d.routes["del_xfrpc_tcp_service"] = d.handleDelXfrpcTcpService
	d.routes["disable_xfrpc_tcp_service"] = d.handleDisableXfrpcTcpService
	d.routes["disable_xfrpc_service"] = d.handleDisableXfrpcService
	d.routes["get_all_xfrpc_tcp_services"] = d.handleGetAllXfrpcTcpServices
}

func (d *Dispatcher) Dispatch(op, reqID string, raw json.RawMessage) ([]byte, error) {
	log.Printf("dispatcher received command: op=%q reqID=%q raw=%s", op, reqID, string(raw))
	handler, ok := d.routes[op]
	if !ok {
		log.Printf("Unknown op: %s", op)
		resp := transport.NewErrorResponse(reqID, 404, "unknown op: "+op)
		return json.Marshal(resp)
	}

	res, err := handler(raw)
	if err != nil {
		log.Printf("Handler error for %s: %v", op, err)
		resp := transport.NewErrorResponse(reqID, 500, err.Error())
		return json.Marshal(resp)
	}

	resp := transport.NewSuccessResponse(reqID, op+"_response", res)
	return json.Marshal(resp)
}

func (d *Dispatcher) GetHeartbeatPayload() map[string]interface{} {
	payload := make(map[string]interface{})

	// 1. Mode (from clawwrt.main.auth_mode)
	modeStr, _ := d.uci.Get("clawwrt", "main", "auth_mode")
	mode := 1 // bypass default
	if modeStr != "" {
		fmt.Sscanf(modeStr, "%d", &mode)
	}
	payload["mode"] = mode

	// 2. device_info (from wifidogx.common)
	dinfo := make(map[string]string)
	keys := []string{"ap_device_id", "ap_mac_address", "ap_longitude", "ap_latitude", "location_id"}
	for _, k := range keys {
		val, _ := d.uci.Get("wifidogx", "common", k)
		if val != "" {
			dinfo[k] = val
		}
	}
	payload["device_info"] = dinfo

	// 3. gateway report (from wifidogx sections of type 'gateway' or 'auth')
	gws := make([]map[string]interface{}, 0)
	sections, _ := d.uci.GetSections("wifidogx", "auth")
	if len(sections) == 0 {
		sections, _ = d.uci.GetSections("wifidogx", "gateway")
	}
	for _, s := range sections {
		gw := make(map[string]interface{})
		gid, _ := d.uci.Get("wifidogx", s, "gw_id")
		if gid == "" {
			gid = s
		}
		gw["gw_id"] = gid

		chanVal, _ := d.uci.Get("wifidogx", s, "gw_channel")
		gw["gw_channel"] = chanVal

		addr, _ := d.uci.Get("wifidogx", s, "gw_address_v4")
		gw["gw_address_v4"] = addr

		amodeStr, _ := d.uci.Get("wifidogx", s, "auth_mode")
		amode := 1
		fmt.Sscanf(amodeStr, "%d", &amode)
		gw["auth_mode"] = amode

		iface, _ := d.uci.Get("wifidogx", s, "gw_interface")
		gw["gw_interface"] = iface

		gws = append(gws, gw)
	}
	payload["gateway"] = gws

	return payload
}
