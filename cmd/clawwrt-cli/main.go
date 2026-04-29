package main

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"

	"github.com/liudf0716/clawwrt/internal/config"
	"github.com/liudf0716/clawwrt/internal/handler"
	"github.com/liudf0716/clawwrt/internal/sysutil"
	"github.com/liudf0716/clawwrt/internal/transport"
	"github.com/liudf0716/clawwrt/internal/version"
)

func main() {
	if len(os.Args) >= 2 && (os.Args[1] == "-v" || os.Args[1] == "--version" || os.Args[1] == "-version") {
		version.PrintVersion()
		return
	}

	if len(os.Args) < 2 {
		printUsage()
		os.Exit(1)
	}

	// "report" sends a push event to openclaw-wrt via a one-shot WebSocket connection.
	if strings.EqualFold(os.Args[1], "report") {
		handleReport(os.Args[2:])
		return
	}

	op, payload, err := resolveCLICommand(os.Args[1:])
	if err != nil {
		fmt.Fprintf(os.Stderr, "Invalid command: %v\n", err)
		os.Exit(1)
	}

	uci := sysutil.NewUCI()
	exec := sysutil.NewExecutor()
	wdctlx := sysutil.NewWdctlxClient()
	dispatcher := handler.NewDispatcher(uci, exec, wdctlx)

	resp, err := dispatcher.Dispatch(op, "cli-test", []byte(payload))
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error dispatching command: %v\n", err)
		os.Exit(1)
	}

	fmt.Println(string(resp))
}

// handleReport sends a client event to openclaw-wrt and exits.
//
// Usage:
//
//	clawwrt-cli report <event_op> [json_payload]
//
// Examples:
//
//	clawwrt-cli report client_connected '{"mac":"aa:bb:cc:dd:ee:ff","ip":"192.168.1.100","name":"Phone"}'
//	clawwrt-cli report client_disconnected '{"mac":"aa:bb:cc:dd:ee:ff"}'
//	clawwrt-cli report net_link_up '{"interface":"wan","device":"eth0"}'
//	clawwrt-cli report usb_storage_attached '{"product":"abcd/1234/0001","devname":"sda1"}'
func handleReport(args []string) {
	if len(args) < 1 {
		fmt.Fprintln(os.Stderr, "Usage: clawwrt-cli report <event_op> [json_payload]")
		fmt.Fprintln(os.Stderr, "  event_op: e.g. client_connected, client_disconnected, net_link_up, net_link_down, usb_storage_attached, usb_storage_detached")
		fmt.Fprintln(os.Stderr, "  json_payload: optional JSON object with event data")
		os.Exit(1)
	}

	op := args[0]
	rawPayload := "{}"
	if len(args) > 1 {
		rawPayload = args[1]
	}

	// Parse the JSON payload into a generic map so it can be re-serialised
	// cleanly inside the event envelope.
	var data map[string]interface{}
	if err := json.Unmarshal([]byte(rawPayload), &data); err != nil {
		fmt.Fprintf(os.Stderr, "Invalid JSON payload: %v\n", err)
		os.Exit(1)
	}

	cfg := config.New()
	if err := cfg.Load(); err != nil {
		fmt.Fprintf(os.Stderr, "Failed to load config: %v\n", err)
		os.Exit(1)
	}

	if err := transport.SendEventOnce(cfg, op, data); err != nil {
		fmt.Fprintf(os.Stderr, "Failed to send event: %v\n", err)
		os.Exit(1)
	}

	fmt.Printf("Event '%s' sent successfully.\n", op)
}

func printUsage() {
	fmt.Printf("Usage: %s <operation> [json_payload]\n", os.Args[0])
	fmt.Printf("   or: %s report <event_op> [json_payload]\n", os.Args[0])
	fmt.Printf("   or: %s xfrpc <get|restart|set-common|add-tcp> [json_payload]\n", os.Args[0])
	fmt.Println("\nAvailable operations (partial list):")
	fmt.Println("  get_sys_info")
	fmt.Println("  get_status")
	fmt.Println("  shell '{\"command\": \"ls /\"}'")
	fmt.Println("  get_device_info")
	fmt.Println("  get_network_interfaces")
	fmt.Println("  speedtest")
	fmt.Println("\nReport events (sent to openclaw-wrt):")
	fmt.Println("  report client_connected '{\"mac\":\"aa:bb:cc:dd:ee:ff\",\"ip\":\"192.168.1.100\",\"name\":\"Phone\"}'")
	fmt.Println("  report client_disconnected '{\"mac\":\"aa:bb:cc:dd:ee:ff\"}'")
	fmt.Println("  report net_link_up '{\"interface\":\"wan\",\"device\":\"eth0\"}'")
	fmt.Println("  report net_link_down '{\"interface\":\"wan\",\"device\":\"eth0\"}'")
	fmt.Println("  report usb_storage_attached '{\"product\":\"abcd/1234/0001\",\"devname\":\"sda1\"}'")
	fmt.Println("  report usb_storage_detached '{\"product\":\"abcd/1234/0001\",\"devname\":\"sda1\"}'")
	fmt.Println("\nXFRPC shortcuts:")
	fmt.Println("  xfrpc get")
	fmt.Println("  xfrpc restart")
	fmt.Println("  xfrpc set-common '{\"enabled\":\"1\",\"server_addr\":\"frps.example.com\",\"server_port\":\"7070\",\"token\":\"xxx\"}'")
	fmt.Println("  xfrpc add-tcp '{\"name\":\"ssh\",\"enabled\":\"1\",\"local_ip\":\"127.0.0.1\",\"local_port\":\"22\",\"remote_port\":\"6022\"}'")
	fmt.Println("\nExample:")
	fmt.Printf("  %s shell '{\"command\":\"uptime\"}'\n", os.Args[0])
}

func resolveCLICommand(args []string) (op string, payload string, err error) {
	if len(args) == 0 {
		return "", "", fmt.Errorf("missing command")
	}

	if strings.EqualFold(args[0], "xfrpc") {
		if len(args) < 2 {
			return "", "", fmt.Errorf("missing xfrpc subcommand: expected get|restart|set-common|add-tcp")
		}

		sub := strings.ToLower(strings.TrimSpace(args[1]))
		switch sub {
		case "get":
			return "get_xfrpc_config", "{}", nil
		case "restart":
			return "restart_xfrpc", "{}", nil
		case "set-common":
			if len(args) < 3 {
				return "", "", fmt.Errorf("xfrpc set-common requires json payload")
			}
			return "set_xfrpc_common", args[2], nil
		case "add-tcp":
			if len(args) < 3 {
				return "", "", fmt.Errorf("xfrpc add-tcp requires json payload")
			}
			return "add_xfrpc_tcp_service", args[2], nil
		default:
			return "", "", fmt.Errorf("unknown xfrpc subcommand: %s", sub)
		}
	}

	op = args[0]
	payload = "{}"
	if len(args) > 1 {
		payload = args[1]
	}
	return op, payload, nil
}
