package main

import (
	"fmt"
	"os"
	"strings"

	"github.com/liudf0716/clawwrt/internal/handler"
	"github.com/liudf0716/clawwrt/internal/sysutil"
	"github.com/liudf0716/clawwrt/internal/version"
)

func main() {
	if len(os.Args) >= 2 && (os.Args[1] == "-v" || os.Args[1] == "--version" || os.Args[1] == "-version") {
		version.PrintVersion()
		return
	}

	if len(os.Args) < 2 {
		fmt.Printf("Usage: %s <operation> [json_payload]\n", os.Args[0])
		fmt.Printf("   or: %s xfrpc <get|restart|set-common|add-tcp> [json_payload]\n", os.Args[0])
		fmt.Println("\nAvailable operations (partial list):")
		fmt.Println("  get_sys_info")
		fmt.Println("  get_status")
		fmt.Println("  shell '{\"command\": \"ls /\"}'")
		fmt.Println("  get_device_info")
		fmt.Println("  get_network_interfaces")
		fmt.Println("  speedtest")
		fmt.Println("\nXFRPC shortcuts:")
		fmt.Println("  xfrpc get")
		fmt.Println("  xfrpc restart")
		fmt.Println("  xfrpc set-common '{\"enabled\":\"1\",\"server_addr\":\"frps.example.com\",\"server_port\":\"7070\",\"token\":\"xxx\"}'")
		fmt.Println("  xfrpc add-tcp '{\"name\":\"ssh\",\"enabled\":\"1\",\"local_ip\":\"127.0.0.1\",\"local_port\":\"22\",\"remote_port\":\"6022\"}'")
		fmt.Println("\nExample:")
		fmt.Printf("  %s shell '{\"command\":\"uptime\"}'\n", os.Args[0])
		os.Exit(1)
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
