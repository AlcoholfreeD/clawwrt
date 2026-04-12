package main

import (
	"fmt"
	"os"

	"github.com/liudf0716/clawwrt/internal/handler"
	"github.com/liudf0716/clawwrt/internal/sysutil"
)

func main() {
	if len(os.Args) < 2 {
		fmt.Printf("Usage: %s <operation> [json_payload]\n", os.Args[0])
		fmt.Println("\nAvailable operations (partial list):")
		fmt.Println("  get_sys_info")
		fmt.Println("  get_status")
		fmt.Println("  shell '{\"command\": \"ls /\"}'")
		fmt.Println("  get_device_info")
		fmt.Println("  get_network_interfaces")
		fmt.Println("  speedtest")
		fmt.Println("\nExample:")
		fmt.Printf("  %s shell '{\"command\":\"uptime\"}'\n", os.Args[0])
		os.Exit(1)
	}

	op := os.Args[1]
	payload := "{}"
	if len(os.Args) > 2 {
		payload = os.Args[2]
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
