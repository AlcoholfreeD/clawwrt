package main

import (
	"context"
	"flag"
	"log"
	"os"
	"os/signal"
	"syscall"

	"github.com/liudf0716/clawwrt/internal/config"
	"github.com/liudf0716/clawwrt/internal/handler"
	"github.com/liudf0716/clawwrt/internal/sysutil"
	"github.com/liudf0716/clawwrt/internal/transport"
	"github.com/liudf0716/clawwrt/internal/version"
)

func main() {
	showVersion := flag.Bool("v", false, "Show version information")
	flag.BoolVar(showVersion, "version", false, "Show version information")
	flag.Parse()

	if *showVersion {
		version.PrintVersion()
		return
	}

	log.Printf("ClawWRT version %s starting...", version.Version)

	// 1. Load config
	cfg := config.New()
	if err := cfg.Load(); err != nil {
		log.Fatalf("Failed to load config: %v", err)
	}

	// 2. Initialize components
	uci := sysutil.NewUCI()
	exec := sysutil.NewExecutor()
	wdctlx := sysutil.NewWdctlxClient()
	dispatcher := handler.NewDispatcher(uci, exec, wdctlx)
	client, err := transport.NewClient(cfg, dispatcher)
	if err != nil {
		log.Fatalf("Failed to create transport client: %v", err)
	}

	// 3. Setup context and signal handling
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)

	go func() {
		sig := <-sigCh
		log.Printf("Received signal %v, shutting down...", sig)
		cancel()
	}()

	// 4. Run WebSocket client
	if err := client.Run(ctx); err != nil && err != context.Canceled {
		log.Fatalf("Fatal error: %v", err)
	}

	log.Printf("ClawWRT stopped.")
}
