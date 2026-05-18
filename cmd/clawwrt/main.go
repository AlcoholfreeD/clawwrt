package main

import (
	"context"
	"log"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"github.com/liudf0716/clawwrt/internal/config"
	"github.com/liudf0716/clawwrt/internal/handler"
	"github.com/liudf0716/clawwrt/internal/sysutil"
	"github.com/liudf0716/clawwrt/internal/transport"
	"github.com/liudf0716/clawwrt/internal/version"
)

func main() {
	// 1. Load config
	cfg := config.New()
	if err := cfg.Load(); err != nil {
		log.Fatalf("Failed to load config: %v", err)
	}

	if cfg.ShowVersion {
		version.PrintVersion()
		return
	}

	log.Printf("ClawWRT version %s starting...", version.Version)
	scheme := "ws"
	if cfg.UseSSL {
		scheme = "wss"
	}
	log.Printf(
		"ClawWRT transport resolved protocol=%s endpoint=%s://%s:%d%s tls_skip_verify=%t tls_server_name=%q tls_ca_file_set=%t token_set=%t",
		cfg.Protocol,
		scheme,
		cfg.ServerAddr,
		cfg.ServerPort,
		cfg.WSPath,
		cfg.TLSSkipVerify,
		cfg.TLSServerName,
		strings.TrimSpace(cfg.TLSCAFile) != "",
		strings.TrimSpace(cfg.Token) != "",
	)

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

	// 4. Run transport client
	if err := client.Run(ctx); err != nil && err != context.Canceled {
		log.Fatalf("Fatal error: %v", err)
	}

	log.Printf("ClawWRT stopped.")
}
