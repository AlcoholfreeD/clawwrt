package sysutil

import (
	"net"
	"testing"
	"time"
)

func TestReadWdctlxResponseReturnsBufferedDataOnIdleTimeout(t *testing.T) {
	server, client := net.Pipe()
	defer server.Close()
	defer client.Close()

	done := make(chan struct{})
	go func() {
		defer close(done)
		_, _ = server.Write([]byte(`{"clients":[{"mac":"aa:bb:cc:dd:ee:ff"}]}`))
		time.Sleep(300 * time.Millisecond)
	}()

	start := time.Now()
	resp, err := readWdctlxResponse(client)
	if err != nil {
		t.Fatalf("readWdctlxResponse returned error: %v", err)
	}
	if resp != `{"clients":[{"mac":"aa:bb:cc:dd:ee:ff"}]}` {
		t.Fatalf("unexpected response %q", resp)
	}
	if elapsed := time.Since(start); elapsed >= 5*time.Second {
		t.Fatalf("expected idle timeout read to return early, took %v", elapsed)
	}

	<-done
}

func TestReadWdctlxResponseWaitsForFirstByte(t *testing.T) {
	server, client := net.Pipe()
	defer server.Close()
	defer client.Close()

	done := make(chan struct{})
	go func() {
		defer close(done)
		time.Sleep(50 * time.Millisecond)
		_, _ = server.Write([]byte("ok"))
		time.Sleep(300 * time.Millisecond)
	}()

	resp, err := readWdctlxResponse(client)
	if err != nil {
		t.Fatalf("readWdctlxResponse returned error: %v", err)
	}
	if resp != "ok" {
		t.Fatalf("unexpected response %q", resp)
	}

	<-done
}
