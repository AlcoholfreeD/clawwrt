package sysutil

import (
	"io"
	"net"
	"os"
	"time"
)

const WdctlxSock = "/tmp/wdctlx.sock"

type WdctlxClient struct{}

func NewWdctlxClient() *WdctlxClient {
	return &WdctlxClient{}
}

func (w *WdctlxClient) IsAvailable() bool {
	info, err := os.Stat(WdctlxSock)
	if err != nil {
		return false
	}
	return info.Mode()&os.ModeSocket != 0
}

func (w *WdctlxClient) Send(command string) (string, error) {
	conn, err := net.Dial("unix", WdctlxSock)
	if err != nil {
		return "", err
	}
	defer conn.Close()

	if _, err := conn.Write([]byte(command)); err != nil {
		return "", err
	}

	// Read response
	conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	resp, err := io.ReadAll(conn)
	if err != nil {
		return "", err
	}

	return string(resp), nil
}
