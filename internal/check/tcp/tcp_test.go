package tcp_test

import (
	"bufio"
	"net"
	"strconv"
	"testing"
	"time"

	"github.com/brandonmc21/uptight/internal/check"
	"github.com/brandonmc21/uptight/internal/check/tcp"
	"github.com/stretchr/testify/require"
)

func echoServer(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				line, _ := bufio.NewReader(c).ReadString('\n')
				c.Write([]byte("HELLO " + line))
			}()
		}
	}()
	return ln.Addr().(*net.TCPAddr).Port
}

func TestTCPUpSendAndBanner(t *testing.T) {
	port := echoServer(t)
	r := tcp.New("127.0.0.1", port, "x\n", "HELLO x", 2*time.Second, 0, nil).Run(t.Context())
	require.Equal(t, check.StatusUp, r.Status, r.Message)
	require.Contains(t, r.Message, "connected")

	r = tcp.New("127.0.0.1", port, "x\n", "SMTP", 2*time.Second, 0, nil).Run(t.Context())
	require.Equal(t, check.StatusDown, r.Status)
	require.Equal(t, `banner does not contain "SMTP"`, r.Message)
}

func TestTCPRefused(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	port := ln.Addr().(*net.TCPAddr).Port
	ln.Close()
	r := tcp.New("127.0.0.1", port, "", "", time.Second, 0, nil).Run(t.Context())
	require.Equal(t, check.StatusDown, r.Status)
	require.Contains(t, r.Message, "connect to 127.0.0.1:"+strconv.Itoa(port)+" failed")
}
