// Package tcp implements the TCP connect check with optional send and banner match.
package tcp

import (
	"context"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/brandonmc21/uptight/internal/check"
)

type checker struct {
	host    string
	port    int
	send    string
	banner  string
	timeout time.Duration
	maxMS   int
	dial    check.DialFunc
}

// New returns a TCP checker. When send is non-empty it is written after
// connecting; when banner is set, up to 1 KiB is read and must contain it.
// A nil dial means a net.Dialer with the timeout.
func New(host string, port int, send, banner string, timeout time.Duration, maxMS int, dial check.DialFunc) check.Checker {
	if dial == nil {
		dial = (&net.Dialer{Timeout: timeout}).DialContext
	}
	return &checker{host, port, send, banner, timeout, maxMS, dial}
}

func (c *checker) Run(ctx context.Context) check.Result {
	start := time.Now()
	res := check.Result{At: start}
	addr := net.JoinHostPort(c.host, strconv.Itoa(c.port))
	dctx, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()
	conn, err := c.dial(dctx, "tcp", addr)
	took := time.Since(start)
	res.Latency = took
	if err != nil {
		res.Status = check.StatusDown
		res.Message = fmt.Sprintf("connect to %s failed: %v", addr, err)
		return res
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(c.timeout))
	if c.send != "" {
		if _, err := conn.Write([]byte(c.send)); err != nil {
			res.Status = check.StatusDown
			res.Message = fmt.Sprintf("send to %s failed: %v", addr, err)
			return res
		}
	}
	if c.banner != "" {
		buf := make([]byte, 1024)
		n, _ := conn.Read(buf)
		if !strings.Contains(string(buf[:n]), c.banner) {
			res.Status = check.StatusDown
			res.Message = fmt.Sprintf("banner does not contain %q", c.banner)
			return res
		}
	}
	if c.maxMS > 0 && took > time.Duration(c.maxMS)*time.Millisecond {
		res.Status = check.StatusWarning
		res.Message = fmt.Sprintf("connect took %s (limit %s)", took.Round(time.Millisecond), time.Duration(c.maxMS)*time.Millisecond)
		return res
	}
	res.Status = check.StatusUp
	res.Message = fmt.Sprintf("connected · %dms", took.Milliseconds())
	return res
}
