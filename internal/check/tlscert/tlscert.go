// Package tlscert implements the certificate-only check.
package tlscert

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"strconv"
	"time"

	"github.com/brandonmc21/uptight/internal/check"
	"github.com/brandonmc21/uptight/internal/check/httpflow"
	"github.com/brandonmc21/uptight/internal/config"
)

type checker struct {
	host       string
	port       int
	serverName string
	timeout    time.Duration
	warnDays   int
	dial       check.DialFunc
}

// New returns a checker that performs a verified TLS handshake and grades the
// leaf certificate's expiry. warnDays <= 0 means config.DefaultCertWarnDays.
// The TCP connection is opened with dial; nil means a net.Dialer.
func New(host string, port int, serverName string, timeout time.Duration, warnDays int, dial check.DialFunc) check.Checker {
	if warnDays <= 0 {
		warnDays = config.DefaultCertWarnDays
	}
	if dial == nil {
		dial = (&net.Dialer{Timeout: timeout}).DialContext
	}
	return &checker{host, port, serverName, timeout, warnDays, dial}
}

// CertWarnDays is the warn days c evaluates the certificate with.
func (c *checker) CertWarnDays() int { return c.warnDays }

func (c *checker) Run(ctx context.Context) check.Result {
	start := time.Now()
	res := check.Result{At: start}
	addr := net.JoinHostPort(c.host, strconv.Itoa(c.port))
	sni := c.serverName
	if sni == "" {
		sni = c.host
	}
	dctx, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()
	conn, err := c.handshake(dctx, addr, sni)
	res.Latency = time.Since(start)
	if err != nil {
		res.Status = check.StatusDown
		res.Message = fmt.Sprintf("tls to %s failed: %v", addr, err)
		return res
	}
	defer conn.Close()
	st := conn.ConnectionState()
	if len(st.PeerCertificates) == 0 {
		res.Status = check.StatusDown
		res.Message = fmt.Sprintf("tls to %s failed: no certificate presented", addr)
		return res
	}
	info, status, msg := httpflow.EvalCert(c.host, st.PeerCertificates[0], time.Now(), c.warnDays)
	res.Certs = []check.CertInfo{info}
	res.Status = status
	if status == check.StatusUp {
		msg = fmt.Sprintf("certificate valid, %d days left", info.DaysLeft)
	}
	res.Message = msg
	return res
}

// handshake dials addr with c.dial and runs a verified TLS handshake over it.
func (c *checker) handshake(ctx context.Context, addr, sni string) (*tls.Conn, error) {
	raw, err := c.dial(ctx, "tcp", addr)
	if err != nil {
		return nil, err
	}
	conn := tls.Client(raw, &tls.Config{ServerName: sni, MinVersion: tls.VersionTLS12})
	if err := conn.HandshakeContext(ctx); err != nil {
		_ = raw.Close()
		return nil, err
	}
	return conn, nil
}
