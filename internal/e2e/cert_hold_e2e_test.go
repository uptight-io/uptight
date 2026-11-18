package e2e

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/brandonmc21/uptight/internal/alert"
	"github.com/brandonmc21/uptight/internal/check"
	"github.com/brandonmc21/uptight/internal/server"
)

// expiringCert is a self-signed ECDSA P-256 certificate for 127.0.0.1 that
// expires left from now.
func expiringCert(t *testing.T, left time.Duration) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: "127.0.0.1"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(left),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	require.NoError(t, err)
	leaf, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}
}

// roundRobinTLS is one HTTPS address that answers 200 "ok" and presents the
// certs in turn, one per handshake, like a hostname resolving round-robin
// to load balancers with different certificates. handshakes counts the
// certificates served so far.
func roundRobinTLS(t *testing.T, certs ...tls.Certificate) (url string, handshakes func() int64) {
	t.Helper()
	var n atomic.Int64
	// Certificates stays empty: Go clients send no SNI for an IP host, and
	// GetCertificate is consulted for every handshake only without it.
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		MinVersion: tls.VersionTLS12,
		GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
			i := n.Add(1) - 1
			return &certs[i%int64(len(certs))], nil
		},
	})
	require.NoError(t, err)
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		_ = http.Serve(ln, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write([]byte("ok"))
		}))
	}()
	return "https://" + ln.Addr().String() + "/", n.Load
}

// TestCertHoldRoundRobinLB: one address served by two load balancers, one
// with a certificate expiring in 11 days (below warn_days 14) and one with
// 90 days left. Results alternate warning/up, yet with fail and recovery
// thresholds of 1 the check opens exactly one incident and never resolves
// it while the cert hold lasts.
func TestCertHoldRoundRobinLB(t *testing.T) {
	rc := newReceiver(t)
	url, hs := roundRobinTLS(t,
		expiringCert(t, 11*24*time.Hour+time.Hour),
		expiringCert(t, 90*24*time.Hour))
	c := startWebCentral(t, rc.URL)

	c.writeConfig(t, fmt.Sprintf(`checks:
  - name: lb-cert
    type: http
    env: prod
    severity: warning
    url: %s
    insecure_skip_verify: true
    fail_threshold: 1
    recovery_threshold: 1
    cert: { warn_days: 14 }
`, url))
	var reload server.ReloadResult
	code, body := c.webAPI(t, http.MethodPost, "/api/v1/config/reload", nil)
	require.Equal(t, http.StatusOK, code, string(body))
	require.NoError(t, json.Unmarshal(body, &reload))
	require.True(t, reload.Applied, string(body))

	// The first handshake serves the 11-day certificate: one warning opens.
	host := strings.TrimSuffix(strings.TrimPrefix(url, "https://"), "/")
	eventually(t, func() bool { return len(rc.events("lb-cert", alert.EventOpened)) == 1 }, "opened for lb-cert")
	opened := rc.events("lb-cert", alert.EventOpened)[0]
	require.Equal(t, check.StatusWarning, opened.Level)
	require.Equal(t, "certificate for "+host+" expires in 11 days", opened.Message)

	// At least 6 results from each load balancer at the 200ms interval.
	eventually(t, func() bool { return hs() >= 12 }, "both load balancers answered several times")
	require.Len(t, rc.events("lb-cert", alert.EventOpened), 1, "still one incident")
	require.Empty(t, rc.events("lb-cert", alert.EventResolved), "never resolved inside the hold")

	var detail server.CheckDetail
	require.True(t, c.webGet(t, "/api/v1/checks/lb-cert", &detail))
	require.Equal(t, check.StatusWarning, detail.Check.Status)
	// The latest result alternates; retry until a held up is the latest.
	eventually(t, func() bool {
		var d server.CheckDetail
		return c.webGet(t, "/api/v1/checks/lb-cert", &d) && d.Check.Status == check.StatusWarning &&
			strings.Contains(d.Check.Message, "another connection served a newer certificate")
	}, "an up result is held as the cert warning")

	// History keeps the raw results: ups and warnings both.
	var results webList[server.ResultView]
	require.True(t, c.webGet(t, "/api/v1/checks/lb-cert/results?limit=50", &results))
	var ups, warnings int
	for _, r := range results.Items {
		switch r.Status {
		case check.StatusUp:
			ups++
		case check.StatusWarning:
			warnings++
		}
	}
	require.Positive(t, ups, "raw up results are stored")
	require.Positive(t, warnings, "raw warning results are stored")

	time.Sleep(time.Second)
	require.Len(t, rc.events("lb-cert", alert.EventOpened), 1, "still one incident")
	require.Empty(t, rc.events("lb-cert", alert.EventResolved), "never resolved inside the hold")
}
