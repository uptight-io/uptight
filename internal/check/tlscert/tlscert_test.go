package tlscert_test

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"
	"time"

	"github.com/brandonmc21/uptight/internal/check"
	"github.com/brandonmc21/uptight/internal/check/tlscert"
	"github.com/stretchr/testify/require"
)

func TestTLSCertSelfSigned(t *testing.T) {
	srv := httptest.NewTLSServer(http.NotFoundHandler())
	defer srv.Close()
	_, p, _ := net.SplitHostPort(srv.Listener.Addr().String())
	port, _ := strconv.Atoi(p)
	r := tlscert.New("127.0.0.1", port, "", 2*time.Second, 21, nil).Run(t.Context())
	require.Equal(t, check.StatusDown, r.Status)
	require.Contains(t, r.Message, "tls to 127.0.0.1:")
}

func TestCertCustomDial(t *testing.T) {
	srv := httptest.NewTLSServer(http.NotFoundHandler())
	defer srv.Close()
	var saw []string
	dial := func(ctx context.Context, network, addr string) (net.Conn, error) {
		saw = append(saw, network+" "+addr)
		var d net.Dialer
		return d.DialContext(ctx, "tcp", srv.Listener.Addr().String())
	}
	r := tlscert.New("example.com", 443, "example.com", 2*time.Second, 21, dial).Run(t.Context())
	require.Equal(t, check.StatusDown, r.Status)
	require.Contains(t, r.Message, "x509")
	require.Contains(t, r.Message, "tls to example.com:443 failed")
	require.Equal(t, []string{"tcp example.com:443"}, saw)
}
