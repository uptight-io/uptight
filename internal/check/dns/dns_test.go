package dns_test

import (
	"testing"
	"time"

	"github.com/brandonmc21/uptight/internal/check"
	"github.com/brandonmc21/uptight/internal/check/dns"
	"github.com/stretchr/testify/require"
)

func TestDNSLocalhost(t *testing.T) {
	r := dns.New("localhost", "A", "", []string{"127.0.0.1"}, 2*time.Second, nil).Run(t.Context())
	require.Equal(t, check.StatusUp, r.Status, r.Message)

	r = dns.New("localhost", "A", "", []string{"10.9.9.9"}, 2*time.Second, nil).Run(t.Context())
	require.Equal(t, check.StatusDown, r.Status)
	require.Contains(t, r.Message, "(missing 10.9.9.9)")
}

// localhost has no CNAME, so a CNAME check of it is down.
func TestDNSCNAMEOfHostWithoutAlias(t *testing.T) {
	r := dns.New("localhost", "CNAME", "", nil, 2*time.Second, nil).Run(t.Context())
	require.Equal(t, check.StatusDown, r.Status, r.Message)
}
