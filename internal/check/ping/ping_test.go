package ping_test

import (
	"strings"
	"testing"
	"time"

	"github.com/brandonmc21/uptight/internal/check"
	"github.com/brandonmc21/uptight/internal/check/ping"
	"github.com/stretchr/testify/require"
)

func TestPingLocalhost(t *testing.T) {
	r := ping.New("127.0.0.1", 2, 3*time.Second, 0, false).Run(t.Context())
	low := strings.ToLower(r.Message)
	if strings.Contains(low, "permission denied") || strings.Contains(low, "operation not permitted") {
		t.Skip("unprivileged ICMP not available: " + r.Message)
	}
	require.Equal(t, check.StatusUp, r.Status, r.Message)
}
