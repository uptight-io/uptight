package tlscert

import (
	"testing"
	"time"

	"github.com/brandonmc21/uptight/internal/config"
	"github.com/stretchr/testify/require"
)

func TestNewDefaultsWarnDays(t *testing.T) {
	require.Equal(t, config.DefaultCertWarnDays, New("h", 443, "", time.Second, 0, nil).(*checker).warnDays)
	require.Equal(t, config.DefaultCertWarnDays, New("h", 443, "", time.Second, -1, nil).(*checker).warnDays)
	c := New("h", 443, "", time.Second, 12, nil).(*checker)
	require.Equal(t, 12, c.warnDays)
	require.Equal(t, 12, c.CertWarnDays())
}
