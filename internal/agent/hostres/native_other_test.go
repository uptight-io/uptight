//go:build !linux

package hostres

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/brandonmc21/uptight/internal/agentproto"
)

// TestReadNative reads this machine's cpu, memory and disk io and
// evaluates them like /proc readings.
func TestReadNative(t *testing.T) {
	m := Detect("/", false)
	t0 := time.Now()
	a := Read(m, t0)
	require.NotNil(t, a.CPU, a.Errs)
	require.NotNil(t, a.Mem, a.Errs)
	require.Positive(t, a.CPU.Total)
	require.Positive(t, a.CPU.CPUs)
	require.Positive(t, a.Mem.Total)
	require.LessOrEqual(t, a.Mem.Used, a.Mem.Total)
	require.NotNil(t, a.IOTicks, a.Errs)

	// Burn a little CPU so the second reading differs.
	deadline := time.Now().Add(300 * time.Millisecond)
	for x := 0; time.Now().Before(deadline); x++ {
		_ = x * x
	}
	b := Read(m, t0.Add(time.Minute))
	require.GreaterOrEqual(t, b.CPU.Total, a.CPU.Total)

	sp := agentproto.HostSpec{WarnPct: 90, CritPct: 95, WindowS: 60}
	for _, kind := range []string{"cpu", "memory", "io"} {
		r := Evaluate(kind, []Sample{a, b}, sp, m)
		require.NotNil(t, r.Host, kind)
		if kind != "io" {
			require.NotNil(t, r.Host.Pct, "%s: %s", kind, r.Message)
			require.GreaterOrEqual(t, *r.Host.Pct, 0)
			require.LessOrEqual(t, *r.Host.Pct, 100)
		}
	}
}

func TestWholeDisk(t *testing.T) {
	if !NativeMode {
		t.Skip()
	}
	require.True(t, wholeDisk("C:") || wholeDisk("disk0"))
}
