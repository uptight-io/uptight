package eval

import (
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/stretchr/testify/require"

	"github.com/brandonmc21/uptight/internal/check"
)

func locs(sts ...check.Status) []LocStatus {
	out := make([]LocStatus, len(sts))
	for i, s := range sts {
		out[i] = LocStatus{Name: string(rune('a' + i)), Status: s}
	}
	return out
}

func TestCombine(t *testing.T) {
	const (
		u = check.StatusUp
		w = check.StatusWarning
		d = check.StatusDown
		x = check.StatusUnknown
	)
	for _, tc := range []struct {
		locs   []check.Status
		quorum int
		want   check.Status
	}{
		{[]check.Status{d, d, u}, 2, d},
		{[]check.Status{d, w, u}, 2, w},
		{[]check.Status{d, x, x}, 2, x},
		{[]check.Status{d, u, x}, 2, u},
		{[]check.Status{x}, 1, x},
		{nil, 0, x},
		{[]check.Status{d}, 1, d},
		{[]check.Status{w, w, d}, 3, w},
		{[]check.Status{d, d, d}, 0, x},
	} {
		require.Equal(t, tc.want, Combine(locs(tc.locs...), tc.quorum), "%v q%d", tc.locs, tc.quorum)
	}
}

func TestCombinedMessage(t *testing.T) {
	one := []LocStatus{{Name: "a", Status: check.StatusDown, Message: "connect timeout"}}
	require.Equal(t, "a: connect timeout", CombinedMessage(check.StatusDown, one, 1))

	three := []LocStatus{
		{Name: "a", Status: check.StatusDown, Message: "connect timeout"},
		{Name: "b", Status: check.StatusDown, Message: "503"},
		{Name: "c", Status: check.StatusUp, Message: "200 · 3ms"},
	}
	require.Equal(t, "down from 2 of 3 locations: a: connect timeout; b: 503",
		CombinedMessage(check.StatusDown, three, 2))
	require.Equal(t, "up from 1 of 3 locations; a: connect timeout; b: 503",
		CombinedMessage(check.StatusUp, three, 2))

	stale := []LocStatus{
		{Name: "a", Status: check.StatusDown, Message: "x"},
		{Name: "b", Status: check.StatusUnknown, Stale: true, Message: "agent b is silent"},
		{Name: "c", Status: check.StatusUnknown, Stale: true, Message: "no result yet"},
	}
	require.Equal(t,
		"no quorum (1 down, 0 warning, 0 up, 0 unknown, 2 stale of 3; quorum 2); a: x; b: agent b is silent; c: no result yet",
		CombinedMessage(check.StatusUnknown, stale, 2))

	mixed := []LocStatus{
		{Name: "a", Status: check.StatusDown, Message: "x"},
		{Name: "b", Status: check.StatusUnknown, Message: "waiting for the first result"},
		{Name: "c", Status: check.StatusUnknown, Stale: true, Message: "no result yet"},
	}
	require.Equal(t,
		"no quorum (1 down, 0 warning, 0 up, 1 unknown, 1 stale of 3; quorum 2); a: x; b: waiting for the first result; c: no result yet",
		CombinedMessage(check.StatusUnknown, mixed, 2), "the counts add up to n")

	require.Equal(t, "no location: no live agent matches run_from.agents", CombinedMessage(check.StatusUnknown, nil, 0))

	long := []LocStatus{{Name: "a", Status: check.StatusDown, Message: strings.Repeat("é", 1000)}}
	msg := CombinedMessage(check.StatusDown, long, 1)
	require.LessOrEqual(t, utf8.RuneCountInString(msg), 300)
	require.True(t, strings.HasSuffix(msg, "…"), msg)
}
