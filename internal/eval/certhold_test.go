package eval

import (
	"fmt"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/brandonmc21/uptight/internal/check"
	"github.com/stretchr/testify/require"
)

var t0 = time.Date(2026, 11, 10, 12, 0, 0, 0, time.UTC)

const (
	holdHost   = "app.qa.example.com"
	holdSuffix = "; another connection served a newer certificate)"
)

func warn(at time.Time, days int) check.Result {
	return warnHost(at, holdHost, days)
}

func warnHost(at time.Time, host string, days int) check.Result {
	return check.Result{
		Status:  check.StatusWarning,
		At:      at,
		Message: fmt.Sprintf("certificate for %s expires in %d days", host, days),
		Certs: []check.CertInfo{{
			Host: host, DaysLeft: days, NotAfter: at.Add(time.Duration(days) * 24 * time.Hour),
		}},
	}
}

func up(at time.Time) check.Result {
	return check.Result{
		Status:  check.StatusUp,
		At:      at,
		Latency: 12 * time.Millisecond,
		Message: "200 · 12ms",
		Certs:   []check.CertInfo{{Host: holdHost, DaysLeft: 90}},
	}
}

func holdFrom(t *testing.T, r check.Result, warnDays int) CertHold {
	t.Helper()
	got, hold := ApplyCertHold(CertHold{}, r, warnDays, CertHoldWindow)
	require.Equal(t, r, got)
	require.True(t, hold.Active(r.At))
	return hold
}

func TestCertHoldWarningSetsHold(t *testing.T) {
	in := warn(t0, 11)
	got, hold := ApplyCertHold(CertHold{}, in, 14, CertHoldWindow)
	require.Equal(t, in, got)
	require.Equal(t, t0.Add(time.Hour), hold.Until)
	require.Equal(t, t0, hold.Seen)
	require.Equal(t, "certificate for app.qa.example.com expires in 11 days", hold.Message)
	require.Equal(t, 14, hold.WarnDays)
	require.Len(t, hold.Certs, 1)
	require.Equal(t, 11, hold.Certs[0].DaysLeft)
	require.True(t, hold.Active(t0.Add(59*time.Minute)))
	require.False(t, hold.Active(t0.Add(time.Hour)))
	require.False(t, CertHold{}.Active(t0))
}

func TestCertHoldUpWithinWindowBecomesWarning(t *testing.T) {
	hold := holdFrom(t, warn(t0, 11), 14)
	in := up(t0.Add(4 * time.Minute))
	got, next := ApplyCertHold(hold, in, 14, CertHoldWindow)
	require.Equal(t, check.StatusWarning, got.Status)
	require.Equal(t, "certificate for app.qa.example.com expires in 11 days (last seen 12:00 UTC"+holdSuffix, got.Message)
	require.Equal(t, in.Certs, got.Certs)
	require.Equal(t, in.Latency, got.Latency)
	require.Equal(t, in.At, got.At)
	require.Equal(t, hold, next)
	// The input is not mutated.
	require.Equal(t, check.StatusUp, in.Status)
	require.Equal(t, "200 · 12ms", in.Message)
}

func TestCertHoldUpAfterWindowPasses(t *testing.T) {
	hold := holdFrom(t, warn(t0, 11), 14)
	in := up(t0.Add(time.Hour))
	got, next := ApplyCertHold(hold, in, 14, CertHoldWindow)
	require.Equal(t, in, got)
	require.Equal(t, CertHold{}, next)
}

func TestCertHoldDownAndUnknownPassThrough(t *testing.T) {
	hold := holdFrom(t, warn(t0, 11), 14)

	down := check.Result{
		Status:  check.StatusDown,
		At:      t0.Add(5 * time.Minute),
		Message: "certificate for app.qa.example.com expired 2 days ago",
		Certs:   []check.CertInfo{{Host: holdHost, DaysLeft: -3}},
	}
	got, next := ApplyCertHold(hold, down, 14, CertHoldWindow)
	require.Equal(t, down, got)
	require.Equal(t, hold, next)

	unknown := check.Result{Status: check.StatusUnknown, At: t0.Add(6 * time.Minute), Message: "agent silent"}
	got, next = ApplyCertHold(next, unknown, 14, CertHoldWindow)
	require.Equal(t, unknown, got)
	require.Equal(t, hold, next)

	got, next = ApplyCertHold(next, up(t0.Add(7*time.Minute)), 14, CertHoldWindow)
	require.Equal(t, check.StatusWarning, got.Status)
	require.Contains(t, got.Message, "(last seen 12:00 UTC"+holdSuffix)
	require.Equal(t, hold, next)
}

func TestCertHoldNonCertWarningNotHeld(t *testing.T) {
	slow := check.Result{
		Status:  check.StatusWarning,
		At:      t0,
		Message: "200 · 2400ms (slow, expected ≤ 1500ms)",
		Certs:   []check.CertInfo{{Host: holdHost, DaysLeft: 90}},
	}
	for _, r := range []check.Result{
		slow,
		{Status: check.StatusWarning, At: t0, Message: "/var 91% used (45.2 of 50.0 GiB, 4.8 GiB free)"},
		{Status: check.StatusWarning, At: t0, Message: "step 2 body does not contain \"ok\""},
	} {
		got, hold := ApplyCertHold(CertHold{}, r, 14, CertHoldWindow)
		require.Equal(t, r, got)
		require.Equal(t, CertHold{}, hold)
	}

	hold := holdFrom(t, warn(t0, 11), 14)
	slow.At = t0.Add(3 * time.Minute)
	got, next := ApplyCertHold(hold, slow, 14, CertHoldWindow)
	require.Equal(t, slow, got)
	require.Equal(t, hold, next)
	require.Equal(t, t0.Add(time.Hour), next.Until)
}

func TestCertHoldRefreshExtends(t *testing.T) {
	hold := holdFrom(t, warn(t0, 11), 14)
	in := warn(t0.Add(30*time.Minute), 10)
	got, hold := ApplyCertHold(hold, in, 14, CertHoldWindow)
	require.Equal(t, in, got)
	require.Equal(t, t0.Add(90*time.Minute), hold.Until)
	require.Equal(t, t0.Add(30*time.Minute), hold.Seen)
	require.Equal(t, "certificate for app.qa.example.com expires in 10 days", hold.Message)
	require.Equal(t, 10, hold.Certs[0].DaysLeft)

	got, _ = ApplyCertHold(hold, up(t0.Add(80*time.Minute)), 14, CertHoldWindow)
	require.Equal(t, check.StatusWarning, got.Status)
	require.Equal(t, "certificate for app.qa.example.com expires in 10 days (last seen 12:30 UTC"+holdSuffix, got.Message)
}

func TestCertHoldOlderWarningDoesNotShorten(t *testing.T) {
	hold := holdFrom(t, warn(t0.Add(10*time.Minute), 10), 14)
	in := warn(t0, 11)
	got, hold := ApplyCertHold(hold, in, 14, CertHoldWindow)
	require.Equal(t, in, got)
	require.Equal(t, t0.Add(70*time.Minute), hold.Until)
	require.Equal(t, t0.Add(10*time.Minute), hold.Seen)
	require.Equal(t, "certificate for app.qa.example.com expires in 10 days", hold.Message)
	require.Equal(t, 10, hold.Certs[0].DaysLeft)

	got, _ = ApplyCertHold(hold, up(t0.Add(5*time.Minute)), 14, CertHoldWindow)
	require.Equal(t, check.StatusWarning, got.Status)
	require.Equal(t, "certificate for app.qa.example.com expires in 10 days (last seen 12:10 UTC"+holdSuffix, got.Message)
}

func TestCertWarningBoundary(t *testing.T) {
	w := func(msg string, certs ...check.CertInfo) check.Result {
		return check.Result{Status: check.StatusWarning, At: t0, Message: msg, Certs: certs}
	}
	for _, tc := range []struct {
		name string
		r    check.Result
		ok   bool
	}{
		{"13 days", w("certificate for a expires in 13 days", check.CertInfo{Host: "a", DaysLeft: 13}), true},
		{"0 days", w("certificate for a expires in 0 days", check.CertInfo{Host: "a", DaysLeft: 0}), true},
		{"14 days", w("200 · 9ms", check.CertInfo{Host: "a", DaysLeft: 14}), false},
		{"-1 days", w("200 · 9ms", check.CertInfo{Host: "a", DaysLeft: -1}), false},
		{"up", check.Result{Status: check.StatusUp, At: t0, Certs: []check.CertInfo{{Host: "a", DaysLeft: 3}}}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, _, ok := CertWarning(tc.r, 14)
			require.Equal(t, tc.ok, ok)
		})
	}

	// Two certs: only the qualifying one is returned; the message is reused.
	a := check.CertInfo{Host: "a", DaysLeft: 30}
	b := check.CertInfo{Host: "b", DaysLeft: 12}
	msg, certs, ok := CertWarning(w("certificate for b expires in 12 days", a, b), 14)
	require.True(t, ok)
	require.Equal(t, []check.CertInfo{b}, certs)
	require.Equal(t, "certificate for b expires in 12 days", msg)

	// No cert text in the message: the base message is built from the cert.
	msg, certs, ok = CertWarning(w("200 · 9ms", b), 14)
	require.True(t, ok)
	require.Equal(t, []check.CertInfo{b}, certs)
	require.Equal(t, "certificate for b expires in 12 days", msg)

	// Built from the cert with the fewest days left, first one on a tie.
	c := check.CertInfo{Host: "c", DaysLeft: 5}
	d := check.CertInfo{Host: "d", DaysLeft: 5}
	msg, certs, ok = CertWarning(w("step 2 slow", b, c, d), 14)
	require.True(t, ok)
	require.Equal(t, []check.CertInfo{b, c, d}, certs)
	require.Equal(t, "certificate for c expires in 5 days", msg)
}

func TestCertWarningSlowStepWithExpiringCert(t *testing.T) {
	r := check.Result{
		Status:  check.StatusWarning,
		At:      t0,
		Message: "step 1 GET https://x/ slow: 2100ms",
		Certs:   []check.CertInfo{{Host: "x", DaysLeft: 5}},
	}
	msg, _, ok := CertWarning(r, 21)
	require.True(t, ok)
	require.Equal(t, "certificate for x expires in 5 days", msg)
}

func TestCertWarningMessageFallback(t *testing.T) {
	for _, tc := range []struct {
		msg     string
		ok      bool
		wantMsg string
		host    string
		days    int
	}{
		{"certificate for 10.0.0.5:443 expires in 11 days", true, "certificate for 10.0.0.5:443 expires in 11 days", "10.0.0.5:443", 11},
		{"online · certificate for api:8443 expires in 3 days", true, "certificate for api:8443 expires in 3 days", "api:8443", 3},
		{"certificate for [redacted] expires in 3 days", true, "certificate for [redacted] expires in 3 days", "[redacted]", 3},
		{"certificate for x expires in 21 days", false, "", "", 0},
		{"certificate for x expired 2 days ago", false, "", "", 0},
		{"certificate for x expires in soon days", false, "", "", 0},
		{"certificate for x expires in 99999999999999999999 days", false, "", "", 0},
	} {
		t.Run(tc.msg, func(t *testing.T) {
			msg, certs, ok := CertWarning(check.Result{Status: check.StatusWarning, At: t0, Message: tc.msg}, 21)
			require.Equal(t, tc.ok, ok)
			if tc.ok {
				require.Equal(t, tc.wantMsg, msg)
				require.Equal(t, []check.CertInfo{{Host: tc.host, DaysLeft: tc.days}}, certs)
			}
			_, _, ok = CertWarning(check.Result{Status: check.StatusDown, At: t0, Message: tc.msg}, 21)
			require.False(t, ok)
		})
	}
}

func TestCertHoldWarnDaysChangeDropsHold(t *testing.T) {
	hold := holdFrom(t, warn(t0, 11), 14)
	in := up(t0.Add(time.Minute))
	got, next := ApplyCertHold(hold, in, 7, CertHoldWindow)
	require.Equal(t, in, got)
	require.Equal(t, CertHold{}, next)
}

func TestCertHoldMessageLength(t *testing.T) {
	suffix := " (last seen 12:00 UTC" + holdSuffix

	host := strings.Repeat("a", 250)
	hold := holdFrom(t, warnHost(t0, host, 3), 14)
	got, _ := ApplyCertHold(hold, up(t0.Add(2*time.Minute)), 14, CertHoldWindow)
	require.LessOrEqual(t, utf8.RuneCountInString(got.Message), 200)
	require.True(t, strings.HasSuffix(got.Message, suffix), got.Message)
	require.True(t, strings.HasSuffix(strings.TrimSuffix(got.Message, suffix), "…"), got.Message)

	hold = holdFrom(t, warn(t0, 11), 14)
	got, _ = ApplyCertHold(hold, up(t0.Add(2*time.Minute)), 14, CertHoldWindow)
	require.Equal(t, len(hold.Message)+len(suffix), len(got.Message))
	require.NotContains(t, got.Message, "…")
}

func TestHeldStamp(t *testing.T) {
	require.Equal(t, "12:00 UTC", heldStamp(t0, t0.Add(4*time.Minute)))
	require.Equal(t, "12:00 UTC", heldStamp(t0.In(time.FixedZone("PST", -8*3600)), t0.Add(4*time.Minute)))
	require.Equal(t, "12:10 UTC", heldStamp(t0.Add(10*time.Minute), t0.Add(5*time.Minute)))
	require.Equal(t, "Nov 9 23:58 UTC", heldStamp(
		time.Date(2026, 11, 9, 23, 58, 0, 0, time.UTC),
		time.Date(2026, 11, 10, 0, 3, 0, 0, time.UTC)))
}

func TestCertHoldFor(t *testing.T) {
	require.Equal(t, time.Hour, CertHoldFor(30*time.Second, 10*time.Second))
	require.Equal(t, 70*time.Minute, CertHoldFor(30*time.Minute, 10*time.Minute))
	require.Equal(t, 2*time.Hour+10*time.Second, CertHoldFor(time.Hour, 10*time.Second))
	require.Equal(t, time.Hour, CertHoldFor(0, 0))
}
