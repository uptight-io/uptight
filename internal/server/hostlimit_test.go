package server

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"uptight.io/uptight/internal/configsrc"
	"uptight.io/uptight/internal/edition"
	"uptight.io/uptight/internal/store"
)

// withHostLimit sets the running edition's host limit to n for the rest of
// the test (a Community edition becomes "team") and restores the previous
// edition in t.Cleanup.
func withHostLimit(t *testing.T, n int) {
	t.Helper()
	prev := edition.Current()
	next := edition.Current()
	if next.Edition == edition.Community {
		next.Edition = "team"
	}
	next.MaxHosts = n
	edition.Set(next)
	t.Cleanup(func() { edition.Set(prev) })
}

// sourceHosts is a data source check set with one cpu check per host.
func sourceHosts(hosts ...string) *sourceCheckSet {
	set := &sourceCheckSet{m: map[string]sourceCheck{}}
	for _, h := range hosts {
		set.m[h+":cpu"] = sourceCheck{Source: "telegraf", Host: h, Kind: "cpu", Target: "cpu"}
	}
	return set
}

func TestHostKey(t *testing.T) {
	require.Equal(t, "db-01", hostKey(" DB-01 ", "x"))
	require.Equal(t, "web1", hostKey("", "Web1"))
	require.Equal(t, "", hostKey("", " "))
}

func TestUsageView(t *testing.T) {
	now := time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC)
	require.Equal(t, &HostUsage{Hosts: 3, MaxHosts: 5, State: hostsOK, CheckedAt: now},
		usageView(store.PlanUsage{Hosts: 3, MaxHosts: 5, CheckedAt: now}, now))
	since := now.Add(-time.Hour)
	v := usageView(store.PlanUsage{Hosts: 6, MaxHosts: 5, OverSince: &since, CheckedAt: now}, now)
	require.Equal(t, hostsOver, v.State)
	require.Equal(t, since.Add(30*24*time.Hour), *v.GraceEnds)
	require.Equal(t, hostsGraceEnded, usageView(store.PlanUsage{Hosts: 6, MaxHosts: 5, OverSince: &since, CheckedAt: now},
		since.Add(hostLimitGrace)).State)
}

// TestHostLimit: hosts are agents that are neither retired nor revoked and
// the hosts data sources report, one per host name. Over the licence's
// limit the count is recorded with when it went over, the edition endpoint
// and the summary say so, and after 30 days the grace period has ended;
// nothing else changes.
func TestHostLimit(t *testing.T) {
	ctx := context.Background()
	// A limit before the server starts, so its leader's first check (which
	// clears the record under no limit) is done before the test's own.
	withHostLimit(t, 1000)
	e := newAgentEnv(t)
	require.Eventually(t, func() bool {
		u, err := e.st.LoadPlanUsage(ctx)
		return err == nil && u != nil
	}, waitFor, tick)

	e.enroll(t, agentID(1), "web1")
	e.enroll(t, agentID(2), "db-01")
	e.enroll(t, agentID(3), "old")
	e.enroll(t, agentID(4), "gone")
	code, body := admin(t, http.MethodPost, e.url+"/api/v1/agents/"+agentID(3)+"/revoke", "")
	require.Equal(t, http.StatusNoContent, code, body)
	code, body = admin(t, http.MethodDelete, e.url+"/api/v1/agents/"+agentID(4), "")
	require.Equal(t, http.StatusNoContent, code, body)

	// A second, unstarted Server on the same database, so its data source
	// hosts are the test's alone.
	s := New(agentServerConfig(), e.st, configsrc.Dir{Path: t.TempDir()})
	s.sourceChecks.Store(sourceHosts("DB-01", "cache-01"))
	n, err := s.countHosts(ctx, time.Now())
	require.NoError(t, err)
	require.Equal(t, 3, n, "web1, db-01 (agent and source) and cache-01; not the revoked or retired agent")

	withHostLimit(t, 2)
	now := time.Now().UTC().Truncate(time.Microsecond)
	require.NoError(t, s.checkHostLimit(ctx, now))
	v, err := s.hostUsage(ctx, now)
	require.NoError(t, err)
	require.Equal(t, hostsOver, v.State)
	require.Equal(t, 3, v.Hosts)
	require.Equal(t, 2, v.MaxHosts)
	require.True(t, v.OverSince.Equal(now))
	require.True(t, v.GraceEnds.Equal(now.Add(hostLimitGrace)))

	// The edition endpoint and the summary carry it (any node reads it).
	var ed EditionView
	e.adminGet(t, "/api/v1/edition", &ed)
	require.Equal(t, 2, ed.MaxHosts)
	require.NotNil(t, ed.Hosts)
	require.Equal(t, hostsOver, ed.Hosts.State)
	var sum SummaryView
	e.adminGet(t, "/api/v1/summary", &sum)
	require.Equal(t, "team", sum.Edition.Edition)
	require.NotNil(t, sum.Edition.Hosts)
	require.Equal(t, 3, sum.Edition.Hosts.Hosts)
	_, body = get(t, e.url+"/api/v1/edition", testToken)
	var raw map[string]any
	require.NoError(t, json.Unmarshal([]byte(body), &raw))
	require.Subset(t, keysOf(raw["hosts"].(map[string]any)),
		[]string{"hosts", "max_hosts", "state", "over_since", "grace_ends", "checked_at"})

	// Still over later: when it went over is kept.
	require.NoError(t, s.checkHostLimit(ctx, now.Add(24*time.Hour)))
	v, err = s.hostUsage(ctx, now.Add(24*time.Hour))
	require.NoError(t, err)
	require.True(t, v.OverSince.Equal(now))
	require.Equal(t, hostsOver, v.State)

	// After 30 days the grace period has ended; monitoring is untouched.
	later := now.Add(hostLimitGrace)
	require.NoError(t, s.checkHostLimit(ctx, later))
	v, err = s.hostUsage(ctx, later)
	require.NoError(t, err)
	require.Equal(t, hostsGraceEnded, v.State)
	require.Equal(t, hostsGraceEnded, s.hostLimit.swap(hostsGraceEnded))

	// Back within the limit: cleared.
	s.sourceChecks.Store(sourceHosts("db-01"))
	require.NoError(t, s.checkHostLimit(ctx, later.Add(time.Hour)))
	v, err = s.hostUsage(ctx, later.Add(time.Hour))
	require.NoError(t, err)
	require.Equal(t, &HostUsage{Hosts: 2, MaxHosts: 2, State: hostsOK, CheckedAt: later.Add(time.Hour)}, v)

	// Over again, and logged. A new leadership term (maintainLoop) logs its
	// first check, though this node logged the same state in its last term.
	s.sourceChecks.Store(sourceHosts("DB-01", "cache-01"))
	require.NoError(t, s.checkHostLimit(ctx, later.Add(2*time.Hour)))
	logs := captureServerLogs(t)
	lctx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() { defer close(done); s.maintainLoop(lctx) }()
	require.Eventually(t, func() bool {
		return strings.Contains(logs.String(), "host limit: the installation monitors more hosts than its licence covers")
	}, waitFor, tick)
	cancel()
	<-done

	// A count under another limit is not shown until the next check.
	withHostLimit(t, 50)
	v, err = s.hostUsage(ctx, later)
	require.NoError(t, err)
	require.Nil(t, v)

	// No limit (Community, or an unlimited licence): no hosts shown, but the
	// record is kept.
	withHostLimit(t, 0)
	require.NoError(t, s.checkHostLimit(ctx, later.Add(3*time.Hour)))
	v, err = s.hostUsage(ctx, later.Add(3*time.Hour))
	require.NoError(t, err)
	require.Nil(t, v)
	_, body = get(t, e.url+"/api/v1/edition", testToken)
	require.NotContains(t, body, `"hosts"`)
	u, err := e.st.LoadPlanUsage(ctx)
	require.NoError(t, err)
	require.NotNil(t, u)

	// The licence is read again (a restart that missed the key, then one
	// that read it): the same limit keeps when it went over, so the grace
	// period does not start again.
	withHostLimit(t, 2)
	require.NoError(t, s.checkHostLimit(ctx, later.Add(4*time.Hour)))
	v, err = s.hostUsage(ctx, later.Add(4*time.Hour))
	require.NoError(t, err)
	require.Equal(t, hostsOver, v.State)
	require.True(t, v.OverSince.Equal(later.Add(2*time.Hour)), "over since %v", v.OverSince)
	require.True(t, v.GraceEnds.Equal(later.Add(2*time.Hour).Add(hostLimitGrace)))
}

func keysOf(m map[string]any) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out
}
