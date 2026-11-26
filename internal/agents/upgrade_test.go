package agents

import (
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/stretchr/testify/require"

	"uptight.io/uptight/internal/agentproto"
	"uptight.io/uptight/internal/config"
	"uptight.io/uptight/internal/store"
)

// upT0 is a Tuesday, 15:00 UTC.
var upT0 = time.Date(2026, 11, 10, 15, 0, 0, 0, time.UTC)

// upRing is a ring named name selecting env=name, version latest.
func upRing(name string, mods ...func(*config.AgentUpgradeRing)) config.AgentUpgradeRing {
	r := config.AgentUpgradeRing{Name: name, Version: config.UpgradeLatest, File: "upgrades.yaml",
		On: config.Selector{Tags: map[string]config.StringList{"env": {name}}}}
	for _, m := range mods {
		m(&r)
	}
	return r
}

func rPinned(v string) func(*config.AgentUpgradeRing) {
	return func(r *config.AgentUpgradeRing) { r.Version = v }
}

func rWindow(days []string, at string, d time.Duration, tz string) func(*config.AgentUpgradeRing) {
	return func(r *config.AgentUpgradeRing) {
		r.Window = &config.Repeat{Days: days, At: at, Duration: config.Duration{Duration: d}, Timezone: tz}
	}
}

func rAfter(ring string, soak time.Duration) func(*config.AgentUpgradeRing) {
	return func(r *config.AgentUpgradeRing) {
		r.After = &config.UpgradeAfter{Ring: ring, Soak: config.Duration{Duration: soak}}
	}
}

func rCanary(n int) func(*config.AgentUpgradeRing) {
	return func(r *config.AgentUpgradeRing) { r.Canary = new(n) }
}

func rMaxParallel(n int) func(*config.AgentUpgradeRing) {
	return func(r *config.AgentUpgradeRing) { r.MaxParallel = new(n) }
}

func rPaused(r *config.AgentUpgradeRing) { r.Paused = true }

func rHostAll(r *config.AgentUpgradeRing) { r.On = config.Selector{Host: config.StringList{"*"}} }

// upAgent is a counted agent with env=qa, an auto and supported report and
// its version since 48h before upT0.
func upAgent(host, version string, mods ...func(*RolloutAgent)) RolloutAgent {
	a := RolloutAgent{ID: host, DisplayHost: host, Version: version, Tags: map[string]string{"env": "qa"},
		Counted: true, VersionSince: upT0.Add(-48 * time.Hour),
		Report: &store.UpgradeState{UpgradeReport: agentproto.UpgradeReport{Auto: true, Supported: true}}}
	for _, m := range mods {
		m(&a)
	}
	return a
}

func aEnv(e string) func(*RolloutAgent) {
	return func(a *RolloutAgent) { a.Tags["env"] = e }
}

func aID(id string) func(*RolloutAgent) {
	return func(a *RolloutAgent) { a.ID = id }
}

// aSince sets VersionSince to upT0 - d.
func aSince(d time.Duration) func(*RolloutAgent) {
	return func(a *RolloutAgent) { a.VersionSince = upT0.Add(-d) }
}

func aSilent(a *RolloutAgent) { a.Counted = false }

func aRevoked(a *RolloutAgent) { a.Counted, a.Revoked = false, true }

func aNoReport(a *RolloutAgent) { a.Report = nil }

func aAutoOff(a *RolloutAgent) { a.Report.Auto = false }

func aUnsupported(reason string) func(*RolloutAgent) {
	return func(a *RolloutAgent) { a.Report.Supported, a.Report.Reason = false, reason }
}

func aRequested(q store.UpgradeRequest) func(*RolloutAgent) {
	return func(a *RolloutAgent) { a.Requested = new(q) }
}

// aLast sets the agent's last reported outcome, first seen by central at
// seen.
func aLast(version, state string, seen time.Time) func(*RolloutAgent) {
	return func(a *RolloutAgent) {
		a.Report.Last = &agentproto.UpgradeOutcome{Version: version, State: state, At: seen}
		a.Report.LastSeenAt = new(seen)
	}
}

type wantUp struct {
	State, Reason, Send string
	New                 bool
}

func TestPlanRolloutReportFields(t *testing.T) {
	q := store.UpgradeRequest{Version: "0.8.1", At: upT0.Add(-5 * time.Minute), Attempt: 1}
	a := upAgent("a", "0.8.0", aRequested(q), aLast("0.8.0", "ok", upT0.Add(-time.Hour)))
	r := PlanRollout([]config.AgentUpgradeRing{upRing("qa")}, "0.8.1", []RolloutAgent{a, upAgent("b", "0.8.0", aNoReport)}, upT0)
	got := r.Agents["a"]
	require.Equal(t, new(true), got.Auto)
	require.Equal(t, new(true), got.Supported)
	require.Equal(t, a.Report.Last, got.Last)
	require.Equal(t, &q, got.Requested)
	require.Empty(t, got.UpgradeNowVersion)
	require.Nil(t, r.Agents["b"].Auto)
	require.Nil(t, r.Agents["b"].Supported)
	require.Nil(t, r.Agents["b"].Last)
}

// TestOutcomeRollbackAfterDone: a self-updating agent pushed once at the
// requested version (Done) and then rolled back; its rolled_back report
// makes the request failed, not succeeded.
func TestOutcomeRollbackAfterDone(t *testing.T) {
	q := store.UpgradeRequest{Version: "0.10.1", At: upT0.Add(-20 * time.Minute), Attempt: 1, Manual: true, Done: true}
	self := func(a *RolloutAgent) { a.Report.Method = agentproto.UpgradeMethodSelf }

	rolledBack := upAgent("a", "0.10.0", self, aRequested(q), aLast("0.10.1", "rolled_back", upT0.Add(-5*time.Minute)))
	require.Equal(t, reqOutcome{kind: outcomeFailed, state: "rolled_back", at: upT0.Add(-5 * time.Minute)}, outcome(rolledBack, upT0))
	up := planUnmatched(rolledBack, upT0)
	require.Equal(t, UpgradeFailed, up.State)
	require.Equal(t, "manual upgrade to 0.10.1 failed: rolled_back", up.Reason)
	require.Equal(t, 2, nextRequest(rolledBack, AgentUpgrade{Send: "0.10.1"}, upT0).Attempt, "a rollback is a failed attempt")

	// Still Done and succeeded: the agent runs the version, or the failure
	// is older than the request, or for another version.
	for name, a := range map[string]RolloutAgent{
		"running it":     upAgent("a", "0.10.1", self, aRequested(q), aLast("0.10.1", "failed", upT0.Add(-5*time.Minute))),
		"old failure":    upAgent("a", "0.10.0", self, aRequested(q), aLast("0.10.1", "rolled_back", upT0.Add(-time.Hour))),
		"other version":  upAgent("a", "0.10.0", self, aRequested(q), aLast("0.10.0", "rolled_back", upT0.Add(-5*time.Minute))),
		"ok for version": upAgent("a", "0.10.0", self, aRequested(q), aLast("0.10.1", "ok", upT0.Add(-5*time.Minute))),
	} {
		require.Equal(t, outcomeSucceeded, outcome(a, upT0).kind, name)
	}
}

// TestFailedReasonHasTheAgentsError: a failed manual upgrade's reason
// carries the agent's own error (on one line, clipped), not only the state.
func TestFailedReasonHasTheAgentsError(t *testing.T) {
	q := store.UpgradeRequest{Version: "0.10.1", At: upT0.Add(-20 * time.Minute), Attempt: 1, Manual: true}
	withErr := func(e string) func(*RolloutAgent) { return func(a *RolloutAgent) { a.Report.Last.Error = e } }
	at := upT0.Add(-5 * time.Minute)

	a := upAgent("a", "0.10.0", aRequested(q), aLast("0.10.1", "failed", at),
		withErr("0.10.1 was not installed: the new binary failed `selftest` (it would not start here): exit status 78: agent config error: unknown key"))
	require.Equal(t, "manual upgrade to 0.10.1 failed: 0.10.1 was not installed: the new binary failed `selftest` (it would not start here): exit status 78: agent config error: unknown key",
		planUnmatched(a, upT0).Reason)

	a = upAgent("a", "0.10.0", aRequested(q), aLast("0.10.1", "not_in_repo", at), withErr("E: Version '0.10.1' for 'uptight-agent' was not found\n"))
	require.Equal(t, "manual upgrade to 0.10.1 failed: not_in_repo: E: Version '0.10.1' for 'uptight-agent' was not found", planUnmatched(a, upT0).Reason)

	// A long error is apt's output: the line that says what went wrong is
	// last, so the reason keeps the end.
	long := strings.Repeat("Get:1 http://archive.ubuntu.com/ubuntu noble/main amd64 libfoo amd64 1.2.3 [100 kB]\n", 20) +
		"E: Failed to fetch http://archive.ubuntu.com/uptight-agent_0.10.1_amd64.deb  404  Not Found\n"
	a = upAgent("a", "0.10.0", aRequested(q), aLast("0.10.1", "failed", at), withErr(long))
	r := planUnmatched(a, upT0).Reason
	require.True(t, strings.HasPrefix(r, "manual upgrade to 0.10.1 failed: …"), r)
	require.True(t, strings.HasSuffix(r, "E: Failed to fetch http://archive.ubuntu.com/uptight-agent_0.10.1_amd64.deb 404 Not Found"), r)
	require.NotContains(t, r, "\n")
	require.LessOrEqual(t, len(r), len("manual upgrade to 0.10.1 failed: …")+maxDetailError)

	hits := strings.Repeat("Hit:1 http://archive.ubuntu.com/ubuntu noble InRelease\n", 10) + "no uptight-agent 0.10.1 in the apt sources\n"
	a = upAgent("a", "0.10.0", aRequested(q), aLast("0.10.1", "not_in_repo", at), withErr(hits))
	r = planUnmatched(a, upT0).Reason
	require.True(t, strings.HasPrefix(r, "manual upgrade to 0.10.1 failed: not_in_repo: …"), r)
	require.True(t, strings.HasSuffix(r, "no uptight-agent 0.10.1 in the apt sources"), r)

	// The cut never splits a multi-byte character.
	a = upAgent("a", "0.10.0", aRequested(q), aLast("0.10.1", "failed", at), withErr(strings.Repeat("é", 400)))
	require.True(t, utf8.ValidString(planUnmatched(a, upT0).Reason))

	require.Equal(t, "no_report", reqOutcome{state: "no_report"}.detail())
}

// TestPlanUnmatchedSaysWhyNot: an agent in no ring (every agent in the
// open source build) that reported it will not upgrade by itself is
// disabled or unmanaged with the reasons a ring gives (Pro preGate), so
// Fleet shows *manual* and why; anything else in no ring is none.
func TestPlanUnmatchedSaysWhyNot(t *testing.T) {
	failed := store.UpgradeRequest{Version: "0.10.1", At: upT0.Add(-time.Hour), Attempt: 1, Manual: true}
	pending := store.UpgradeRequest{Version: "0.10.1", At: upT0.Add(-time.Minute), Attempt: 1, Manual: true}
	for name, tc := range map[string]struct {
		a    RolloutAgent
		want wantUp
	}{
		"auto_upgrade off": {upAgent("a", "0.10.0", aAutoOff),
			wantUp{State: UpgradeDisabled, Reason: "auto_upgrade: false in agent.yaml"}},
		"off and unsupported": {upAgent("a", "0.10.0", aAutoOff, aUnsupported("this build has no release key")),
			wantUp{State: UpgradeDisabled, Reason: "auto_upgrade: false in agent.yaml"}},
		"unsupported": {upAgent("a", "0.10.0", aUnsupported("not run by a service manager that restarts it (systemd, launchd, daemon(8) or the Windows service)")),
			wantUp{State: UpgradeUnmanaged, Reason: "not run by a service manager that restarts it (systemd, launchd, daemon(8) or the Windows service)"}},
		"unsupported without a reason": {upAgent("a", "0.10.0", aUnsupported("")),
			wantUp{State: UpgradeUnmanaged, Reason: "upgrades are not supported on this host"}},
		"unsupported after a failed manual upgrade": {upAgent("a", "0.10.0", aUnsupported("this build has no release key"), aRequested(failed)),
			wantUp{State: UpgradeUnmanaged, Reason: "this build has no release key"}},
		"failed manual upgrade": {upAgent("a", "0.10.0", aRequested(failed)),
			wantUp{State: UpgradeFailed, Reason: "manual upgrade to 0.10.1 failed: no_report"}},
		"pending wins": {upAgent("a", "0.10.0", aAutoOff, aRequested(pending)),
			wantUp{State: UpgradeUpgrading, Reason: upgradingReason(&pending), Send: "0.10.1"}},
		"revoked":   {upAgent("a", "0.10.0", aAutoOff, aRevoked), wantUp{State: UpgradeNone, Reason: "revoked"}},
		"no report": {upAgent("a", "0.10.0", aNoReport), wantUp{State: UpgradeNone, Reason: "in no agent_upgrades ring"}},
		"can upgrade": {upAgent("a", "0.10.0"),
			wantUp{State: UpgradeNone, Reason: "in no agent_upgrades ring"}},
	} {
		up := planUnmatched(tc.a, upT0)
		require.Equal(t, tc.want, wantUp{State: up.State, Reason: up.Reason, Send: up.Send, New: up.New}, name)
	}
}

func TestPlanRolloutKeepsInputOrder(t *testing.T) {
	in := []RolloutAgent{upAgent("c", "0.8.0"), upAgent("a", "0.8.0"), upAgent("b", "0.8.0")}
	PlanRollout([]config.AgentUpgradeRing{upRing("qa")}, "0.8.1", in, upT0)
	require.Equal(t, []string{"c", "a", "b"}, []string{in[0].ID, in[1].ID, in[2].ID})
	empty := PlanRollout(nil, "0.8.1", nil, upT0)
	require.NotNil(t, empty.Rings)
	require.NotNil(t, empty.Agents)
}

func TestManualUpgradeRefusal(t *testing.T) {
	pending := aRequested(store.UpgradeRequest{Version: "0.8.1", At: upT0.Add(-2 * time.Minute), Attempt: 1})
	rows := []struct {
		name    string
		central string
		agent   RolloutAgent
		want    string
	}{
		{"dev-central", "dev", upAgent("a", "0.8.0"), "central is a dev build"},
		{"revoked", "0.8.1", upAgent("a", "0.8.0", aRevoked), "agent is revoked"},
		{"dev-agent", "0.8.1", upAgent("a", "dev"), `agent version "dev" is not a release`},
		{"too-old", "0.8.1", upAgent("a", "0.7.4"), "agent runs 0.7.4; install 0.8.0 once by hand"},
		{"no-report", "0.8.1", upAgent("a", "0.8.0", aNoReport), "agent has not reported its upgrade support yet"},
		{"auto-off", "0.8.1", upAgent("a", "0.8.0", aAutoOff), "auto_upgrade is off in the agent's agent.yaml"},
		{"unsupported", "0.8.1", upAgent("a", "0.8.0", aUnsupported("not installed from the deb (nix/docker/binary)")),
			"not installed from the deb (nix/docker/binary)"},
		{"recent-failure", "0.8.1", upAgent("a", "0.8.0",
			aRequested(store.UpgradeRequest{Version: "0.8.1", At: upT0.Add(-40 * time.Minute), Attempt: 1}),
			aLast("0.8.1", "failed", time.Date(2026, 11, 10, 14, 30, 0, 0, time.UTC))),
			"the agent's last attempt at 0.8.1 failed at 14:30 UTC; try again after 15:30 UTC"},
		{"already-runs", "0.8.1", upAgent("a", "0.8.1"), "agent already runs 0.8.1 (central is 0.8.1)"},
		{"pending", "0.8.1", upAgent("a", "0.8.0", pending), "an upgrade to 0.8.1 is already in progress (requested 14:58 UTC)"},
		{"eligible-no-ring", "0.8.1", upAgent("a", "0.8.0", aEnv("other")), ""},
		{"eligible-self-update", "0.8.1", upAgent("a", "0.8.0", func(a *RolloutAgent) { a.Report.Method = agentproto.UpgradeMethodSelf }), ""},
		{"self-update-unavailable", "0.8.1", upAgent("a", "0.8.0", aUnsupported("this build has no release key"),
			func(a *RolloutAgent) { a.Report.Method = agentproto.UpgradeMethodSelf }), "this build has no release key"},
		{"eligible-silent", "0.8.1", upAgent("a", "0.8.0", aSilent), ""},
		{"eligible-old-failure", "0.8.1", upAgent("a", "0.8.0",
			aRequested(store.UpgradeRequest{Version: "0.8.1", At: upT0.Add(-70 * time.Minute), Attempt: 3}),
			aLast("0.8.1", "failed", upT0.Add(-61*time.Minute))), ""},
		{"eligible-failure-other-version", "0.8.2", upAgent("a", "0.8.0",
			aRequested(store.UpgradeRequest{Version: "0.8.1", At: upT0.Add(-20 * time.Minute), Attempt: 1}),
			aLast("0.8.1", "failed", upT0.Add(-10*time.Minute))), ""},
	}
	for _, row := range rows {
		t.Run(row.name, func(t *testing.T) {
			require.Equal(t, row.want, ManualUpgradeRefusal(row.central, row.agent, upT0))
		})
	}
}

func TestSupportsUpgrade(t *testing.T) {
	for v, want := range map[string]bool{"0.8.0": true, "0.8.1": true, "1.0.0": true, "0.7.4": false, "dev": false, "": false} {
		require.Equal(t, want, supportsUpgrade(v), v)
	}
}
