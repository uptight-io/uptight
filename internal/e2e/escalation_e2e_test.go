package e2e

import (
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"uptight.io/uptight/internal/alert"
	"uptight.io/uptight/internal/config"
	"uptight.io/uptight/internal/edition"
	"uptight.io/uptight/internal/edition/editiontest"
	"uptight.io/uptight/internal/server"
	"uptight.io/uptight/internal/testutil"
)

// escalationTmpl is the git config of the escalation e2e tests: channels
// rule, pager-a and pager-b, the daily rotation primary (pager-a today), the
// escalation crit (oncall:primary at once, pager-b after stepAfter), the
// catch-all rule all and the untagged checks site1 and site2 (plus extra).
const escalationTmpl = `defaults:
  config_quiet: 0s # these tests expect alerts at once after a reload
  interval: 1s
  fail_threshold: 1
  recovery_threshold: 1
channels:
  - name: rule
    type: webhook
    url: %[1]s
  - name: pager-a
    type: webhook
    url: %[2]s
  - name: pager-b
    type: webhook
    url: %[3]s
oncall:
  - name: primary
    timezone: UTC
    every: 1d
    handoff: { at: "00:00" }
    start: %[4]s
    rotation: [pager-a, pager-b]
escalations:
  - name: crit
    steps:
      - after: 0s
        notify: [oncall:primary]
      - after: %[5]s
        notify: [pager-b]
alert_rules:
  - name: all
    match: {}
    channels: [rule]
    escalation: crit
checks:
%[6]s`

// escalationCheck is an untagged http check (no storm settle) against url.
func escalationCheck(name, url string) string {
	return fmt.Sprintf(`  - name: %s
    type: http
    env: prod
    severity: critical
    url: %s
    interval: 1s
    fail_threshold: 1
`, name, url)
}

// rotationStart is today's UTC date, the start of rotation primary, so
// today's shift is pager-a. Close to midnight it first waits for the next
// day, so the shift cannot change during a test.
func rotationStart(t *testing.T) string {
	t.Helper()
	now := time.Now().UTC()
	midnight := now.Truncate(24 * time.Hour).Add(24 * time.Hour)
	if left := midnight.Sub(now); left < 2*time.Minute {
		t.Logf("waiting %s for the UTC day to change", left)
		time.Sleep(left + time.Second)
	}
	return time.Now().UTC().Format(time.DateOnly)
}

// escalationConfig is escalationTmpl with checks site1 and site2 against
// targetURL, plus extra (more check entries, may be "").
func escalationConfig(rule, pagerA, pagerB, targetURL, stepAfter, start, extra string) string {
	return fmt.Sprintf(escalationTmpl, rule, pagerA, pagerB, start, stepAfter,
		escalationCheck("site1", targetURL)+escalationCheck("site2", targetURL)+extra)
}

// steps returns the escalation steps rc got for check, in arrival order.
func steps(rc *receiver, check string) []int {
	var out []int
	for _, n := range rc.events(check, alert.EventEscalation) {
		step := 0
		if n.Escalation != nil {
			step = n.Escalation.Step
		}
		out = append(out, step)
	}
	return out
}

func writeEscalationConfig(t *testing.T, dir, yaml string) {
	t.Helper()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "config.yaml"), []byte(yaml), 0o600))
}

func TestEscalationEndToEnd(t *testing.T) {
	editiontest.With(t, edition.Escalations)
	dbURL := testutil.NewDB(t)
	dir := t.TempDir()
	rule, pagerA, pagerB := newReceiver(t), newReceiver(t), newReceiver(t)
	tg := newTarget(t, http.StatusInternalServerError)
	start := rotationStart(t)
	writeEscalationConfig(t, dir, escalationConfig(rule.URL, pagerA.URL, pagerB.URL, tg.URL, "4s", start, ""))

	n := startHANode(t, dbURL, dir, rule.URL, "a", func(_ *config.ServerConfig, s *server.Server) {
		s.EscalationInterval = 200 * time.Millisecond
	})
	base := n.srv.URL

	// 1. The rule's channel gets the opens; the on-call person (pager-a)
	// gets step 1 of each.
	for _, c := range []string{"site1", "site2"} {
		eventually(t, func() bool { return len(rule.events(c, alert.EventOpened)) == 1 }, "opened for %s", c)
		eventually(t, func() bool { return len(steps(pagerA, c)) == 1 }, "step 1 for %s on pager-a", c)
		got := pagerA.events(c, alert.EventEscalation)[0]
		require.Equal(t, 1, got.Escalation.Step)
		require.Equal(t, "crit", got.Escalation.Name)
		require.True(t, strings.HasPrefix(alert.Title(got), "ESCALATION (step 1, not acknowledged after"), alert.Title(got))
		require.Equal(t, "https://uptight.example.com/incidents/"+strconv.FormatInt(got.IncidentID, 10), got.Link)
	}

	// 2. site2 is acknowledged before its step 2 is due.
	inc2, ok := haIncident(t, base, "site2")
	require.True(t, ok)
	code, body := haAPI(t, base, http.MethodPost, "/api/v1/incidents/"+strconv.FormatInt(inc2.ID, 10)+"/ack", nil)
	require.Equal(t, http.StatusOK, code, string(body))

	// 3. Only site1 reaches step 2 (pager-b).
	eventually(t, func() bool { return len(steps(pagerB, "site1")) == 1 }, "step 2 for site1 on pager-b")
	require.Equal(t, []int{2}, steps(pagerB, "site1"))

	// 4. The ack stopped site2's chain for good.
	time.Sleep(haSettle + 4*time.Second)
	require.Empty(t, pagerB.events("site2", alert.EventEscalation), "an acked incident is not escalated")
	require.Equal(t, []int{2}, steps(pagerB, "site1"), "a finished chain sends nothing more")
	require.Equal(t, []int{1}, steps(pagerA, "site2"))
	var esc server.IncidentEscalationView
	require.True(t, haGet(t, base, "/api/v1/incidents/"+strconv.FormatInt(inc2.ID, 10)+"/escalation", &esc))
	require.Len(t, esc.Chains, 1)
	require.Equal(t, "stopped", esc.Chains[0].State)
	require.Equal(t, "acked", esc.Chains[0].StopReason)
	require.Equal(t, webUser, esc.Chains[0].StoppedBy)

	// 5. An override puts pager-b on call; oncall:primary resolves to it
	// when the next chain's step is sent.
	now := time.Now().UTC()
	code, body = haAPI(t, base, http.MethodPost, "/api/v1/oncall/primary/overrides", map[string]string{
		"channel":   "pager-b",
		"starts_at": now.Add(-time.Minute).Format(time.RFC3339),
		"ends_at":   now.Add(time.Hour).Format(time.RFC3339),
		"reason":    "e2e cover",
	})
	require.Equal(t, http.StatusCreated, code, string(body))
	var oc webList[server.OnCallView]
	require.True(t, haGet(t, base, "/api/v1/oncall", &oc))
	require.Len(t, oc.Items, 1)
	require.Equal(t, "pager-b", oc.Items[0].Current.Channel)

	writeEscalationConfig(t, dir, escalationConfig(rule.URL, pagerA.URL, pagerB.URL, tg.URL, "4s", start,
		escalationCheck("site3", tg.URL)))
	var reload server.ReloadResult
	code, body = haAPI(t, base, http.MethodPost, "/api/v1/config/reload", nil)
	require.Equal(t, http.StatusOK, code, string(body))
	require.NoError(t, json.Unmarshal(body, &reload))
	require.True(t, reload.Applied, string(body))
	eventually(t, func() bool { return len(rule.events("site3", alert.EventOpened)) == 1 }, "opened for site3")
	eventually(t, func() bool { return len(steps(pagerB, "site3")) >= 1 }, "step 1 for site3 on pager-b")
	require.Equal(t, 1, steps(pagerB, "site3")[0])
	require.Empty(t, pagerA.events("site3", alert.EventEscalation), "the overridden person is not paged")

	// 6. Recovery: "resolved" goes to every channel the incident reached.
	tg.code.Store(http.StatusOK)
	for _, rc := range []*receiver{rule, pagerA, pagerB} {
		eventually(t, func() bool { return len(rc.events("site1", alert.EventResolved)) == 1 }, "resolved for site1")
	}
	for _, rc := range []*receiver{rule, pagerA} {
		eventually(t, func() bool { return len(rc.events("site2", alert.EventResolved)) == 1 }, "resolved for site2")
	}
	for _, rc := range []*receiver{rule, pagerB} {
		eventually(t, func() bool { return len(rc.events("site3", alert.EventResolved)) == 1 }, "resolved for site3")
	}
	time.Sleep(haSettle)
	require.Empty(t, pagerB.events("site2", alert.EventResolved), "site2 never reached pager-b")
	require.Empty(t, pagerA.events("site3", alert.EventResolved), "site3 never reached pager-a")
	require.Len(t, rule.events("site1", alert.EventResolved), 1)
}

func TestHAEscalationSurvivesFailover(t *testing.T) {
	editiontest.With(t, edition.Escalations)
	dbURL := testutil.NewDB(t)
	dir := t.TempDir()
	rule, pagerA, pagerB := newReceiver(t), newReceiver(t), newReceiver(t)
	tg := newTarget(t, http.StatusInternalServerError)
	ok := newTarget(t, http.StatusOK)
	start := rotationStart(t)
	// site2 stays up: only site1 escalates.
	cfg := fmt.Sprintf(escalationTmpl, rule.URL, pagerA.URL, pagerB.URL, start, "6s",
		escalationCheck("site1", tg.URL)+escalationCheck("site2", ok.URL))
	writeEscalationConfig(t, dir, cfg)
	fast := func(_ *config.ServerConfig, s *server.Server) { s.EscalationInterval = 200 * time.Millisecond }

	a := startHANode(t, dbURL, dir, rule.URL, "a", func(sc *config.ServerConfig, s *server.Server) {
		fast(sc, s)
		s.SkipLeaseRelease = true // a crash: the lease is left to expire
	})
	eventually(t, func() bool { return haRole(t, a.srv.URL) == "leader" }, "a leads")
	b := startHANode(t, dbURL, dir, rule.URL, "b", fast)
	eventually(t, func() bool { return haRole(t, b.srv.URL) == "follower" }, "b follows")

	eventually(t, func() bool { return len(steps(pagerA, "site1")) == 1 }, "step 1 for site1 from a")

	// Hard-stop a before step 2 is due: b takes over once a's lease expires.
	require.NoError(t, a.stop())
	a.srv.Close()
	require.Eventually(t, func() bool { return haRole(t, b.srv.URL) == "leader" }, haFailover, tick, "b leads")

	require.Eventually(t, func() bool { return len(steps(pagerB, "site1")) >= 1 }, haFailover, tick, "step 2 after the failover")
	time.Sleep(haSettle)
	require.Equal(t, []int{2}, steps(pagerB, "site1"), "step 2 is sent exactly once")
	require.Equal(t, []int{1}, steps(pagerA, "site1"), "step 1 is not re-sent after the failover")
	require.Len(t, rule.events("site1", alert.EventOpened), 1)
	require.Empty(t, pagerA.events("site2", alert.EventEscalation))
}
