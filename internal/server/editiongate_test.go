package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"uptight.io/uptight/internal/config"
	"uptight.io/uptight/internal/edition"
	"uptight.io/uptight/internal/edition/editiontest"
	"uptight.io/uptight/internal/store"
	"uptight.io/uptight/internal/testutil"
)

// These tests turn the paid features off with editiontest.Without, so they
// hold in the Community build and in the Pro build's run of this package.

// outboxCount counts incident id's outbox rows of event (any status when
// status is "").
func outboxCount(t *testing.T, st *store.Store, id int64, event, status string) int {
	t.Helper()
	var n int
	require.NoError(t, st.Pool().QueryRow(context.Background(), `SELECT count(*) FROM outbox
		WHERE incident_id = $1 AND event = $2 AND ($3 = '' OR status = $3)`, id, event, status).Scan(&n))
	return n
}

// outboxChannels lists incident id's outbox channels of event.
func outboxChannels(t *testing.T, st *store.Store, id int64, event string) []string {
	t.Helper()
	rows, err := st.Pool().Query(context.Background(),
		`SELECT channel FROM outbox WHERE incident_id = $1 AND event = $2 ORDER BY id`, id, event)
	require.NoError(t, err)
	defer rows.Close()
	var out []string
	for rows.Next() {
		var ch string
		require.NoError(t, rows.Scan(&ch))
		out = append(out, ch)
	}
	require.NoError(t, rows.Err())
	return out
}

func chainCount(t *testing.T, st *store.Store) int {
	t.Helper()
	var n int
	require.NoError(t, st.Pool().QueryRow(context.Background(), `SELECT count(*) FROM escalation_chains`).Scan(&n))
	return n
}

// configWarnings is the live config's warnings (GET /api/v1/config/status).
func configWarnings(t *testing.T, e *cfgEnv) []string {
	t.Helper()
	var v ConfigStatusView
	require.NoError(t, json.Unmarshal([]byte(mustGet(t, e, "/api/v1/config/status")), &v))
	return v.Warnings
}

// editionWarning is the one warning of editionWarnings in ws ("" for none).
func editionWarning(ws []string) string {
	for _, w := range ws {
		if strings.HasPrefix(w, "escalations: ") && strings.Contains(w, "not running") {
			return w
		}
	}
	return ""
}

// TestEscalationRuleWithoutFeatureStillNotifies: without the escalations
// feature an incident under a rule with an escalation is told to the rule's
// channels at open and at resolve, no chain starts and ack works.
func TestEscalationRuleWithoutFeatureStillNotifies(t *testing.T) {
	editiontest.Without(t, edition.Escalations)
	e := newEscEnv(t)
	ctx := context.Background()
	needs := edition.Needs(edition.Escalations)

	id := e.openIncident(t, e.tg, "site")
	require.Equal(t, []string{"hook"}, outboxChannels(t, e.st, id, "opened"), "the rule's channel is told at open")
	start := time.Now()
	for _, at := range []time.Duration{0, 20 * time.Minute, 40 * time.Minute, 2 * time.Hour} {
		n, err := e.s.enqueueEscalations(ctx, start.Add(at), nil)
		require.NoError(t, err)
		require.Zero(t, n)
	}
	require.Zero(t, chainCount(t, e.st), "no chain starts")
	require.Zero(t, outboxCount(t, e.st, id, "escalation", ""), "no escalation step is sent")

	v, raw := e.escalation(t, id)
	require.Empty(t, v.Chains)
	require.Contains(t, raw, fmt.Sprintf(`"not_running":%q`, needs))

	code, body := e.do(t, http.MethodGet, "/api/v1/escalations", "")
	require.Equal(t, http.StatusOK, code, body)
	var l listResponse[EscalationView]
	require.NoError(t, json.Unmarshal([]byte(body), &l), body)
	require.Len(t, l.Items, 1)
	require.Equal(t, needs, l.Items[0].NotRunning)

	code, body = e.do(t, http.MethodPost, fmt.Sprintf("/api/v1/incidents/%d/ack", id), "")
	require.Equal(t, http.StatusOK, code, body)
	v, _ = e.escalation(t, id)
	require.Equal(t, "alice", v.AckedBy)

	e.tg.code.Store(http.StatusOK)
	require.Eventually(t, func() bool {
		open, err := e.st.OpenIncidents(ctx)
		require.NoError(t, err)
		_, ok := open["site"]
		return !ok
	}, waitFor, tick, "site resolves")
	require.Equal(t, []string{"hook"}, outboxChannels(t, e.st, id, "resolved"), "the rule's channel is told at resolve")
	require.Zero(t, outboxCount(t, e.st, id, "escalation", ""))

	// A plain incident (no escalation) carries no not_running.
	plain := e.openIncident(t, e.plain, "plain")
	_, raw = e.escalation(t, plain)
	require.NotContains(t, raw, "not_running")
}

// TestEscalationRemindersWithoutFeature: remind_every still re-notifies the
// rule's channels without the escalations feature.
func TestEscalationRemindersWithoutFeature(t *testing.T) {
	editiontest.Without(t, edition.Escalations)
	plain := newTarget(t, http.StatusOK)
	e := newConfigEnvYAML(t, func(site string) string {
		return strings.Replace(escalationYAML(site, plain.URL), "    channels: [hook]\n    escalation: crit\n",
			"    channels: [hook]\n    remind_every: 1m\n    escalation: crit\n", 1)
	})
	ctx := context.Background()
	id := (&escEnv{e, plain}).openIncident(t, e.tg, "site")
	_, err := e.st.EnqueueReminders(ctx, time.Now().Add(5*time.Minute), e.s.skipReminder, nil)
	require.NoError(t, err)
	require.Equal(t, []string{"hook"}, outboxChannels(t, e.st, id, "reminder"))
	n, err := e.s.enqueueEscalations(ctx, time.Now().Add(time.Hour), nil)
	require.NoError(t, err)
	require.Zero(t, n)
	require.Zero(t, outboxCount(t, e.st, id, "escalation", ""))
}

// TestEditionWarningOnLoadReloadAndDryRun: escalation and on-call config
// loads without the feature, with one warning in the config status, the
// reload and the UI dry runs; with the feature there is none.
func TestEditionWarningOnLoadReloadAndDryRun(t *testing.T) {
	editiontest.Without(t, edition.Escalations)
	e := newEscEnv(t)
	w := editionWarning(configWarnings(t, e.cfgEnv))
	require.Equal(t, "escalations: 1 escalation(s) (crit) and 1 on-call rotation(s) (primary) are accepted but not "+
		"running: escalation and on-call need an Uptight Team license. Alert rules still notify their own channels "+
		"at open, in reminders and at resolve.", w)

	res := e.s.Reload(context.Background(), true)
	require.Empty(t, res.Problems)
	require.NotEmpty(t, editionWarning(configWarnings(t, e.cfgEnv)), "a reload keeps the warning")

	validate := func(slug, spec string) []string {
		t.Helper()
		code, body := e.do(t, http.MethodPost, "/api/v1/config/"+slug+"/validate", specBody(t, spec))
		require.Equal(t, http.StatusOK, code, body)
		var v struct {
			Warnings []string `json:"warnings"`
		}
		require.NoError(t, json.Unmarshal([]byte(body), &v), body)
		return v.Warnings
	}
	esc := "name: ui-esc\nsteps:\n  - after: 5m\n    notify: [pager-b]\n"
	ws := validate("escalations", esc)
	require.Contains(t, editionWarning(ws), "2 escalation(s) (crit, ui-esc)")
	ws = validate("oncall", "name: ui-rot\nstart: "+oncallStart()+"\nrotation: [pager-a]\n")
	require.Contains(t, editionWarning(ws), "2 on-call rotation(s) (primary, ui-rot)")
	ws = validate("alert-rules", "name: ui-rule\nmatch: {check: [plain]}\nchannels: [hook]\nescalation: crit\n")
	require.NotEmpty(t, editionWarning(ws), "a rule naming an escalation")
	ws = validate("checks", checkSpec("ui-check", "info"))
	require.Empty(t, editionWarning(ws), "other kinds do not repeat it")

	// A save answers with the same warnings and not_running, so the web UI
	// can say the object will not run (without Validate first).
	written := func(code int, body string) ConfigObjectView {
		t.Helper()
		require.Contains(t, []int{http.StatusOK, http.StatusCreated}, code, body)
		var v ConfigObjectView
		require.NoError(t, json.Unmarshal([]byte(body), &v), body)
		return v
	}
	code, body := e.do(t, http.MethodPost, "/api/v1/config/escalations", specBody(t, esc))
	require.Equal(t, http.StatusCreated, code, body)
	v := written(code, body)
	require.Contains(t, editionWarning(v.Warnings), "(crit, ui-esc)")
	require.Equal(t, "escalation and on-call need an Uptight Team license", v.NotRunning)
	require.Contains(t, editionWarning(configWarnings(t, e.cfgEnv)), "(crit, ui-esc)", "a UI write updates the status")
	code, body = e.do(t, http.MethodPut, "/api/v1/config/escalations/ui-esc",
		putBody(t, v.Version, "name: ui-esc\nsteps:\n  - after: 10m\n    notify: [pager-b]\n"))
	require.Equal(t, http.StatusOK, code, body)
	v = written(code, body)
	require.NotEmpty(t, editionWarning(v.Warnings))
	require.NotEmpty(t, v.NotRunning, "an update says so too")
	v = written(e.do(t, http.MethodPost, "/api/v1/config/checks", specBody(t, checkSpec("ui-check", "info"))))
	require.Empty(t, v.NotRunning, "other kinds are not gated")
	require.Empty(t, editionWarning(v.Warnings))

	editiontest.With(t, edition.Escalations)
	res = e.s.Reload(context.Background(), true)
	require.Empty(t, res.Problems)
	require.Empty(t, editionWarning(configWarnings(t, e.cfgEnv)), "with the feature there is no warning")
	require.Empty(t, editionWarning(validate("escalations", "name: ui-esc2\nsteps:\n  - after: 5m\n    notify: [pager-b]\n")))
	v = written(e.do(t, http.MethodPost, "/api/v1/config/escalations", specBody(t, "name: ui-esc2\nsteps:\n  - after: 5m\n    notify: [pager-b]\n")))
	require.Empty(t, v.NotRunning, "with the feature it runs")
	require.Empty(t, editionWarning(v.Warnings))
}

// TestEditionWarningFollowsRuntimeEdition: a license change at runtime (the
// Pro build's daily re-check calls edition.Set without a reload) shows in
// the config status at once, in both directions, and the escalation sweep
// logs the transition once.
func TestEditionWarningFollowsRuntimeEdition(t *testing.T) {
	editiontest.With(t, edition.Escalations)
	e := newEscEnv(t)
	ctx := context.Background()
	require.Empty(t, editionWarning(configWarnings(t, e.cfgEnv)))
	_, err := e.s.enqueueEscalations(ctx, time.Now(), nil)
	require.NoError(t, err)
	logs := captureServerLogs(t)

	editiontest.Without(t, edition.Escalations)
	require.Contains(t, editionWarning(configWarnings(t, e.cfgEnv)), "are accepted but not running",
		"a lapse shows without a reload")
	res := e.s.Reload(ctx, false)
	require.True(t, res.Unchanged)
	require.NotEmpty(t, editionWarning(configWarnings(t, e.cfgEnv)), "an unchanged poll keeps it")
	for range 2 {
		_, err = e.s.enqueueEscalations(ctx, time.Now(), nil)
		require.NoError(t, err)
	}
	require.Equal(t, 1, strings.Count(logs.String(), "are accepted but not running"), "the sweep logs the lapse once")

	editiontest.With(t, edition.Escalations)
	require.Empty(t, editionWarning(configWarnings(t, e.cfgEnv)), "a license shows without a reload")
	_, err = e.s.enqueueEscalations(ctx, time.Now(), nil)
	require.NoError(t, err)
	require.Contains(t, logs.String(), "escalations running again", "the sweep logs the return")
}

// TestOnCallWithoutFeature: the rotation reads with not_running, a new
// override is 403 and deleting one still works.
func TestOnCallWithoutFeature(t *testing.T) {
	editiontest.Without(t, edition.Escalations)
	e := newOnCallEnv(t, "")
	needs := edition.Needs(edition.Escalations)
	require.Contains(t, editionWarning(configWarnings(t, e)), "1 on-call rotation(s) (primary) is accepted")

	items := e.onCall(t)
	require.Len(t, items, 1)
	require.Equal(t, needs, items[0].NotRunning)
	require.NotEmpty(t, items[0].Current.Channel, "the schedule still reads")

	now := time.Now()
	code, body := e.postOverride(t, "primary", map[string]string{"channel": "c",
		"starts_at": rfc(now.Add(-time.Minute)), "ends_at": rfc(now.Add(time.Hour)), "reason": "swap"})
	require.Equal(t, http.StatusForbidden, code, body)
	require.JSONEq(t, fmt.Sprintf(`{"error":%q,"needs":"escalations"}`, needs), body)

	o, err := e.st.CreateOnCallOverride(context.Background(), config.OnCallOverride{Rotation: "primary", Channel: "c",
		StartsAt: now.Add(-time.Minute).UTC(), EndsAt: now.Add(time.Hour).UTC(), CreatedBy: "bob", CreatedAt: now.UTC()})
	require.NoError(t, err)
	code, body = e.do(t, http.MethodDelete, fmt.Sprintf("/api/v1/oncall/primary/overrides/%d", o.ID), "")
	require.Equal(t, http.StatusNoContent, code, body)
	require.Empty(t, e.onCall(t)[0].Overrides)

	editiontest.With(t, edition.Escalations)
	require.Empty(t, e.onCall(t)[0].NotRunning)
	code, body = e.postOverride(t, "primary", map[string]string{"channel": "c",
		"starts_at": rfc(now.Add(-time.Minute)), "ends_at": rfc(now.Add(time.Hour)), "reason": "swap"})
	require.Equal(t, http.StatusCreated, code, body)
}

// TestExplainWithoutFeature: Who gets told marks each chain not running and
// sends its steps nowhere.
func TestExplainWithoutFeature(t *testing.T) {
	editiontest.Without(t, edition.Escalations)
	e := newEscEnv(t)
	explain := func() RouteExplanation {
		t.Helper()
		code, body := e.do(t, http.MethodGet, "/api/v1/alerting/explain?check=site", "")
		require.Equal(t, http.StatusOK, code, body)
		var ex RouteExplanation
		require.NoError(t, json.Unmarshal([]byte(body), &ex), body)
		return ex
	}
	ex := explain()
	require.Equal(t, []string{"hook"}, ex.Channels)
	require.Len(t, ex.Escalations, 1)
	require.Equal(t, edition.Needs(edition.Escalations), ex.Escalations[0].NotRunning)
	require.Len(t, ex.Escalations[0].Steps, 3)
	for _, st := range ex.Escalations[0].Steps {
		require.Equal(t, []string{}, st.NowGoesTo)
		require.Equal(t, []string{}, st.AlreadyTold)
		require.NotEmpty(t, st.Notify, "the configured steps still show")
	}

	editiontest.With(t, edition.Escalations)
	ex = explain()
	require.Empty(t, ex.Escalations[0].NotRunning)
	require.Contains(t, ex.Escalations[0].Steps[0].NowGoesTo, "slack")
	require.Len(t, ex.Escalations[0].Steps[0].NowGoesTo, 2, "slack and the on-call member")
}

// TestAuditViewerWithoutFeature: reading the audit log is 403 without the
// feature, while every action still records its row.
func TestAuditViewerWithoutFeature(t *testing.T) {
	editiontest.Without(t, edition.AuditLog)
	e := newEscEnv(t)
	ctx := context.Background()
	count := func() int {
		rows, err := e.st.ListAudit(ctx, store.AuditFilter{Limit: 500})
		require.NoError(t, err)
		return len(rows)
	}

	code, body := e.do(t, http.MethodGet, "/api/v1/audit", "")
	require.Equal(t, http.StatusForbidden, code, body)
	require.JSONEq(t, fmt.Sprintf(`{"error":%q,"needs":"audit_log"}`, edition.Needs(edition.AuditLog)), body)
	code, _ = admin(t, http.MethodGet, e.url+"/api/v1/audit", "", "Authorization", "")
	require.Equal(t, http.StatusUnauthorized, code, "the token is checked first")

	before := count()
	code, body = e.do(t, http.MethodPost, "/api/v1/mutes", `{"kind":"check","target":"plain","duration":"30m"}`)
	require.Equal(t, http.StatusCreated, code, body)
	require.Equal(t, before+1, count(), "mute.create is recorded")
	code, body = e.do(t, http.MethodPost, "/api/v1/config/checks", specBody(t, checkSpec("ui-check", "info")))
	require.Equal(t, http.StatusCreated, code, body)
	require.Equal(t, before+2, count(), "config.create is recorded")
	id := e.openIncident(t, e.tg, "site")
	code, body = e.do(t, http.MethodPost, fmt.Sprintf("/api/v1/incidents/%d/ack", id), "")
	require.Equal(t, http.StatusOK, code, body)
	require.Equal(t, before+3, count(), "incident.ack is recorded")

	editiontest.With(t, edition.AuditLog)
	var l listResponse[AuditView]
	code, body = e.do(t, http.MethodGet, "/api/v1/audit", "")
	require.Equal(t, http.StatusOK, code, body)
	require.NoError(t, json.Unmarshal([]byte(body), &l), body)
	require.Len(t, l.Items, before+3, "rows recorded without the feature show once it is on")
	require.Equal(t, "incident.ack", l.Items[0].Action)
}

// TestMCPAuditLogWithoutFeature: the MCP tool relays the API's reason.
func TestMCPAuditLogWithoutFeature(t *testing.T) {
	editiontest.Without(t, edition.AuditLog)
	e, _ := newMCPEnv(t, false)
	cs := testutil.MCPSession(t, mcpURL(e.url), testMCPToken)
	res := testutil.MCPCall(t, cs, "audit_log", map[string]any{})
	require.True(t, res.IsError)
	require.Contains(t, testutil.MCPText(t, res, 0), edition.Needs(edition.AuditLog))
}

// TestEscalationLicenseLapse: chains started with the feature stop
// advancing when it goes, without being stopped; rows already queued are
// kept; the feature's return resumes them one step per sweep.
func TestEscalationLicenseLapse(t *testing.T) {
	editiontest.With(t, edition.Escalations)
	e := newEscEnv(t)
	ctx := context.Background()
	id := e.openIncident(t, e.tg, "site")
	start := time.Now()

	n, err := e.s.enqueueEscalations(ctx, start, nil)
	require.NoError(t, err)
	require.Equal(t, 1, n, "step 1 at once")
	require.Equal(t, 2, outboxCount(t, e.st, id, "escalation", "pending"), "slack and the on-call member")

	editiontest.Without(t, edition.Escalations)
	for _, at := range []time.Duration{20 * time.Minute, 40 * time.Minute} {
		n, err = e.s.enqueueEscalations(ctx, start.Add(at), nil)
		require.NoError(t, err)
		require.Zero(t, n, "no step while the feature is off")
	}
	require.Equal(t, 2, outboxCount(t, e.st, id, "escalation", "pending"), "queued rows are kept, not cancelled")
	v, raw := e.escalation(t, id)
	require.Len(t, v.Chains, 1)
	require.Equal(t, "running", v.Chains[0].State, "the chain is not stopped")
	require.Equal(t, 2, v.Chains[0].NextStep)
	require.Contains(t, raw, `"not_running":`)

	editiontest.With(t, edition.Escalations)
	at := start.Add(40 * time.Minute)
	n, err = e.s.enqueueEscalations(ctx, at, nil)
	require.NoError(t, err)
	require.Equal(t, 1, n, "one overdue step per sweep, no burst")
	require.Equal(t, "pager-b", outboxChannels(t, e.st, id, "escalation")[2])
	require.Len(t, outboxChannels(t, e.st, id, "escalation"), 3)
	n, err = e.s.enqueueEscalations(ctx, at, nil)
	require.NoError(t, err)
	require.Equal(t, 1, n, "the next sweep sends step 3")
	require.Equal(t, "mail-mgr", outboxChannels(t, e.st, id, "escalation")[3])
	v, raw = e.escalation(t, id)
	require.Equal(t, "stopped", v.Chains[0].State)
	require.Equal(t, "finished", v.Chains[0].StopReason)
	require.NotContains(t, raw, "not_running")
}

// TestEscalationLapseAckStopsChain: without the feature, an ack still stops
// a chain started with it and cancels its queued rows.
func TestEscalationLapseAckStopsChain(t *testing.T) {
	editiontest.With(t, edition.Escalations)
	e := newEscEnv(t)
	ctx := context.Background()
	id := e.openIncident(t, e.tg, "site")
	n, err := e.s.enqueueEscalations(ctx, time.Now(), nil)
	require.NoError(t, err)
	require.Equal(t, 1, n)

	editiontest.Without(t, edition.Escalations)
	code, body := e.do(t, http.MethodPost, fmt.Sprintf("/api/v1/incidents/%d/ack", id), "")
	require.Equal(t, http.StatusOK, code, body)
	v, _ := e.escalation(t, id)
	require.Len(t, v.Chains, 1)
	require.Equal(t, "stopped", v.Chains[0].State)
	require.Equal(t, "acked", v.Chains[0].StopReason)
	require.Equal(t, "alice", v.Chains[0].StoppedBy)
	require.Zero(t, outboxCount(t, e.st, id, "escalation", "pending"))
	require.Equal(t, 2, outboxCount(t, e.st, id, "escalation", "cancelled"))

	editiontest.With(t, edition.Escalations)
	n, err = e.s.enqueueEscalations(ctx, time.Now().Add(time.Hour), nil)
	require.NoError(t, err)
	require.Zero(t, n, "an acked chain stays stopped when the feature returns")
}

// TestEditionWarnings covers the warning text without a server.
func TestEditionWarnings(t *testing.T) {
	editiontest.Without(t, edition.Escalations)
	require.Empty(t, editionWarnings(&config.Config{}))
	one := editionWarnings(&config.Config{OnCall: []config.OnCall{{Name: "p"}}})
	require.Equal(t, []string{"escalations: 1 on-call rotation(s) (p) is accepted but not running: " +
		edition.Needs(edition.Escalations) + ". Alert rules still notify their own channels at open, in reminders " +
		"and at resolve."}, one)
	two := editionWarnings(&config.Config{Escalations: []config.Escalation{{Name: "a"}, {Name: "b"}}})
	require.Len(t, two, 1)
	require.Contains(t, two[0], "2 escalation(s) (a, b) are accepted")

	editiontest.With(t, edition.Escalations)
	require.Empty(t, editionWarnings(&config.Config{OnCall: []config.OnCall{{Name: "p"}}}))
	require.Empty(t, notRunning(edition.Escalations))
}
