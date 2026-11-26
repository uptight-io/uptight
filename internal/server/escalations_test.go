package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"uptight.io/uptight/internal/config"
	"uptight.io/uptight/internal/edition"
	"uptight.io/uptight/internal/edition/editiontest"
	"uptight.io/uptight/internal/store"
)

// escalationYAML has checks site (rule all: hook + escalation crit) and
// plain (rule other: hook only), channels hook, slack, pager-a, pager-b and
// mail-mgr, the escalation crit (slack + oncall:primary at once, pager-b
// after 15m, mail-mgr after 30m) and the rotation primary [pager-a, pager-b].
func escalationYAML(siteURL, plainURL string) string {
	return "checks:\n" + checkYAML("site", siteURL) + checkYAML("plain", plainURL) + `channels:
  - name: hook
    type: webhook
    url: http://127.0.0.1:1/hook
  - name: slack
    type: webhook
    url: http://127.0.0.1:1/slack
  - name: pager-a
    type: webhook
    url: http://127.0.0.1:1/a
  - name: pager-b
    type: webhook
    url: http://127.0.0.1:1/b
  - name: mail-mgr
    type: webhook
    url: http://127.0.0.1:1/m
alert_rules:
  - name: all
    match:
      check: [site]
    channels: [hook]
    escalation: crit
  - name: other
    match:
      check: [plain]
    channels: [hook]
escalations:
  - name: crit
    steps:
      - after: 0s
        notify: [slack, oncall:primary]
      - after: 15m
        notify: [pager-b]
      - after: 30m
        notify: [mail-mgr]
oncall:
  - name: primary
    start: ` + oncallStart() + `
    rotation: [pager-a, pager-b]
`
}

// escEnv is a config env with escalationYAML; site and plain run against
// their own targets (both up).
type escEnv struct {
	*cfgEnv
	plain *target
}

func newEscEnv(t *testing.T) *escEnv {
	t.Helper()
	plain := newTarget(t, http.StatusOK)
	e := newConfigEnvYAML(t, func(site string) string { return escalationYAML(site, plain.URL) })
	return &escEnv{e, plain}
}

// openIncident fails tg and waits for check's open incident id.
func (e *escEnv) openIncident(t *testing.T, tg *target, check string) int64 {
	t.Helper()
	tg.code.Store(http.StatusInternalServerError)
	var id int64
	require.Eventually(t, func() bool {
		open, err := e.st.OpenIncidents(context.Background())
		require.NoError(t, err)
		inc, ok := open[check]
		id = inc.ID
		return ok
	}, waitFor, tick, "open incident of %s", check)
	return id
}

// escalation GETs an incident's escalation.
type incidentEscalation struct {
	IncidentID int64       `json:"incident_id"`
	AckedBy    string      `json:"acked_by"`
	Chains     []ChainView `json:"chains"`
}

func (e *escEnv) escalation(t *testing.T, id int64) (incidentEscalation, string) {
	t.Helper()
	code, body := e.do(t, http.MethodGet, fmt.Sprintf("/api/v1/incidents/%d/escalation", id), "")
	require.Equal(t, http.StatusOK, code, body)
	var v incidentEscalation
	require.NoError(t, json.Unmarshal([]byte(body), &v), body)
	require.NotNil(t, v.Chains, body)
	return v, body
}

func TestEscalationsAPI(t *testing.T) {
	editiontest.With(t, edition.Escalations)
	e := newEscEnv(t)
	code, body := e.do(t, http.MethodGet, "/api/v1/escalations", "")
	require.Equal(t, http.StatusOK, code, body)
	var l struct {
		Items []EscalationView `json:"items"`
	}
	require.NoError(t, json.Unmarshal([]byte(body), &l), body)
	require.Len(t, l.Items, 1)
	v := l.Items[0]
	require.Equal(t, "crit", v.Name)
	require.Equal(t, "config.yaml", v.File)
	require.Equal(t, []string{"down"}, v.Levels)
	require.Len(t, v.Steps, 3)
	require.Equal(t, int64(0), v.Steps[0].AfterMS)
	require.Equal(t, []string{"slack", "oncall:primary"}, v.Steps[0].Notify)
	require.Equal(t, int64(900000), v.Steps[1].AfterMS)
	require.Equal(t, []string{"pager-b"}, v.Steps[1].Notify)
	require.Zero(t, v.RepeatLastEveryMS)
	require.Equal(t, []string{"all"}, v.Rules)
	require.Zero(t, v.Active)

	id := e.openIncident(t, e.tg, "site")
	_, err := e.s.enqueueEscalations(context.Background(), time.Now(), nil)
	require.NoError(t, err)
	code, body = e.do(t, http.MethodGet, "/api/v1/escalations", "")
	require.Equal(t, http.StatusOK, code, body)
	require.NoError(t, json.Unmarshal([]byte(body), &l), body)
	require.Equal(t, 1, l.Items[0].Active, "incident %d has a live chain", id)
}

func TestIncidentEscalationAPI(t *testing.T) {
	editiontest.With(t, edition.Escalations)
	e := newEscEnv(t)
	ctx := context.Background()
	id := e.openIncident(t, e.tg, "site")

	v, _ := e.escalation(t, id)
	require.Equal(t, id, v.IncidentID)
	require.Empty(t, v.Chains, "chains are created by the sweep")

	n, err := e.s.enqueueEscalations(ctx, time.Now(), nil)
	require.NoError(t, err)
	require.Positive(t, n)
	v, _ = e.escalation(t, id)
	require.Len(t, v.Chains, 1)
	c := v.Chains[0]
	require.Equal(t, "crit", c.Escalation)
	require.Equal(t, "incident", c.Owner)
	require.Zero(t, c.GroupID)
	require.Equal(t, "running", c.State)
	require.Empty(t, c.PauseReason)
	require.Empty(t, c.StopReason)
	require.Nil(t, c.StoppedAt)
	require.Equal(t, 3, c.Steps)
	require.Equal(t, 2, c.NextStep)
	require.NotNil(t, c.NextDueAt)
	require.WithinDuration(t, c.StartedAt.Add(15*time.Minute), *c.NextDueAt, time.Second)
	require.Equal(t, []string{"pager-b"}, c.NextNotify)
	require.Len(t, c.Sends, 1)
	require.Equal(t, 1, c.Sends[0].Step)
	require.False(t, c.Sends[0].Repeat)
	require.Contains(t, c.Sends[0].Channels, "slack")
	require.Len(t, c.Sends[0].Channels, 2, "slack and the on-call member")

	code, body := e.do(t, http.MethodPost, fmt.Sprintf("/api/v1/incidents/%d/ack", id), "")
	require.Equal(t, http.StatusOK, code, body)
	v, raw := e.escalation(t, id)
	require.Equal(t, "alice", v.AckedBy)
	c = v.Chains[0]
	require.Equal(t, "stopped", c.State)
	require.Equal(t, "acked", c.StopReason)
	require.Equal(t, "alice", c.StoppedBy)
	require.NotNil(t, c.StoppedAt)
	require.Zero(t, c.NextStep)
	require.Nil(t, c.NextDueAt)
	require.Equal(t, []string{}, c.NextNotify)
	require.Contains(t, raw, `"next_due_at":null`)
	require.Contains(t, raw, `"next_notify":[]`)

	code, body = e.do(t, http.MethodGet, fmt.Sprintf("/api/v1/incidents/%d", id), "")
	require.Equal(t, http.StatusOK, code, body)
	var detail struct {
		Timeline []TimelineEntry `json:"timeline"`
	}
	require.NoError(t, json.Unmarshal([]byte(body), &detail), body)
	var cancelled int
	for _, en := range detail.Timeline {
		if en.Kind == "notification" && en.Event == "escalation" {
			require.Equal(t, "cancelled", en.Status, "no dispatcher ran: the step-1 rows were pending")
			cancelled++
		}
	}
	require.Equal(t, 2, cancelled)

	plain := e.openIncident(t, e.plain, "plain")
	_, err = e.s.enqueueEscalations(ctx, time.Now(), nil)
	require.NoError(t, err)
	_, raw = e.escalation(t, plain)
	require.JSONEq(t, fmt.Sprintf(`{"incident_id":%d,"acked_by":"","chains":[]}`, plain), raw)

	code, body = e.do(t, http.MethodGet, "/api/v1/incidents/999/escalation", "")
	require.Equal(t, http.StatusNotFound, code, body)
	require.JSONEq(t, `{"error":"incident not found"}`, body)
	code, body = e.do(t, http.MethodGet, "/api/v1/incidents/x/escalation", "")
	require.Equal(t, http.StatusBadRequest, code, body)
	require.JSONEq(t, `{"error":"invalid id"}`, body)
}

func TestChainViewStates(t *testing.T) {
	steps := 3
	now := time.Now().UTC()
	esc := escalationOf(t, escalationYAML("http://x", "http://y"), "crit")
	running := chainView(chainOf("crit", 1, now, nil, "", nil, ""), &esc)
	require.Equal(t, "running", running.State)
	require.Equal(t, 2, running.NextStep)
	require.Equal(t, steps, running.Steps)
	require.Equal(t, []string{"pager-b"}, running.NextNotify)

	paused := chainView(chainOf("crit", 1, now, &now, "hold", nil, ""), &esc)
	require.Equal(t, "paused", paused.State)
	require.Equal(t, "hold", paused.PauseReason)
	require.Nil(t, paused.NextDueAt)
	require.Equal(t, []string{"pager-b"}, paused.NextNotify)

	repeat := chainView(chainOf("crit", 3, now, nil, "", nil, ""), &esc)
	require.Equal(t, 3, repeat.NextStep, "repeat mode re-sends the last step")
	require.Equal(t, []string{"mail-mgr"}, repeat.NextNotify)

	finished := chainView(chainOf("crit", 2, now, nil, "", &now, "finished"), &esc)
	require.Equal(t, "stopped", finished.State)
	require.Zero(t, finished.NextStep)

	removed := chainView(chainOf("gone", 1, now, nil, "", nil, ""), nil)
	require.Equal(t, "running", removed.State)
	require.Zero(t, removed.Steps)
	require.Equal(t, []string{}, removed.NextNotify)
}

// escalationOf is the escalation name of the config content.
func escalationOf(t *testing.T, content, name string) config.Escalation {
	t.Helper()
	for _, e := range loadConfig(t, content).Escalations {
		if e.Name == name {
			return e
		}
	}
	t.Fatalf("no escalation %q", name)
	return config.Escalation{}
}

// chainOf is an incident chain of escalation name at 0-based nextStep.
func chainOf(name string, nextStep int, due time.Time, pausedAt *time.Time, pause string, doneAt *time.Time,
	stop string) store.EscalationChain {
	return store.EscalationChain{ID: 1, IncidentID: 1, Escalation: name, StartedAt: due.Add(-time.Hour),
		NextStep: nextStep, NextDueAt: due, PausedAt: pausedAt, PauseReason: pause, DoneAt: doneAt,
		StopReason: stop, Channels: []string{}, Sends: []store.EscalationSend{}}
}
