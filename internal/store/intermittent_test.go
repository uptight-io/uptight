package store_test

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/brandonmc21/uptight/internal/alert"
	"github.com/brandonmc21/uptight/internal/check"
	"github.com/brandonmc21/uptight/internal/config"
	"github.com/brandonmc21/uptight/internal/eval"
	"github.com/brandonmc21/uptight/internal/store"
)

const siteFlaky = "INTERMITTENT: site [prod] 3 of the last 5 runs failed (boom)"

func siteSubject() alert.Subject {
	return alert.Subject{Check: "site", Type: "http-flow", Env: "prod", Severity: "critical"}
}

// syncSite syncs "site", an http-flow check in prod.
func syncSite(t *testing.T, s *store.Store) {
	t.Helper()
	_, err := s.SyncChecks(context.Background(), []store.CheckRow{{Name: "site", Type: "http-flow", Env: "prod",
		Severity: "critical", Spec: json.RawMessage(`{"steps":[]}`)}}, t0)
	require.NoError(t, err)
}

// intermittentOpen opens site's intermittent warning on channel hook.
func intermittentOpen(at time.Time) store.Evaluation {
	return store.Evaluation{
		Subject: siteSubject(), At: at, Message: siteFlaky, Intermittent: true,
		State:  eval.State{Status: check.StatusUp, Candidate: check.StatusUp, Since: at.Add(-time.Hour), LastResultAt: at},
		Action: eval.Action{Kind: eval.ActOpen, Level: check.StatusWarning},
		Route:  alert.Route{Channels: []string{"hook"}, RemindEvery: 30 * time.Minute},
	}
}

// supersedingDown opens site's down incident on hook, superseding the
// intermittent one.
func supersedingDown(at time.Time) store.Evaluation {
	return store.Evaluation{
		Subject: siteSubject(), At: at, Message: "step 3: 502", Supersede: true,
		State:  eval.State{Status: check.StatusDown, Candidate: check.StatusDown, Since: at, LastResultAt: at},
		Action: eval.Action{Kind: eval.ActOpen, Level: check.StatusDown},
		Route:  alert.Route{Channels: []string{"hook"}, RemindEvery: 30 * time.Minute},
	}
}

// rowsOf returns incident id's outbox rows of event ("" for any).
func rowsOf(t *testing.T, s *store.Store, id int64, event string) []ownedRow {
	t.Helper()
	return rowsWhere(ownedRows(t, s), func(r ownedRow) bool {
		return r.IncidentID == id && (event == "" || r.Event == event)
	})
}

func incidentByID(t *testing.T, s *store.Store, id int64) store.IncidentSummary {
	t.Helper()
	inc, err := s.IncidentByID(context.Background(), id)
	require.NoError(t, err)
	return inc
}

func TestApplyEvaluationOpensIntermittent(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)
	syncSite(t, s)

	inc := apply(t, s, intermittentOpen(t0))
	require.True(t, inc.Intermittent)
	require.Equal(t, siteFlaky, inc.Message)
	open, err := s.OpenIncidents(ctx)
	require.NoError(t, err)
	require.True(t, open["site"].Intermittent)
	_, got, ok, err := s.LoadState(ctx, "site")
	require.NoError(t, err)
	require.True(t, ok)
	require.True(t, got.Intermittent)

	rows := rowsOf(t, s, inc.ID, "opened")
	require.Len(t, rows, 1)
	p := rows[0].Payload
	require.True(t, p.Intermittent)
	require.Equal(t, check.StatusWarning, p.Level)
	require.Zero(t, p.Supersedes)
	require.Equal(t, siteFlaky, p.Message)
	require.Equal(t, []string{"opened"}, eventKinds(t, s, inc.ID))
}

func TestApplyEvaluationRejectsUnmarkedIntermittent(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)
	syncSite(t, s)

	ev := intermittentOpen(t0)
	ev.Message = "boom"
	_, err := s.ApplyEvaluation(ctx, ev)
	require.ErrorContains(t, err, "without the INTERMITTENT prefix")

	ev = intermittentOpen(t0)
	ev.Action.Level = check.StatusDown
	_, err = s.ApplyEvaluation(ctx, ev)
	require.Error(t, err)

	all, err := s.ListIncidents(ctx, store.IncidentFilter{})
	require.NoError(t, err)
	require.Empty(t, all)
}

func TestStatusIncidentNeverLooksIntermittent(t *testing.T) {
	s := newStore(t)
	syncSite(t, s)
	spoof := "INTERMITTENT: spoof"
	requireStatus := func(id int64) {
		t.Helper()
		got := incidentByID(t, s, id)
		require.False(t, got.Intermittent)
		require.True(t, strings.HasPrefix(got.Message, "result: "), got.Message)
	}

	ev := intermittentOpen(t0)
	ev.Intermittent = false
	ev.Message = spoof
	inc := apply(t, s, ev)
	require.False(t, inc.Intermittent)
	require.Equal(t, "result: INTERMITTENT: spoof", inc.Message)
	requireStatus(inc.ID)
	opened := rowsOf(t, s, inc.ID, "opened")
	require.Len(t, opened, 1)
	require.False(t, opened[0].Payload.Intermittent)

	esc := supersedingDown(t0.Add(time.Minute))
	esc.Supersede = false
	esc.Action.Kind = eval.ActEscalate
	esc.Message = spoof
	require.False(t, apply(t, s, esc).Intermittent)
	requireStatus(inc.ID)

	de := intermittentOpen(t0.Add(2 * time.Minute))
	de.Intermittent = false
	de.Action.Kind = eval.ActDeescalate
	de.Message = spoof
	require.False(t, apply(t, s, de).Intermittent)
	requireStatus(inc.ID)

	res := intermittentOpen(t0.Add(3 * time.Minute))
	res.Intermittent = false
	res.Action = eval.Action{Kind: eval.ActResolve}
	res.ResolveReason = "INTERMITTENT: x"
	got := apply(t, s, res)
	require.False(t, got.Intermittent)
	require.Equal(t, "result: INTERMITTENT: x", got.Message)
	requireStatus(inc.ID)
	for _, r := range rowsOf(t, s, inc.ID, "") {
		require.False(t, r.Payload.Intermittent, r.Event)
	}
}

func TestResolveIntermittentKeepsPrefix(t *testing.T) {
	s := newStore(t)
	syncSite(t, s)
	inc := apply(t, s, intermittentOpen(t0))

	ev := store.Evaluation{Subject: siteSubject(), At: t0.Add(time.Minute), Action: eval.Action{Kind: eval.ActResolve},
		ResolveReason: "check removed from the config"}
	got := apply(t, s, ev)
	require.Equal(t, "INTERMITTENT: check removed from the config", got.Message)
	require.True(t, got.Intermittent)
	sum := incidentByID(t, s, inc.ID)
	require.True(t, sum.Intermittent)
	require.NotNil(t, sum.ResolvedAt)
	rows := rowsOf(t, s, inc.ID, "resolved")
	require.Len(t, rows, 1)
	require.True(t, rows[0].Payload.Intermittent)
	require.Equal(t, "INTERMITTENT: check removed from the config", rows[0].Payload.Message)
}

func TestSupersedeIntermittentQuietly(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)
	syncSite(t, s)
	a := apply(t, s, intermittentOpen(t0))
	chain := insertChain(t, s, a.ID, 0, "warn-chain", 1, "pager-a")

	at := t0.Add(10 * time.Minute)
	b := apply(t, s, supersedingDown(at))
	require.NotEqual(t, a.ID, b.ID)
	require.False(t, b.Intermittent)
	require.Equal(t, check.StatusDown, b.Level)

	old := incidentByID(t, s, a.ID)
	require.NotNil(t, old.ResolvedAt)
	require.True(t, at.Equal(*old.ResolvedAt))
	require.Equal(t, "INTERMITTENT: site [prod] superseded by a down incident", old.Message)
	require.True(t, old.Intermittent)
	require.Equal(t, []string{"opened", "resolved"}, eventKinds(t, s, a.ID))
	require.Empty(t, rowsOf(t, s, a.ID, "resolved"))
	requireStopped(t, s, chain, "resolved", "", at)

	opened := rowsOf(t, s, b.ID, "opened")
	require.Len(t, opened, 1)
	require.Equal(t, a.ID, opened[0].Payload.Supersedes)
	require.False(t, opened[0].Payload.Intermittent)
	require.Equal(t, "step 3: 502", opened[0].Payload.Message)

	open, err := s.OpenIncidents(ctx)
	require.NoError(t, err)
	require.Len(t, open, 1)
	require.Equal(t, b.ID, open["site"].ID)
}

// A superseding open on other channels than the intermittent incident's
// (level-based routing) still tells those channels it closed.
func TestSupersedeOnOtherChannelsSendsResolved(t *testing.T) {
	s := newStore(t)
	syncSite(t, s)
	open := intermittentOpen(t0)
	open.Route.Channels = []string{"chat", "hook"}
	a := apply(t, s, open)

	down := supersedingDown(t0.Add(10 * time.Minute))
	down.Route.Channels = []string{"hook", "pager"}
	b := apply(t, s, down)

	resolved := rowsOf(t, s, a.ID, "resolved")
	require.Len(t, resolved, 1)
	require.Equal(t, "chat", resolved[0].Channel)
	require.True(t, resolved[0].Payload.Intermittent)
	require.Equal(t, "INTERMITTENT: site [prod] superseded by a down incident", resolved[0].Payload.Message)
	opened := rowsOf(t, s, b.ID, "opened")
	require.Len(t, opened, 2)
	for _, r := range opened {
		require.Equal(t, a.ID, r.Payload.Supersedes)
	}
}

func TestSupersedeRequiresIntermittent(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)
	syncSite(t, s)
	ev := supersedingDown(t0)
	ev.Supersede = false
	inc := apply(t, s, ev)
	before, _, _, err := s.LoadState(ctx, "site")
	require.NoError(t, err)

	again := supersedingDown(t0.Add(time.Minute))
	again.State.Streak = 7
	again.State.LastMessage = "changed"
	_, err = s.ApplyEvaluation(ctx, again)
	require.ErrorContains(t, err, "is not intermittent")

	after, open, _, err := s.LoadState(ctx, "site")
	require.NoError(t, err)
	require.Equal(t, before, after)
	require.Equal(t, inc.ID, open.ID)
	require.Nil(t, open.ResolvedAt)
	all, err := s.ListIncidents(ctx, store.IncidentFilter{})
	require.NoError(t, err)
	require.Len(t, all, 1)

	// With nothing open there is nothing to supersede either.
	s2 := newStore(t)
	syncSite(t, s2)
	_, err = s2.ApplyEvaluation(ctx, supersedingDown(t0))
	require.ErrorContains(t, err, "no open incident")
}

func TestResolveIntermittentRequiresIntermittent(t *testing.T) {
	s := newStore(t)
	syncSite(t, s)
	ev := supersedingDown(t0)
	ev.Supersede = false
	inc := apply(t, s, ev)

	res := store.Evaluation{Subject: siteSubject(), At: t0.Add(time.Minute), Intermittent: true,
		Action: eval.Action{Kind: eval.ActResolve}, ResolveReason: eval.IntermittentClearedMessage("site", "prod", 10)}
	_, err := s.ApplyEvaluation(context.Background(), res)
	require.ErrorContains(t, err, "is not intermittent")
	got := incidentByID(t, s, inc.ID)
	require.Nil(t, got.ResolvedAt)
	require.Equal(t, "step 3: 502", got.Message)

	// On the intermittent incident it resolves with the reason.
	s2 := newStore(t)
	syncSite(t, s2)
	a := apply(t, s2, intermittentOpen(t0))
	apply(t, s2, res)
	got = incidentByID(t, s2, a.ID)
	require.NotNil(t, got.ResolvedAt)
	require.Equal(t, "INTERMITTENT: site [prod] cleared: the last 10 runs passed", got.Message)
	require.Len(t, rowsOf(t, s2, a.ID, "resolved"), 1)
}

func TestSupersedeWhileMutedSendsResolved(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)
	syncSite(t, s)
	a := apply(t, s, intermittentOpen(t0))

	b := apply(t, s, muted(supersedingDown(t0.Add(10*time.Minute))))
	resolved := rowsOf(t, s, a.ID, "resolved")
	require.Len(t, resolved, 1)
	require.Equal(t, "hook", resolved[0].Channel)
	require.Equal(t, "INTERMITTENT: site [prod] superseded by a down incident", resolved[0].Payload.Message)
	require.True(t, resolved[0].Payload.Intermittent)
	require.Equal(t, "opened", b.HeldEvent)
	require.Empty(t, rowsOf(t, s, b.ID, "opened"))

	ok, err := s.ReleaseIncident(ctx, b.ID, t0.Add(20*time.Minute), "", "", nil)
	require.NoError(t, err)
	require.True(t, ok)
	opened := rowsOf(t, s, b.ID, "opened")
	require.Len(t, opened, 1)
	require.Zero(t, opened[0].Payload.Supersedes)
}

func TestSupersedeIntoStormSendsResolved(t *testing.T) {
	s := newStore(t)
	names := agentNames(t, s, 10, "site")
	// The intermittent incident has no tags, so it takes no part in the
	// storm until its superseding open does.
	open := intermittentOpen(t0)
	open.Subject = alert.Subject{Check: "site", Type: "agent", Env: "prod", Severity: "critical"}
	open.Route.Channels = []string{"a"}
	a := apply(t, s, open)
	formStorm(t, s, names)

	down := agentOpen("site", t0.Add(20*time.Second), "east")
	down.Supersede = true
	b := apply(t, s, down)
	require.NotZero(t, b.GroupID)
	resolved := rowsOf(t, s, a.ID, "resolved")
	require.Len(t, resolved, 1)
	require.Equal(t, "a", resolved[0].Channel)
	require.True(t, resolved[0].Payload.Intermittent)
	require.Empty(t, rowsOf(t, s, b.ID, "opened"))
}

func TestSupersedeHeldIntermittentStaysSilent(t *testing.T) {
	s := newStore(t)
	syncSite(t, s)
	a := apply(t, s, muted(intermittentOpen(t0)))
	b := apply(t, s, muted(supersedingDown(t0.Add(10*time.Minute))))
	require.Empty(t, rowsOf(t, s, a.ID, ""))
	require.NotNil(t, incidentByID(t, s, a.ID).ResolvedAt)
	require.Equal(t, "opened", b.HeldEvent)

	// Released later, the new incident's opened names nothing: receivers
	// never saw the intermittent one.
	ok, err := s.ReleaseIncident(context.Background(), b.ID, t0.Add(20*time.Minute), "", "", nil)
	require.NoError(t, err)
	require.True(t, ok)
	opened := rowsOf(t, s, b.ID, "opened")
	require.Len(t, opened, 1)
	require.Zero(t, opened[0].Payload.Supersedes)
}

func TestRemindersAndEscalationsCarryIntermittent(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)
	syncSite(t, s)
	warn := critEsc()
	warn.Levels = config.StringList{"warning", "down"}
	w := newSweeper(t, s, escPlan(warn))
	ev := intermittentOpen(et0)
	ev.Route = alert.Route{Channels: []string{"slack"}, RemindEvery: time.Minute, Escalations: []string{"crit"}}
	inc := apply(t, s, ev)

	n, err := s.EnqueueReminders(ctx, et0.Add(2*time.Minute), nil, nil)
	require.NoError(t, err)
	require.Equal(t, 1, n)
	rem := rowsOf(t, s, inc.ID, "reminder")
	require.Len(t, rem, 1)
	require.True(t, rem[0].Payload.Intermittent)

	require.Equal(t, 1, w.sweep(et0.Add(2*time.Minute)))
	esc := rowsOf(t, s, inc.ID, "escalation")
	require.NotEmpty(t, esc)
	for _, r := range esc {
		require.True(t, r.Payload.Intermittent, r.Channel)
	}
}

func TestReleasedIntermittentCarriesFlag(t *testing.T) {
	s := newStore(t)
	syncSite(t, s)
	inc := apply(t, s, muted(intermittentOpen(t0)))
	require.True(t, inc.Intermittent)
	held, err := s.HeldIncidents(context.Background())
	require.NoError(t, err)
	require.Len(t, held, 1)
	require.True(t, held[0].Intermittent)

	ok, err := s.ReleaseIncident(context.Background(), inc.ID, t0.Add(time.Minute), "", "", nil)
	require.NoError(t, err)
	require.True(t, ok)
	opened := rowsOf(t, s, inc.ID, "opened")
	require.Len(t, opened, 1)
	require.True(t, opened[0].Payload.Intermittent)
}

func TestIncidentSummaryIntermittent(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)
	syncSite(t, s)
	syncOne(t, s, "api", t0)
	flaky := apply(t, s, intermittentOpen(t0))
	plain := apply(t, s, openEv("api", t0, check.StatusDown, "a"))

	list, err := s.ListIncidents(ctx, store.IncidentFilter{})
	require.NoError(t, err)
	require.Len(t, list, 2)
	kinds := map[int64]bool{}
	for _, inc := range list {
		kinds[inc.ID] = inc.Intermittent
	}
	require.Equal(t, map[int64]bool{flaky.ID: true, plain.ID: false}, kinds)
	require.True(t, incidentByID(t, s, flaky.ID).Intermittent)
	require.False(t, incidentByID(t, s, plain.ID).Intermittent)
}
