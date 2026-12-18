package store_test

import (
	"context"
	"encoding/json"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"uptight.io/uptight/internal/alert"
	"uptight.io/uptight/internal/check"
	"uptight.io/uptight/internal/eval"
	"uptight.io/uptight/internal/store"
)

func subject(name string) alert.Subject {
	return alert.Subject{Check: name, Type: "http", Env: "prod", Severity: "critical"}
}

func syncOne(t *testing.T, s *store.Store, name string, at time.Time) {
	t.Helper()
	_, err := s.SyncChecks(context.Background(), []store.CheckRow{row(name)}, at)
	require.NoError(t, err)
}

type outRow struct {
	Channel, Event string
	Next           time.Time
	Payload        alert.Notification
}

func outboxRows(t *testing.T, s *store.Store) []outRow {
	t.Helper()
	rs, err := s.Pool().Query(context.Background(), `SELECT channel, event, next_attempt_at, payload FROM outbox ORDER BY id`)
	require.NoError(t, err)
	defer rs.Close()
	var out []outRow
	for rs.Next() {
		var r outRow
		var p []byte
		require.NoError(t, rs.Scan(&r.Channel, &r.Event, &r.Next, &p))
		require.NoError(t, json.Unmarshal(p, &r.Payload))
		out = append(out, r)
	}
	require.NoError(t, rs.Err())
	return out
}

var steps = []check.StepResult{{Index: 1, Method: "GET", URL: "https://x/y", HTTPStatus: 500, Status: check.StatusDown}}

func openEv(name string, at time.Time, level check.Status, chans ...string) store.Evaluation {
	return store.Evaluation{
		Subject: subject(name), At: at, Message: "open msg", Steps: steps,
		State:  eval.State{Status: level, Candidate: level, Since: at, LastResultAt: at},
		Action: eval.Action{Kind: eval.ActOpen, Level: level},
		Route:  alert.Route{Channels: chans, RemindEvery: 30 * time.Minute},
	}
}

func TestOpenEscalateResolve(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)
	t0 := time.Now().UTC().Truncate(time.Second)
	syncOne(t, s, "api", t0)

	inc, err := s.ApplyEvaluation(ctx, openEv("api", t0, check.StatusWarning, "a"))
	require.NoError(t, err)
	require.NotNil(t, inc)
	require.Equal(t, check.StatusWarning, inc.Level)
	open, err := s.OpenIncidents(ctx)
	require.NoError(t, err)
	require.Len(t, open, 1)
	require.Equal(t, []string{"a"}, open["api"].Channels)
	require.Equal(t, 30*time.Minute, open["api"].RemindEvery)
	require.True(t, t0.Equal(open["api"].LastNotifiedAt))
	rows := outboxRows(t, s)
	require.Len(t, rows, 1)
	require.Equal(t, "opened", rows[0].Event)
	require.True(t, t0.Equal(rows[0].Next))
	require.Equal(t, inc.ID, rows[0].Payload.IncidentID)

	t1 := t0.Add(5 * time.Minute)
	ev := openEv("api", t1, check.StatusDown, "a", "b")
	ev.Action = eval.Action{Kind: eval.ActEscalate, Level: check.StatusDown}
	ev.Message = "escalate msg"
	inc, err = s.ApplyEvaluation(ctx, ev)
	require.NoError(t, err)
	require.Equal(t, []string{"a", "b"}, inc.Channels)
	require.Equal(t, check.StatusDown, inc.Level)
	rows = outboxRows(t, s)
	require.Len(t, rows, 3)
	for _, r := range rows[1:] {
		require.Equal(t, "escalated", r.Event)
		require.Len(t, r.Payload.Steps, 1)
		require.Equal(t, "escalate msg", r.Payload.Message)
	}

	t2 := t1.Add(5 * time.Minute)
	ev = store.Evaluation{Subject: subject("api"), At: t2, Action: eval.Action{Kind: eval.ActResolve}}
	inc, err = s.ApplyEvaluation(ctx, ev)
	require.NoError(t, err)
	require.NotNil(t, inc.ResolvedAt)
	require.True(t, t2.Equal(*inc.ResolvedAt))
	rows = outboxRows(t, s)
	require.Len(t, rows, 5)
	for _, r := range rows[3:] {
		require.Equal(t, "resolved", r.Event)
		require.Equal(t, "escalate msg", r.Payload.Message)
		require.Empty(t, r.Payload.Steps)
	}
	open, err = s.OpenIncidents(ctx)
	require.NoError(t, err)
	require.Empty(t, open)
}

func TestDeescalateKeepsChannelsAndNotifiedAt(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)
	t0 := time.Now().UTC().Truncate(time.Second)
	syncOne(t, s, "api", t0)
	_, err := s.ApplyEvaluation(ctx, openEv("api", t0, check.StatusDown, "a"))
	require.NoError(t, err)
	ev := openEv("api", t0.Add(time.Minute), check.StatusWarning, "z")
	ev.Action = eval.Action{Kind: eval.ActDeescalate, Level: check.StatusWarning}
	ev.Message = "better"
	inc, err := s.ApplyEvaluation(ctx, ev)
	require.NoError(t, err)
	require.Equal(t, check.StatusWarning, inc.Level)
	require.Equal(t, "better", inc.Message)
	require.Equal(t, []string{"a"}, inc.Channels)
	require.True(t, t0.Equal(inc.LastNotifiedAt))
	require.Len(t, outboxRows(t, s), 1)
}

func TestOpenWithNoChannels(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)
	t0 := time.Now().UTC().Truncate(time.Second)
	syncOne(t, s, "api", t0)
	inc, err := s.ApplyEvaluation(ctx, openEv("api", t0, check.StatusDown))
	require.NoError(t, err)
	require.Equal(t, []string{}, inc.Channels)
	require.Empty(t, outboxRows(t, s))
}

// An incident no alert rule routes (no channels at open or at escalation)
// must still escalate: the channel union of two empty lists is empty, not
// NULL, which the incidents.channels NOT NULL column refuses.
func TestEscalateWithNoChannels(t *testing.T) {
	for _, muted := range []bool{false, true} {
		t.Run("muted="+strconv.FormatBool(muted), func(t *testing.T) {
			ctx := context.Background()
			s := newStore(t)
			t0 := time.Now().UTC().Truncate(time.Second)
			syncOne(t, s, "api", t0)
			_, err := s.ApplyEvaluation(ctx, openEv("api", t0, check.StatusWarning))
			require.NoError(t, err)
			ev := openEv("api", t0.Add(time.Minute), check.StatusDown)
			ev.Action = eval.Action{Kind: eval.ActEscalate, Level: check.StatusDown}
			ev.Muted = muted
			inc, err := s.ApplyEvaluation(ctx, ev)
			require.NoError(t, err)
			require.Equal(t, check.StatusDown, inc.Level)
			require.Equal(t, []string{}, inc.Channels)
			require.Empty(t, outboxRows(t, s))
			open, err := s.OpenIncidents(ctx)
			require.NoError(t, err)
			require.Equal(t, check.StatusDown, open["api"].Level)
		})
	}
}

func TestResolveReason(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)
	t0 := time.Now().UTC().Truncate(time.Second)
	syncOne(t, s, "api", t0)
	_, err := s.ApplyEvaluation(ctx, openEv("api", t0, check.StatusDown, "a"))
	require.NoError(t, err)
	// empty Subject.Type: type/env/severity come from the checks row
	ev := store.Evaluation{Subject: alert.Subject{Check: "api"}, At: t0.Add(time.Minute),
		Action: eval.Action{Kind: eval.ActResolve}, ResolveReason: "check removed from config"}
	_, err = s.ApplyEvaluation(ctx, ev)
	require.NoError(t, err)
	rows := outboxRows(t, s)
	require.Len(t, rows, 2)
	require.Equal(t, "check removed from config", rows[1].Payload.Message)
	require.Equal(t, "http", rows[1].Payload.Type)
	require.Equal(t, "prod", rows[1].Payload.Env)
	require.Equal(t, "critical", rows[1].Payload.Severity)
	var msg string
	require.NoError(t, s.Pool().QueryRow(ctx, `SELECT message FROM incidents`).Scan(&msg))
	require.Equal(t, "check removed from config", msg)
}

func TestOnlyOneOpenIncidentPerCheck(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)
	t0 := time.Now().UTC().Truncate(time.Second)
	syncOne(t, s, "api", t0)
	_, err := s.ApplyEvaluation(ctx, openEv("api", t0, check.StatusDown, "a"))
	require.NoError(t, err)
	_, err = s.ApplyEvaluation(ctx, openEv("api", t0, check.StatusDown, "a"))
	require.Error(t, err)
}

func TestStatePersistsAndResets(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)
	t0 := time.Now().UTC().Truncate(time.Second)
	syncOne(t, s, "api", t0)
	st := eval.State{Status: check.StatusUp, Candidate: check.StatusDown, Streak: 2, Since: t0, LastResultAt: t0, LastMessage: "boom"}
	_, err := s.ApplyEvaluation(ctx, store.Evaluation{Subject: subject("api"), State: st, At: t0})
	require.NoError(t, err)
	got, err := s.LoadStates(ctx)
	require.NoError(t, err)
	require.Equal(t, 2, got["api"].Streak)
	require.Equal(t, check.StatusDown, got["api"].Candidate)
	require.Equal(t, "boom", got["api"].LastMessage)
	require.True(t, t0.Equal(got["api"].Since))

	_, err = s.ApplyEvaluation(ctx, store.Evaluation{Subject: subject("api"), At: t0})
	require.NoError(t, err)
	got, err = s.LoadStates(ctx)
	require.NoError(t, err)
	require.Equal(t, eval.State{}, got["api"])
}

func TestClaimOutboxLeasesRows(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)
	t0 := time.Now().UTC().Truncate(time.Second)
	syncOne(t, s, "api", t0)
	chans := []string{"a", "b", "c", "d", "e", "f", "g", "h"}
	_, err := s.ApplyEvaluation(ctx, openEv("api", t0, check.StatusDown, chans...))
	require.NoError(t, err)

	var wg sync.WaitGroup
	got := make([][]store.OutboxItem, 2)
	errs := make([]error, 2)
	for i := range got {
		wg.Add(1)
		go func() {
			defer wg.Done()
			got[i], errs[i] = s.ClaimOutbox(ctx, t0, 8, nil)
		}()
	}
	wg.Wait()
	require.NoError(t, errs[0])
	require.NoError(t, errs[1])
	seen := map[int64]bool{}
	for _, g := range got {
		for _, it := range g {
			require.False(t, seen[it.ID], "row %d claimed twice", it.ID)
			seen[it.ID] = true
			require.Equal(t, alert.EventOpened, it.Notification.Event)
		}
	}
	require.Len(t, seen, 8)

	again, err := s.ClaimOutbox(ctx, t0, 10, nil)
	require.NoError(t, err)
	require.Empty(t, again)
	// The lease length is covered by TestOutboxLeaseIs60sAndFenced.
}

func TestReminders(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)
	t0 := time.Now().UTC().Truncate(time.Second)
	syncOne(t, s, "api", t0)
	_, err := s.ApplyEvaluation(ctx, openEv("api", t0, check.StatusDown, "a", "b"))
	require.NoError(t, err)

	n, err := s.EnqueueReminders(ctx, t0.Add(29*time.Minute), nil, nil)
	require.NoError(t, err)
	require.Equal(t, 0, n)
	n, err = s.EnqueueReminders(ctx, t0.Add(30*time.Minute), nil, nil)
	require.NoError(t, err)
	require.Equal(t, 1, n)
	rows := outboxRows(t, s)
	require.Len(t, rows, 4)
	for _, r := range rows[2:] {
		require.Equal(t, "reminder", r.Event)
		require.Equal(t, alert.EventReminder, r.Payload.Event)
		require.Equal(t, "http", r.Payload.Type)
		require.True(t, t0.Add(30*time.Minute).Equal(r.Next))
	}
	n, err = s.EnqueueReminders(ctx, t0.Add(31*time.Minute), nil, nil)
	require.NoError(t, err)
	require.Equal(t, 0, n)
}

func escEv(name string, at time.Time, level check.Status, chans ...string) store.Evaluation {
	ev := openEv(name, at, level, chans...)
	ev.Action = eval.Action{Kind: eval.ActEscalate, Level: level}
	ev.Message = "escalate msg"
	return ev
}

func deEv(name string, at time.Time, level check.Status, chans ...string) store.Evaluation {
	ev := openEv(name, at, level, chans...)
	ev.Action = eval.Action{Kind: eval.ActDeescalate, Level: level}
	ev.Message = "better"
	return ev
}

func resEv(name string, at time.Time) store.Evaluation {
	ev := openEv(name, at, check.StatusUp)
	ev.Action = eval.Action{Kind: eval.ActResolve}
	return ev
}

func muted(ev store.Evaluation) store.Evaluation {
	ev.Muted = true
	return ev
}

func apply(t *testing.T, s *store.Store, ev store.Evaluation) *store.Incident {
	t.Helper()
	inc, err := s.ApplyEvaluation(context.Background(), ev)
	require.NoError(t, err)
	require.NotNil(t, inc)
	return inc
}

func eventKinds(t *testing.T, s *store.Store, id int64) []string {
	t.Helper()
	evs, err := s.IncidentEvents(context.Background(), id)
	require.NoError(t, err)
	kinds := []string{}
	for _, e := range evs {
		kinds = append(kinds, e.Kind)
	}
	return kinds
}

func outboxEvents(t *testing.T, s *store.Store) []string {
	t.Helper()
	events := []string{}
	for _, r := range outboxRows(t, s) {
		events = append(events, r.Event)
	}
	return events
}

func TestMutedOpenHoldsAndSkipsOutbox(t *testing.T) {
	s := newStore(t)
	syncOne(t, s, "api", t0)
	ev := openEv("api", t0, check.StatusDown, "a")
	ev.Muted = true
	inc := apply(t, s, ev)
	require.Equal(t, "opened", inc.HeldEvent)
	require.Empty(t, outboxRows(t, s))
	require.Equal(t, []string{"opened", "held"}, eventKinds(t, s, inc.ID))
}

func TestMutedEscalateKeepsOpenedHeld(t *testing.T) {
	s := newStore(t)
	syncOne(t, s, "api", t0)
	apply(t, s, muted(openEv("api", t0, check.StatusWarning, "a")))
	inc := apply(t, s, muted(escEv("api", t0.Add(time.Minute), check.StatusDown, "a")))
	require.Equal(t, "opened", inc.HeldEvent)
	require.Equal(t, check.StatusDown, inc.Level)
	require.Empty(t, outboxRows(t, s))
	require.Equal(t, []string{"opened", "held", "escalated", "held"}, eventKinds(t, s, inc.ID))
}

func TestAnnouncedThenMutedEscalate(t *testing.T) {
	s := newStore(t)
	syncOne(t, s, "api", t0)
	apply(t, s, openEv("api", t0, check.StatusWarning, "a"))
	require.Equal(t, []string{"opened"}, outboxEvents(t, s))
	inc := apply(t, s, muted(escEv("api", t0.Add(time.Minute), check.StatusDown, "a")))
	require.Equal(t, "escalated", inc.HeldEvent)
	require.Equal(t, []string{"opened"}, outboxEvents(t, s))
	require.True(t, t0.Equal(inc.LastNotifiedAt), "nothing was sent, so last_notified_at stays")
}

func TestMutedEscalateThenDeescalateClearsHeld(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)
	syncOne(t, s, "api", t0)
	apply(t, s, openEv("api", t0, check.StatusWarning, "a"))
	require.Equal(t, []string{"opened"}, outboxEvents(t, s))
	inc := apply(t, s, muted(escEv("api", t0.Add(time.Minute), check.StatusDown, "a")))
	require.Equal(t, "escalated", inc.HeldEvent)
	inc = apply(t, s, muted(deEv("api", t0.Add(2*time.Minute), check.StatusWarning, "a")))
	require.Equal(t, "", inc.HeldEvent)
	held, err := s.HeldIncidents(ctx)
	require.NoError(t, err)
	require.Empty(t, held)
	require.Equal(t, []string{"opened"}, outboxEvents(t, s))
	require.Equal(t, []string{"opened", "escalated", "held", "deescalated"}, eventKinds(t, s, inc.ID))

	// A held "opened" survives a de-escalate.
	syncOne(t, s, "web", t0)
	apply(t, s, muted(openEv("web", t0, check.StatusWarning, "a")))
	apply(t, s, muted(escEv("web", t0.Add(time.Minute), check.StatusDown, "a")))
	inc = apply(t, s, deEv("web", t0.Add(2*time.Minute), check.StatusWarning, "a"))
	require.Equal(t, "opened", inc.HeldEvent)
	require.Equal(t, []string{"opened"}, outboxEvents(t, s))
}

func TestUnmutedEscalateFlushesHeld(t *testing.T) {
	s := newStore(t)
	syncOne(t, s, "api", t0)
	apply(t, s, muted(openEv("api", t0, check.StatusWarning, "a")))
	t1 := t0.Add(time.Minute)
	inc := apply(t, s, escEv("api", t1, check.StatusDown, "a"))
	rows := outboxRows(t, s)
	require.Len(t, rows, 1)
	require.Equal(t, "opened", rows[0].Event)
	require.Equal(t, check.StatusDown, rows[0].Payload.Level)
	require.Equal(t, "", inc.HeldEvent)
	require.True(t, t1.Equal(inc.LastNotifiedAt))
}

func TestResolveHeldOpenedSendsNothing(t *testing.T) {
	s := newStore(t)
	syncOne(t, s, "api", t0)
	apply(t, s, muted(openEv("api", t0, check.StatusDown, "a")))
	inc := apply(t, s, resEv("api", t0.Add(time.Minute)))
	require.NotNil(t, inc.ResolvedAt)
	require.Empty(t, outboxRows(t, s))
	require.Equal(t, []string{"opened", "held", "resolved"}, eventKinds(t, s, inc.ID))
}

func TestResolveAnnouncedWhileMutedSendsResolved(t *testing.T) {
	s := newStore(t)
	syncOne(t, s, "api", t0)
	apply(t, s, openEv("api", t0, check.StatusDown, "a"))
	apply(t, s, muted(resEv("api", t0.Add(time.Minute))))
	require.Equal(t, []string{"opened", "resolved"}, outboxEvents(t, s))
}

func TestAckIncident(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)
	syncOne(t, s, "api", t0)
	id := apply(t, s, openEv("api", t0, check.StatusDown, "a")).ID

	inc, changed, err := s.AckIncident(ctx, id, "alice", t0)
	require.NoError(t, err)
	require.True(t, changed)
	require.Equal(t, "alice", inc.AckedBy)
	require.NotNil(t, inc.AckedAt)
	require.True(t, t0.Equal(*inc.AckedAt))
	evs, err := s.IncidentEvents(ctx, id)
	require.NoError(t, err)
	last := evs[len(evs)-1]
	require.Equal(t, "acked", last.Kind)
	require.Equal(t, "alice", last.Actor)
	audit, err := s.ListAudit(ctx, store.AuditFilter{Limit: 10})
	require.NoError(t, err)
	require.Len(t, audit, 1)
	require.Equal(t, "incident.ack", audit[0].Action)
	require.Equal(t, "incident", audit[0].TargetKind)
	require.Equal(t, strconv.FormatInt(id, 10), audit[0].Target)
	require.Equal(t, "alice", audit[0].Actor)

	inc, changed, err = s.AckIncident(ctx, id, "bob", t0.Add(time.Minute))
	require.NoError(t, err)
	require.False(t, changed)
	require.Equal(t, "alice", inc.AckedBy)
	audit, err = s.ListAudit(ctx, store.AuditFilter{Limit: 10})
	require.NoError(t, err)
	require.Len(t, audit, 1)

	syncOne(t, s, "web", t0)
	rid := apply(t, s, openEv("web", t0, check.StatusDown, "a")).ID
	apply(t, s, resEv("web", t0.Add(time.Minute)))
	inc, changed, err = s.AckIncident(ctx, rid, "alice", t0.Add(2*time.Minute))
	require.NoError(t, err)
	require.False(t, changed)
	require.NotNil(t, inc.ResolvedAt)
	require.Nil(t, inc.AckedAt)

	_, _, err = s.AckIncident(ctx, 999, "alice", t0)
	require.ErrorIs(t, err, store.ErrIncidentNotFound)
}

func TestRemindersSkipAckedHeldAndMuted(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)
	syncRows(t, s, row("api1"), row("api2"), row("api3"))
	id1 := apply(t, s, openEv("api1", t0, check.StatusDown, "a")).ID
	_, _, err := s.AckIncident(ctx, id1, "alice", t0)
	require.NoError(t, err)
	apply(t, s, muted(openEv("api2", t0, check.StatusDown, "a")))
	id3 := apply(t, s, openEv("api3", t0, check.StatusDown, "a")).ID
	before := len(outboxRows(t, s))

	now := t0.Add(30 * time.Minute)
	n, err := s.EnqueueReminders(ctx, now, func(c string) bool { return c == "api3" }, nil)
	require.NoError(t, err)
	require.Equal(t, 0, n)
	require.Len(t, outboxRows(t, s), before)
	inc3, err := s.IncidentByID(ctx, id3)
	require.NoError(t, err)
	require.True(t, t0.Equal(inc3.LastNotifiedAt), "a skipped incident keeps last_notified_at")

	n, err = s.EnqueueReminders(ctx, now, nil, nil)
	require.NoError(t, err)
	require.Equal(t, 1, n)
	rows := outboxRows(t, s)
	require.Len(t, rows, before+1)
	require.Equal(t, "reminder", rows[len(rows)-1].Event)
	require.Equal(t, "api3", rows[len(rows)-1].Payload.Check)
}

// insertOutboxRow inserts an outbox row owned by incident (or group, when
// incident is 0) with status and returns its id.
func insertOutboxRow(t *testing.T, s *store.Store, incident, group int64, channel, event, status string) int64 {
	t.Helper()
	var id int64
	require.NoError(t, s.Pool().QueryRow(context.Background(), `INSERT INTO outbox (incident_id, group_id, channel, event,
		payload, status, next_attempt_at, created_at, sent_at)
		VALUES (NULLIF($1, 0), NULLIF($2, 0), $3, $4, '{}', $5, $6, $6, CASE WHEN $5 = 'sent' THEN $6::timestamptz END)
		RETURNING id`, incident, group, channel, event, status, t0).Scan(&id))
	return id
}

// outboxRowState returns the status and last_error of outbox row id.
func outboxRowState(t *testing.T, s *store.Store, id int64) (status, lastError string) {
	t.Helper()
	require.NoError(t, s.Pool().QueryRow(context.Background(),
		`SELECT status, COALESCE(last_error, '') FROM outbox WHERE id = $1`, id).Scan(&status, &lastError))
	return status, lastError
}

// insertChain inserts a live escalation chain of incident (or group, when
// incident is 0) at nextStep with channels, and returns its id.
func insertChain(t *testing.T, s *store.Store, incident, group int64, name string, nextStep int, channels ...string) int64 {
	t.Helper()
	if channels == nil {
		channels = []string{}
	}
	var id int64
	require.NoError(t, s.Pool().QueryRow(context.Background(), `INSERT INTO escalation_chains (incident_id, group_id,
		escalation, started_at, next_step, next_due_at, channels) VALUES (NULLIF($1, 0), NULLIF($2, 0), $3, $4, $5, $6, $7)
		RETURNING id`, incident, group, name, t0, nextStep, t0.Add(15*time.Minute), channels).Scan(&id))
	return id
}

type chainRow struct {
	NextStep                int
	PausedAt, DoneAt        *time.Time
	PauseReason, StopReason *string
	StoppedBy               string
}

func chainByID(t *testing.T, s *store.Store, id int64) chainRow {
	t.Helper()
	var c chainRow
	require.NoError(t, s.Pool().QueryRow(context.Background(), `SELECT next_step, paused_at, done_at, pause_reason,
		stop_reason, stopped_by FROM escalation_chains WHERE id = $1`, id).
		Scan(&c.NextStep, &c.PausedAt, &c.DoneAt, &c.PauseReason, &c.StopReason, &c.StoppedBy))
	return c
}

// requireStopped asserts chain id stopped at at for reason by by, unpaused.
func requireStopped(t *testing.T, s *store.Store, id int64, reason, by string, at time.Time) {
	t.Helper()
	c := chainByID(t, s, id)
	require.NotNil(t, c.StopReason)
	require.Equal(t, reason, *c.StopReason)
	require.Equal(t, by, c.StoppedBy)
	require.NotNil(t, c.DoneAt)
	require.True(t, at.Equal(*c.DoneAt), "done_at %v, want %v", *c.DoneAt, at)
	require.Nil(t, c.PausedAt)
	require.Nil(t, c.PauseReason)
}

func requireLive(t *testing.T, s *store.Store, id int64) {
	t.Helper()
	c := chainByID(t, s, id)
	require.Nil(t, c.DoneAt)
	require.Nil(t, c.StopReason)
	require.Empty(t, c.StoppedBy)
}

func TestOpenIncidentStoresEscalations(t *testing.T) {
	s := newStore(t)
	syncOne(t, s, "api", t0)
	syncOne(t, s, "web", t0)
	ev := openEv("api", t0, check.StatusWarning, "a")
	ev.Route.Escalations = []string{"e1"}
	inc := apply(t, s, ev)
	require.Equal(t, []string{"e1"}, inc.Escalations)

	esc := escEv("api", t0.Add(time.Minute), check.StatusDown, "a")
	esc.Route.Escalations = []string{"e0", "e1"}
	inc = apply(t, s, esc)
	require.Equal(t, []string{"e0", "e1"}, inc.Escalations)

	de := deEv("api", t0.Add(2*time.Minute), check.StatusWarning, "a")
	inc = apply(t, s, de)
	require.Equal(t, []string{"e0", "e1"}, inc.Escalations)
	got, err := s.IncidentByID(context.Background(), inc.ID)
	require.NoError(t, err)
	require.Equal(t, []string{"e0", "e1"}, got.Escalations)

	plain := apply(t, s, openEv("web", t0, check.StatusDown, "a"))
	require.NotNil(t, plain.Escalations)
	require.Empty(t, plain.Escalations)
}

func TestAckStopsChainsAndCancelsRows(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)
	syncOne(t, s, "api", t0)
	inc := apply(t, s, openEv("api", t0, check.StatusDown, "slack")) // pending "opened" on slack
	var opened int64
	require.NoError(t, s.Pool().QueryRow(ctx, `SELECT id FROM outbox WHERE event = 'opened'`).Scan(&opened))
	chain := insertChain(t, s, inc.ID, 0, "prod-critical", 1, "pager-a")
	esc := insertOutboxRow(t, s, inc.ID, 0, "pager-a", "escalation", "pending")

	at := t0.Add(20 * time.Minute)
	_, ok, err := s.AckIncident(ctx, inc.ID, "alice", at)
	require.NoError(t, err)
	require.True(t, ok)
	requireStopped(t, s, chain, "acked", "alice", at)
	st, lastErr := outboxRowState(t, s, esc)
	require.Equal(t, "cancelled", st)
	require.Equal(t, "acknowledged by alice", lastErr)
	st, _ = outboxRowState(t, s, opened)
	require.Equal(t, "pending", st)

	// A second ack changes nothing.
	_, ok, err = s.AckIncident(ctx, inc.ID, "bob", at.Add(time.Minute))
	require.NoError(t, err)
	require.False(t, ok)
	requireStopped(t, s, chain, "acked", "alice", at)
}

func TestResolveStopsChainsAndNotifiesEscalationChannels(t *testing.T) {
	s := newStore(t)
	syncOne(t, s, "api", t0)
	inc := apply(t, s, openEv("api", t0, check.StatusDown, "slack"))
	chain := insertChain(t, s, inc.ID, 0, "prod-critical", 2, "pager-a", "mail-mgr", "pager-c")
	insertOutboxRow(t, s, inc.ID, 0, "pager-a", "escalation", "sent")
	insertOutboxRow(t, s, inc.ID, 0, "mail-mgr", "escalation", "sent")
	pending := insertOutboxRow(t, s, inc.ID, 0, "pager-c", "escalation", "pending")

	at := t0.Add(40 * time.Minute)
	apply(t, s, resEv("api", at))
	st, lastErr := outboxRowState(t, s, pending)
	require.Equal(t, "cancelled", st)
	require.Equal(t, "resolved", lastErr)
	var resolved []string
	for _, r := range outboxRows(t, s) {
		if r.Event == "resolved" {
			resolved = append(resolved, r.Channel)
		}
	}
	require.ElementsMatch(t, []string{"slack", "mail-mgr", "pager-a"}, resolved)
	requireStopped(t, s, chain, "resolved", "", at)
}

func TestAckStopsActiveStormGroupChains(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)
	names := agentNames(t, s, 10)
	ids := formStorm(t, s, names)
	gid, _ := incidentGroup(t, s, ids[0])
	require.NotZero(t, gid)
	groupChain := insertChain(t, s, 0, gid, "prod-critical", 1, "pager-a")
	groupRow := insertOutboxRow(t, s, 0, gid, "pager-a", "escalation", "pending")
	memberChain := insertChain(t, s, ids[1], 0, "prod-critical", 1)

	at := t0.Add(20 * time.Minute)
	_, ok, err := s.AckIncident(ctx, ids[0], "alice", at)
	require.NoError(t, err)
	require.True(t, ok)
	requireStopped(t, s, groupChain, "acked", "alice", at)
	st, lastErr := outboxRowState(t, s, groupRow)
	require.Equal(t, "cancelled", st)
	require.Equal(t, "acknowledged by alice", lastErr)
	requireLive(t, s, memberChain)
}

func TestSyncIncidentRoutesAndLiveRemindersReleaseResolve(t *testing.T) {
	ctx := context.Background()

	t.Run("sync updates routes and stops removed chains", func(t *testing.T) {
		s := newStore(t)
		syncRows(t, s, row("api"))
		ev := openEv("api", t0, check.StatusDown, "old")
		ev.Route.Escalations = []string{"e1", "e2"}
		inc := apply(t, s, ev)
		c1 := insertChain(t, s, inc.ID, 0, "e1", 1, "pager")
		c2 := insertChain(t, s, inc.ID, 0, "e2", 1)

		err := s.SyncIncidentRoutes(ctx, []store.IncidentRouteUpdate{{
			ID: inc.ID, Level: check.StatusDown, Channels: []string{"new"},
			RemindEvery: 15 * time.Minute, Escalations: []string{"e2"},
		}}, nil, t0.Add(time.Minute), nil)
		require.NoError(t, err)

		open, err := s.OpenIncidents(ctx)
		require.NoError(t, err)
		require.Equal(t, []string{"new"}, open["api"].Channels)
		require.Equal(t, 15*time.Minute, open["api"].RemindEvery)
		require.Equal(t, []string{"e2"}, open["api"].Escalations)
		requireStopped(t, s, c1, "removed", "", t0.Add(time.Minute))
		requireLive(t, s, c2)

		// Level guard skips stale update when incident level has moved.
		err = s.SyncIncidentRoutes(ctx, []store.IncidentRouteUpdate{{
			ID: inc.ID, Level: check.StatusWarning, Channels: []string{"stale"},
		}}, nil, t0.Add(2*time.Minute), nil)
		require.NoError(t, err)
		open, err = s.OpenIncidents(ctx)
		require.NoError(t, err)
		require.Equal(t, []string{"new"}, open["api"].Channels)
	})

	t.Run("live reminders follow moved and silenced rules", func(t *testing.T) {
		s := newStore(t)
		syncRows(t, s, row("web"))
		openNoRemind := openEv("web", t0, check.StatusDown, "old")
		openNoRemind.Route.RemindEvery = 0
		apply(t, s, openNoRemind)

		// Newly added remind_every and moved channel fire even though row started with 0.
		n, err := s.EnqueueRemindersRouted(ctx, t0.Add(15*time.Minute), nil,
			func(name string, lvl check.Status) (alert.Route, bool) {
				if name != "web" {
					return alert.Route{}, false
				}
				return alert.Route{Channels: []string{"live"}, RemindEvery: 15 * time.Minute}, true
			}, nil)
		require.NoError(t, err)
		require.Equal(t, 1, n)
		rows := outboxRows(t, s)
		require.Len(t, rows, 2) // opened(old) + reminder(live)
		require.Equal(t, "reminder", rows[len(rows)-1].Event)
		require.Equal(t, "live", rows[len(rows)-1].Channel)

		// Silenced rule suppresses further reminders.
		n, err = s.EnqueueRemindersRouted(ctx, t0.Add(45*time.Minute), nil,
			func(name string, lvl check.Status) (alert.Route, bool) {
				return alert.Route{}, true
			}, nil)
		require.NoError(t, err)
		require.Zero(t, n)
		require.Len(t, outboxRows(t, s), 2)
	})

	t.Run("release and resolve with HasRoute use live rules", func(t *testing.T) {
		s := newStore(t)
		syncRows(t, s, row("muted"))
		inc := apply(t, s, muted(openEv("muted", t0, check.StatusWarning, "old")))
		require.Equal(t, "opened", inc.HeldEvent)

		live := &alert.Route{Channels: []string{"released-new"}, RemindEvery: 10 * time.Minute}
		ok, err := s.ReleaseIncidentRouted(ctx, inc.ID, t0.Add(time.Minute), "https://w/checks/muted", "", live, nil)
		require.NoError(t, err)
		require.True(t, ok)
		rows := outboxRows(t, s)
		require.Len(t, rows, 1)
		require.Equal(t, "released-new", rows[len(rows)-1].Channel)

		esc := escEv("muted", t0.Add(2*time.Minute), check.StatusDown, "esc-new")
		esc.HasRoute = true
		inc = apply(t, s, esc)
		require.Equal(t, []string{"esc-new"}, inc.Channels, "HasRoute replaces stored channels at escalate")
		rows = outboxRows(t, s)
		require.Equal(t, "esc-new", rows[len(rows)-1].Channel)

		de := deEv("muted", t0.Add(3*time.Minute), check.StatusWarning, "warn-new")
		de.HasRoute = true
		inc = apply(t, s, de)
		require.Equal(t, []string{"warn-new"}, inc.Channels, "HasRoute updates stored channels at deescalate")

		// Resolving when live rule silenced the check emits no resolved notification.
		res := resEv("muted", t0.Add(4*time.Minute))
		res.Route = alert.Route{}
		res.HasRoute = true
		beforeResolve := len(outboxRows(t, s))
		apply(t, s, res)
		require.Len(t, outboxRows(t, s), beforeResolve)
	})

	t.Run("flapping group preserves escalation chain channels and enforces level guard", func(t *testing.T) {
		s := newStore(t)
		syncRows(t, s, row("flap-esc"))
		inc := apply(t, s, openEv("flap-esc", t0, check.StatusDown, "old"))
		insertOutboxRow(t, s, inc.ID, 0, "pager-a", "escalation", "sent")

		start := openEv("flap-esc", t0.Add(time.Minute), check.StatusDown, "old")
		start.Action = eval.Action{Kind: eval.ActNone}
		start.Flap = eval.FlapStart
		start.State.FlappingSince = start.At
		applyNone(t, s, start)

		flaps, err := s.OpenFlapGroups(ctx)
		require.NoError(t, err)
		require.Len(t, flaps, 1)
		gid := flaps[0].ID

		// Stale level update (warning != down) is ignored.
		err = s.SyncIncidentRoutes(ctx, nil, []store.FlapGroupTarget{{
			ID: gid, Check: "flap-esc", Level: check.StatusWarning, Channels: []string{"stale"},
		}}, t0.Add(2*time.Minute), nil)
		require.NoError(t, err)
		flaps, err = s.OpenFlapGroups(ctx)
		require.NoError(t, err)
		require.Equal(t, []string{"old", "pager-a"}, flaps[0].Channels)

		// Matching level updates rule channels while preserving escalation-reached pager-a.
		err = s.SyncIncidentRoutes(ctx, nil, []store.FlapGroupTarget{{
			ID: gid, Check: "flap-esc", Level: check.StatusDown, Channels: []string{"new"},
		}}, t0.Add(3*time.Minute), nil)
		require.NoError(t, err)
		flaps, err = s.OpenFlapGroups(ctx)
		require.NoError(t, err)
		require.Equal(t, []string{"new", "pager-a"}, flaps[0].Channels)

		// Member resolves while flapping, then flapping ends -> stable reaches new + pager-a.
		res := resEv("flap-esc", t0.Add(4*time.Minute))
		res.State.FlappingSince = start.At
		apply(t, s, res)
		end := store.Evaluation{
			Subject: subject("flap-esc"), At: t0.Add(35 * time.Minute), Message: "still",
			State: eval.State{Status: check.StatusUp, Candidate: check.StatusUp, LastResultAt: t0.Add(35 * time.Minute)},
			Action: eval.Action{Kind: eval.ActNone}, Flap: eval.FlapEnd,
		}
		_, err = s.ApplyEvaluation(ctx, end)
		require.NoError(t, err)
		var stable []string
		for _, r := range outboxRows(t, s) {
			if r.Event == "stable" {
				stable = append(stable, r.Channel)
			}
		}
		require.ElementsMatch(t, []string{"new", "pager-a"}, stable)
	})

	t.Run("silencing storm suppresses resolved even with escalation sends", func(t *testing.T) {
		s := newStore(t)
		names := agentNames(t, s, 10)
		ids := formStorm(t, s, names)
		gid, _ := incidentGroup(t, s, ids[0])
		insertOutboxRow(t, s, 0, gid, "pager-a", "escalation", "sent")

		var updates []store.IncidentRouteUpdate
		for _, id := range ids {
			updates = append(updates, store.IncidentRouteUpdate{ID: id, Level: check.StatusDown})
		}
		require.NoError(t, s.SyncIncidentRoutes(ctx, updates, nil, t0.Add(time.Minute), nil))

		var groupChans []string
		require.NoError(t, s.Pool().QueryRow(ctx, `SELECT channels FROM alert_groups WHERE id = $1`, gid).Scan(&groupChans))
		require.Empty(t, groupChans)

		before := len(outboxRows(t, s))
		for _, name := range names {
			apply(t, s, resEv(name, t0.Add(2*time.Minute)))
		}
		for _, r := range outboxRows(t, s)[before:] {
			require.NotEqual(t, "resolved", r.Event)
		}
	})
}
