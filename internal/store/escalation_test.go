package store_test

import (
	"context"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/brandonmc21/uptight/internal/alert"
	"github.com/brandonmc21/uptight/internal/check"
	"github.com/brandonmc21/uptight/internal/config"
	"github.com/brandonmc21/uptight/internal/eval"
	"github.com/brandonmc21/uptight/internal/store"
)

// et0 is in pager-a's week of rotation primary (weekly from Monday
// 2026-11-16 09:00 UTC).
var et0 = time.Date(2026, 11, 17, 12, 0, 0, 0, time.UTC)

func escStep(after time.Duration, notify ...string) config.EscalationStep {
	return config.EscalationStep{After: config.Duration{Duration: after}, Notify: notify}
}

// critEsc is slack + primary at once, pager-b after 15m, mail-mgr after 30m.
func critEsc() config.Escalation {
	return config.Escalation{Name: "crit", Steps: []config.EscalationStep{
		escStep(0, "slack", "oncall:primary"), escStep(15*time.Minute, "pager-b"), escStep(30*time.Minute, "mail-mgr"),
	}}
}

func escPlan(escs ...config.Escalation) store.EscalationPlan {
	if len(escs) == 0 {
		escs = []config.Escalation{critEsc()}
	}
	p := store.EscalationPlan{
		Escalations: map[string]config.Escalation{},
		OnCall: map[string]config.OnCall{"primary": {Name: "primary", Timezone: "UTC", Every: "1w",
			Handoff: config.Handoff{Day: "monday", At: "09:00"}, Start: "2026-11-16",
			Rotation: config.StringList{"pager-a", "pager-b"}}},
		Channels:  map[string]bool{"slack": true, "pager-a": true, "pager-b": true, "mail-mgr": true},
		Link:      func(id int64) string { return fmt.Sprintf("https://uptight.example/incidents/%d", id) },
		GroupLink: groupLink,
	}
	for _, e := range escs {
		p.Escalations[e.Name] = e
	}
	return p
}

type sweeper struct {
	t    *testing.T
	s    *store.Store
	plan store.EscalationPlan
}

func newSweeper(t *testing.T, s *store.Store, plan store.EscalationPlan) *sweeper {
	return &sweeper{t: t, s: s, plan: plan}
}

func (w *sweeper) sweep(now time.Time) int { return w.sweepSkip(now, nil) }

func (w *sweeper) sweepSkip(now time.Time, skip func(string) bool) int {
	w.t.Helper()
	n, err := w.s.EnqueueEscalations(context.Background(), now, w.plan, skip, nil)
	require.NoError(w.t, err)
	return n
}

// openFor syncs an untagged http check and opens its incident at level on
// chans with escalations escs.
func openFor(t *testing.T, s *store.Store, name string, at time.Time, level check.Status, chans []string, escs ...string) *store.Incident {
	t.Helper()
	syncOne(t, s, name, at)
	ev := openEv(name, at, level, chans...)
	ev.Route.Escalations = escs
	return apply(t, s, ev)
}

// taggedOpen is an open of a storm-eligible http check (dc=ams) on slack
// with escalations escs.
func taggedOpen(name string, at time.Time, level check.Status, escs ...string) store.Evaluation {
	ev := openEv(name, at, level, "slack")
	ev.Subject.Tags = map[string]string{"dc": "ams", "host": name}
	ev.Route.Escalations = escs
	ev.GroupLink = groupLink
	return ev
}

// burst syncs n tagged checks and opens them at et0, et0+gap, … at level,
// sweeping right after each open (as the leader's 10s sweep would); it
// returns their names and incident ids.
func burst(t *testing.T, w *sweeper, n int, gap time.Duration, level check.Status, escs ...string) ([]string, []int64) {
	t.Helper()
	var names []string
	var rows []store.CheckRow
	for i := range n {
		name := fmt.Sprintf("web-%02d", i)
		names = append(names, name)
		rows = append(rows, row(name))
	}
	_, err := w.s.SyncChecks(context.Background(), rows, et0)
	require.NoError(t, err)
	var ids []int64
	for i, name := range names {
		at := et0.Add(time.Duration(i) * gap)
		ids = append(ids, apply(t, w.s, taggedOpen(name, at, level, escs...)).ID)
		w.sweep(at)
	}
	return names, ids
}

func escRows(t *testing.T, s *store.Store) []ownedRow {
	t.Helper()
	return rowsWhere(ownedRows(t, s), func(r ownedRow) bool { return r.Event == "escalation" })
}

func chainsOf(t *testing.T, s *store.Store, incident int64) []store.EscalationChain {
	t.Helper()
	cs, err := s.IncidentEscalations(context.Background(), incident)
	require.NoError(t, err)
	return cs
}

// ownChain is incident's own chain name.
func ownChain(t *testing.T, s *store.Store, incident int64, name string) store.EscalationChain {
	t.Helper()
	for _, c := range chainsOf(t, s, incident) {
		if c.IncidentID == incident && c.Escalation == name {
			return c
		}
	}
	t.Fatalf("incident %d has no chain %q", incident, name)
	return store.EscalationChain{}
}

// groupChains returns group gid's chains.
func groupChains(t *testing.T, s *store.Store, gid int64) []store.EscalationChain {
	t.Helper()
	rs, err := s.Pool().Query(context.Background(), `SELECT id FROM incidents WHERE group_id = $1 ORDER BY id LIMIT 1`, gid)
	require.NoError(t, err)
	var member int64
	for rs.Next() {
		require.NoError(t, rs.Scan(&member))
	}
	rs.Close()
	var out []store.EscalationChain
	for _, c := range chainsOf(t, s, member) {
		if c.GroupID == gid {
			out = append(out, c)
		}
	}
	return out
}

func escalationMessages(t *testing.T, s *store.Store, id int64) []string {
	t.Helper()
	evs, err := s.IncidentEvents(context.Background(), id)
	require.NoError(t, err)
	var out []string
	for _, e := range evs {
		if e.Kind == "escalation" {
			out = append(out, e.Message)
		}
	}
	return out
}

func countEsc(rows []ownedRow, keep func(ownedRow) bool) int { return len(rowsWhere(rows, keep)) }

func TestEscalationStepsFireOnSchedule(t *testing.T) {
	s := newStore(t)
	w := newSweeper(t, s, escPlan())
	inc := openFor(t, s, "api", et0, check.StatusDown, []string{"slack"}, "crit")

	require.Equal(t, 1, w.sweep(et0))
	rows := escRows(t, s)
	require.Len(t, rows, 1)
	require.Equal(t, "pager-a", rows[0].Channel, "slack is covered by the open")
	require.Equal(t, inc.ID, rows[0].IncidentID)
	n := rows[0].Payload
	require.Equal(t, alert.EventEscalation, n.Event)
	require.Equal(t, "api", n.Check)
	require.Equal(t, "critical", n.Severity)
	require.Equal(t, check.StatusDown, n.Level)
	require.Equal(t, fmt.Sprintf("https://uptight.example/incidents/%d", inc.ID), n.Link)
	require.Equal(t, &alert.EscalationInfo{Name: "crit", Step: 1, Steps: 3, UnackedMS: 0}, n.Escalation)
	c := ownChain(t, s, inc.ID, "crit")
	require.Len(t, c.Sends, 1)
	require.Equal(t, []string{"slack", "pager-a"}, c.Sends[0].Channels)
	require.Equal(t, 1, c.Sends[0].Step)

	require.Equal(t, 0, w.sweep(et0.Add(14*time.Minute)))
	require.Equal(t, 1, w.sweep(et0.Add(15*time.Minute)))
	rows = escRows(t, s)
	require.Len(t, rows, 2)
	require.Equal(t, "pager-b", rows[1].Channel)
	require.Equal(t, 2, rows[1].Payload.Escalation.Step)
	require.Equal(t, (15 * time.Minute).Milliseconds(), rows[1].Payload.Escalation.UnackedMS)

	require.Equal(t, 1, w.sweep(et0.Add(30*time.Minute)))
	rows = escRows(t, s)
	require.Len(t, rows, 3)
	require.Equal(t, "mail-mgr", rows[2].Channel)
	require.Equal(t, 3, rows[2].Payload.Escalation.Step)
	require.Equal(t, (30 * time.Minute).Milliseconds(), rows[2].Payload.Escalation.UnackedMS)
	c = ownChain(t, s, inc.ID, "crit")
	require.NotNil(t, c.DoneAt)
	require.Equal(t, "finished", c.StopReason)
	require.Equal(t, []string{"mail-mgr", "pager-a", "pager-b"}, c.Channels)

	require.Equal(t, 0, w.sweep(et0.Add(2*time.Hour)))
	require.Len(t, escRows(t, s), 3)
	require.Equal(t, []string{"step 1 of crit: slack, pager-a", "step 2 of crit: pager-b", "step 3 of crit: mail-mgr"},
		escalationMessages(t, s, inc.ID))
}

func TestEscalationOnCallResolvesAtSendTime(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)
	oc := config.Escalation{Name: "oc", RepeatLastEvery: config.Duration{Duration: 20 * time.Minute},
		Steps: []config.EscalationStep{escStep(0, "slack"), escStep(15*time.Minute, "oncall:primary")}}
	w := newSweeper(t, s, escPlan(oc))
	openFor(t, s, "api", et0, check.StatusDown, []string{"slack"}, "oc")
	require.Equal(t, 1, w.sweep(et0))
	require.Empty(t, escRows(t, s), "slack is covered by the open")

	o, err := s.CreateOnCallOverride(ctx, config.OnCallOverride{Rotation: "primary", Channel: "pager-b",
		StartsAt: et0.Add(5 * time.Minute), EndsAt: et0.Add(time.Hour), CreatedBy: "alice",
		CreatedAt: et0.Add(10 * time.Minute)})
	require.NoError(t, err)
	require.Equal(t, 1, w.sweep(et0.Add(15*time.Minute)))
	rows := escRows(t, s)
	require.Len(t, rows, 1)
	require.Equal(t, "pager-b", rows[0].Channel)

	require.NoError(t, s.DeleteOnCallOverride(ctx, "primary", o.ID, "alice", et0.Add(20*time.Minute)))
	require.Equal(t, 0, w.sweep(et0.Add(34*time.Minute)))
	require.Equal(t, 1, w.sweep(et0.Add(35*time.Minute)))
	rows = escRows(t, s)
	require.Len(t, rows, 2)
	require.Equal(t, "pager-a", rows[1].Channel)
	require.True(t, rows[1].Payload.Escalation.Repeat)
	require.Equal(t, 2, rows[1].Payload.Escalation.Step)
}

func TestEscalationAfterZeroSkipsOpenedChannels(t *testing.T) {
	s := newStore(t)
	z := config.Escalation{Name: "z", Steps: []config.EscalationStep{
		escStep(0, "slack", "pager-a"), escStep(15*time.Minute, "slack")}}
	w := newSweeper(t, s, escPlan(z))
	openFor(t, s, "api", et0, check.StatusDown, []string{"slack"}, "z")
	require.Equal(t, 1, w.sweep(et0))
	rows := escRows(t, s)
	require.Len(t, rows, 1)
	require.Equal(t, "pager-a", rows[0].Channel)
	require.Equal(t, 1, w.sweep(et0.Add(15*time.Minute)))
	rows = escRows(t, s)
	require.Len(t, rows, 2)
	require.Equal(t, "slack", rows[1].Channel, "a later step is sent to every channel")
}

func TestEscalationLevelPauseKeepsRemaining(t *testing.T) {
	s := newStore(t)
	w := newSweeper(t, s, escPlan())
	inc := openFor(t, s, "api", et0, check.StatusDown, []string{"slack"}, "crit")
	require.Equal(t, 1, w.sweep(et0))

	apply(t, s, deEv("api", et0.Add(5*time.Minute), check.StatusWarning, "slack"))
	require.Equal(t, 0, w.sweep(et0.Add(6*time.Minute)))
	c := ownChain(t, s, inc.ID, "crit")
	require.Equal(t, "level", c.PauseReason)
	require.NotNil(t, c.PausedAt)
	require.True(t, et0.Add(6*time.Minute).Equal(*c.PausedAt))

	apply(t, s, escEv("api", et0.Add(10*time.Minute), check.StatusDown, "slack"))
	require.Equal(t, 0, w.sweep(et0.Add(10*time.Minute)))
	c = ownChain(t, s, inc.ID, "crit")
	require.Nil(t, c.PausedAt)
	require.Empty(t, c.PauseReason)
	require.True(t, et0.Add(19*time.Minute).Equal(c.NextDueAt), "next due %v", c.NextDueAt)

	require.Equal(t, 0, w.sweep(et0.Add(18*time.Minute)))
	require.Equal(t, 1, w.sweep(et0.Add(19*time.Minute)))
	rows := escRows(t, s)
	require.Len(t, rows, 2)
	require.Equal(t, "pager-a", rows[0].Channel)
	require.Equal(t, "pager-b", rows[1].Channel)
	require.Equal(t, 2, rows[1].Payload.Escalation.Step)
}

func TestEscalationWarningStartsDownChainAtEscalate(t *testing.T) {
	s := newStore(t)
	w := newSweeper(t, s, escPlan())
	inc := openFor(t, s, "api", et0, check.StatusWarning, []string{"slack"}, "crit")
	require.Equal(t, 0, w.sweep(et0.Add(time.Minute)))
	require.Empty(t, chainsOf(t, s, inc.ID))

	at := et0.Add(10 * time.Minute)
	apply(t, s, escEv("api", at, check.StatusDown, "slack"))
	require.Equal(t, 1, w.sweep(at))
	c := ownChain(t, s, inc.ID, "crit")
	require.True(t, at.Equal(c.StartedAt), "started %v", c.StartedAt)
	rows := escRows(t, s)
	require.Len(t, rows, 1)
	require.Equal(t, "pager-a", rows[0].Channel)
	require.Equal(t, int64(0), rows[0].Payload.Escalation.UnackedMS)
}

func TestEscalationWorseLevelDoesNotPause(t *testing.T) {
	s := newStore(t)
	warn := critEsc()
	warn.Name, warn.Levels = "warn", config.StringList{"warning"}
	w := newSweeper(t, s, escPlan(warn))
	inc := openFor(t, s, "api", et0, check.StatusWarning, []string{"slack"}, "warn")
	require.Equal(t, 1, w.sweep(et0))
	apply(t, s, escEv("api", et0.Add(5*time.Minute), check.StatusDown, "slack"))
	require.Equal(t, 0, w.sweep(et0.Add(6*time.Minute)))
	c := ownChain(t, s, inc.ID, "warn")
	require.Nil(t, c.PausedAt)
	require.Equal(t, 1, w.sweep(et0.Add(15*time.Minute)))
	rows := escRows(t, s)
	require.Len(t, rows, 2)
	require.Equal(t, "pager-b", rows[1].Channel)
}

func TestEscalationHoldRestartsClock(t *testing.T) {
	t.Run("mute", func(t *testing.T) {
		s := newStore(t)
		w := newSweeper(t, s, escPlan())
		inc := openFor(t, s, "api", et0, check.StatusDown, []string{"slack"}, "crit")
		require.Equal(t, 1, w.sweep(et0))
		muteAt := func(now time.Time) func(string) bool {
			return func(string) bool {
				return !now.Before(et0.Add(10*time.Minute)) && now.Before(et0.Add(40*time.Minute))
			}
		}
		at := func(d time.Duration) int { now := et0.Add(d); return w.sweepSkip(now, muteAt(now)) }
		require.Equal(t, 0, at(15*time.Minute))
		require.Equal(t, "hold", ownChain(t, s, inc.ID, "crit").PauseReason)
		require.Equal(t, 0, at(30*time.Minute))
		require.Equal(t, 0, at(41*time.Minute))
		c := ownChain(t, s, inc.ID, "crit")
		require.Nil(t, c.PausedAt)
		require.True(t, et0.Add(56*time.Minute).Equal(c.NextDueAt), "next due %v", c.NextDueAt)
		require.Equal(t, 0, at(55*time.Minute))
		require.Equal(t, 1, at(56*time.Minute))
		rows := escRows(t, s)
		require.Len(t, rows, 2, "no burst of steps 2 and 3")
		require.Equal(t, "pager-b", rows[1].Channel)
	})
	t.Run("held open", func(t *testing.T) {
		ctx := context.Background()
		s := newStore(t)
		w := newSweeper(t, s, escPlan())
		syncOne(t, s, "api", et0)
		ev := openEv("api", et0, check.StatusDown, "slack")
		ev.Route.Escalations = []string{"crit"}
		inc := apply(t, s, muted(ev))
		require.Equal(t, 0, w.sweep(et0))
		c := ownChain(t, s, inc.ID, "crit")
		require.Equal(t, "hold", c.PauseReason)
		require.Empty(t, escRows(t, s))

		rel := et0.Add(20 * time.Minute)
		ok, err := s.ReleaseIncident(ctx, inc.ID, rel, "", groupLink, nil)
		require.NoError(t, err)
		require.True(t, ok)
		require.Equal(t, 1, w.sweep(rel))
		rows := escRows(t, s)
		require.Len(t, rows, 1)
		require.Equal(t, "pager-a", rows[0].Channel)
		require.Equal(t, int64(0), rows[0].Payload.Escalation.UnackedMS)
		require.True(t, rel.Add(15*time.Minute).Equal(ownChain(t, s, inc.ID, "crit").NextDueAt))
	})
}

func TestEscalationRepeatLast(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)
	crit := critEsc()
	crit.RepeatLastEvery = config.Duration{Duration: 20 * time.Minute}
	w := newSweeper(t, s, escPlan(crit))
	inc := openFor(t, s, "api", et0, check.StatusDown, []string{"slack"}, "crit")
	for _, d := range []time.Duration{0, 15 * time.Minute, 30 * time.Minute} {
		require.Equal(t, 1, w.sweep(et0.Add(d)))
	}
	require.Equal(t, 0, w.sweep(et0.Add(49*time.Minute)))
	require.Equal(t, 1, w.sweep(et0.Add(50*time.Minute)))
	rows := escRows(t, s)
	require.Len(t, rows, 4)
	require.Equal(t, "mail-mgr", rows[3].Channel)
	require.Equal(t, &alert.EscalationInfo{Name: "crit", Step: 3, Steps: 3, Repeat: true,
		UnackedMS: (50 * time.Minute).Milliseconds()}, rows[3].Payload.Escalation)
	require.Contains(t, escalationMessages(t, s, inc.ID), "step 3 of crit: mail-mgr (repeat)")

	_, ok, err := s.AckIncident(ctx, inc.ID, "alice", et0.Add(55*time.Minute))
	require.NoError(t, err)
	require.True(t, ok)
	require.Equal(t, 0, w.sweep(et0.Add(70*time.Minute)))
	require.Len(t, escRows(t, s), 4)
}

func TestEscalationStopsOnAck(t *testing.T) {
	s := newStore(t)
	w := newSweeper(t, s, escPlan())
	inc := openFor(t, s, "api", et0, check.StatusDown, []string{"slack"}, "crit")
	require.Equal(t, 1, w.sweep(et0))
	_, ok, err := s.AckIncident(context.Background(), inc.ID, "alice", et0.Add(5*time.Minute))
	require.NoError(t, err)
	require.True(t, ok)
	require.Equal(t, 0, w.sweep(et0.Add(15*time.Minute)))
	require.Equal(t, 0, w.sweep(et0.Add(30*time.Minute)))
	require.Len(t, escRows(t, s), 1)
	c := ownChain(t, s, inc.ID, "crit")
	require.Equal(t, "acked", c.StopReason)
	require.Equal(t, "alice", c.StoppedBy)
}

func TestEscalationAckRacesSweep(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)
	w := newSweeper(t, s, escPlan())
	for i := range 50 {
		inc := openFor(t, s, fmt.Sprintf("api-%02d", i), et0, check.StatusDown, []string{"slack"}, "crit")
		require.Equal(t, 1, w.sweep(et0))
		var wg sync.WaitGroup
		var sweepErr, ackErr error
		wg.Go(func() {
			_, sweepErr = s.EnqueueEscalations(ctx, et0.Add(15*time.Minute), w.plan, nil, nil)
		})
		wg.Go(func() {
			_, _, ackErr = s.AckIncident(ctx, inc.ID, "alice", et0.Add(15*time.Minute))
		})
		wg.Wait()
		require.NoError(t, sweepErr)
		require.NoError(t, ackErr)
		for _, r := range escRows(t, s) {
			if r.IncidentID != inc.ID {
				continue
			}
			require.NotEqual(t, "pending", r.Status, "incident %d row %d", inc.ID, r.ID)
			if r.Payload.Escalation.Step == 2 {
				require.Equal(t, "cancelled", r.Status)
			}
		}
		require.Equal(t, "acked", ownChain(t, s, inc.ID, "crit").StopReason)
	}
}

func TestEscalationStormEscalatesGroupOnce(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)
	w := newSweeper(t, s, escPlan())
	_, ids := burst(t, w, 12, 2*time.Second, check.StatusDown, "crit")
	require.Empty(t, escRows(t, s), "nothing before the storm settles")
	gid, _ := incidentGroup(t, s, ids[0])
	require.NotZero(t, gid)
	for _, at := range []time.Duration{24 * time.Second, 30 * time.Second, 40 * time.Second, 47 * time.Second} {
		require.Equal(t, 0, w.sweep(et0.Add(at)))
	}

	require.Equal(t, 1, w.sweep(et0.Add(48*time.Second)))
	rows := escRows(t, s)
	require.Len(t, rows, 1)
	require.Equal(t, gid, rows[0].GroupID)
	require.Zero(t, rows[0].IncidentID)
	require.Equal(t, "pager-a", rows[0].Channel, "slack is covered by the storm's grouped alert")
	require.NotNil(t, rows[0].Payload.Group)
	require.Equal(t, groupLink, rows[0].Payload.Link)
	require.Equal(t, 1, rows[0].Payload.Escalation.Step)

	require.Equal(t, 0, w.sweep(et0.Add(15*time.Minute)))
	require.Equal(t, 1, w.sweep(et0.Add(15*time.Minute+48*time.Second)))
	rows = escRows(t, s)
	require.Len(t, rows, 2)
	require.Equal(t, gid, rows[1].GroupID)
	require.Equal(t, "pager-b", rows[1].Channel)
	require.Equal(t, 2, rows[1].Payload.Escalation.Step)
	require.Zero(t, countEsc(rows, func(r ownedRow) bool { return r.IncidentID != 0 }))

	for _, id := range ids {
		require.Equal(t, "group", ownChain(t, s, id, "crit").PauseReason, "member %d", id)
		require.Equal(t, []string{"step 1 of crit: slack, pager-a", "step 2 of crit: pager-b"},
			escalationMessages(t, s, id), "member %d", id)
	}
	gcs := groupChains(t, s, gid)
	require.Len(t, gcs, 1)
	require.True(t, et0.Equal(gcs[0].StartedAt), "group chain started %v", gcs[0].StartedAt)
	require.Len(t, gcs[0].Sends, 2)

	_, ok, err := s.AckIncident(ctx, ids[4], "alice", et0.Add(16*time.Minute))
	require.NoError(t, err)
	require.True(t, ok)
	gcs = groupChains(t, s, gid)
	require.Equal(t, "acked", gcs[0].StopReason)
	require.Equal(t, "alice", gcs[0].StoppedBy)
	require.Equal(t, 0, w.sweep(et0.Add(31*time.Minute)))
	require.Len(t, escRows(t, s), 2)
	require.Equal(t, "group", ownChain(t, s, ids[5], "crit").PauseReason, "other members stay paused")
	require.Nil(t, ownChain(t, s, ids[5], "crit").DoneAt)
}

func TestEscalationStormSlowBurst(t *testing.T) {
	s := newStore(t)
	w := newSweeper(t, s, escPlan())
	_, ids := burst(t, w, 12, 10*time.Second, check.StatusDown, "crit")
	gid, _ := incidentGroup(t, s, ids[0])
	require.NotZero(t, gid)
	g := groupRows(t, s)[0]
	require.True(t, et0.Add(90*time.Second).Equal(g.OpenedAt))

	rows := escRows(t, s)
	require.Len(t, rows, 6)
	for i, r := range rows {
		require.Equal(t, ids[i], r.IncidentID)
		require.Equal(t, "pager-a", r.Channel)
		require.True(t, r.Next.Before(g.OpenedAt))
	}
	gcs := groupChains(t, s, gid)
	require.Len(t, gcs, 1)
	require.Equal(t, 1, gcs[0].NextStep)

	require.Equal(t, 1, w.sweep(et0.Add(15*time.Minute)))
	rows = escRows(t, s)
	require.Len(t, rows, 7)
	require.Equal(t, gid, rows[6].GroupID)
	require.Equal(t, "pager-b", rows[6].Channel)
	require.Equal(t, 2, rows[6].Payload.Escalation.Step)
	require.Zero(t, countEsc(rows, func(r ownedRow) bool { return r.GroupID != 0 && r.Payload.Escalation.Step == 1 }))
}

// A slow burst whose members finished a one-step escalation before the
// storm formed: the storm must not page the step again.
func TestEscalationStormSlowBurstFinishedMembers(t *testing.T) {
	one := config.Escalation{Name: "one", Steps: []config.EscalationStep{escStep(0, "oncall:primary")}}
	t.Run("no repeat", func(t *testing.T) {
		s := newStore(t)
		w := newSweeper(t, s, escPlan(one))
		_, ids := burst(t, w, 12, 10*time.Second, check.StatusDown, "one")
		gid, _ := incidentGroup(t, s, ids[0])
		require.NotZero(t, gid)
		for at := 120 * time.Second; at <= 20*time.Minute; at += 10 * time.Second {
			w.sweep(et0.Add(at))
		}
		rows := escRows(t, s)
		require.Len(t, rows, 6, "the 6 early members page once each")
		require.Zero(t, countEsc(rows, func(r ownedRow) bool { return r.GroupID != 0 }))
		require.Empty(t, groupChains(t, s, gid), "nothing is left for the storm")
	})
	t.Run("repeat follows the members' schedule", func(t *testing.T) {
		rep := one
		rep.RepeatLastEvery = config.Duration{Duration: 20 * time.Minute}
		s := newStore(t)
		w := newSweeper(t, s, escPlan(rep))
		_, ids := burst(t, w, 12, 10*time.Second, check.StatusDown, "one")
		gid, _ := incidentGroup(t, s, ids[0])
		require.NotZero(t, gid)
		// The last member page was at +80s (opened +50s, settle +30s).
		for at := 120 * time.Second; at < 20*time.Minute+80*time.Second; at += 10 * time.Second {
			require.Equal(t, 0, w.sweep(et0.Add(at)), "at +%v", at)
		}
		require.Equal(t, 1, w.sweep(et0.Add(20*time.Minute+80*time.Second)))
		rows := rowsWhere(escRows(t, s), func(r ownedRow) bool { return r.GroupID != 0 })
		require.Len(t, rows, 1)
		require.True(t, rows[0].Payload.Escalation.Repeat)
		require.Equal(t, 1, rows[0].Payload.Escalation.Step)
	})
}

// A storm's live chain whose carrying members all resolved, while members
// without escalations stay open, pauses instead of going stale, and stops
// when the storm resolves.
func TestEscalationStormCarriersResolved(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)
	w := newSweeper(t, s, escPlan())
	names, ids := burst(t, w, 10, 2*time.Second, check.StatusDown, "crit")
	gid, _ := incidentGroup(t, s, ids[0])
	require.NotZero(t, gid)
	var others []string
	for i := range 2 {
		name := fmt.Sprintf("api-%02d", i)
		at := et0.Add(time.Duration(20+2*i) * time.Second)
		syncOne(t, s, name, at)
		inc := apply(t, s, taggedOpen(name, at, check.StatusDown))
		g, _ := incidentGroup(t, s, inc.ID)
		require.Equal(t, gid, g)
		others = append(others, name)
		w.sweep(at)
	}
	require.Len(t, groupChains(t, s, gid), 1)
	for _, name := range names {
		apply(t, s, resEv(name, et0.Add(30*time.Second)))
	}

	require.Equal(t, 0, w.sweep(et0.Add(48*time.Second)))
	gc := groupChains(t, s, gid)[0]
	require.Equal(t, "level", gc.PauseReason, "no open member carries crit")
	require.Nil(t, gc.DoneAt)
	require.Equal(t, 0, w.sweep(et0.Add(time.Hour)))
	require.Empty(t, escRows(t, s))

	for _, name := range others {
		apply(t, s, resEv(name, et0.Add(time.Hour)))
	}
	w.sweep(et0.Add(time.Hour + 10*time.Second))
	counts, err := s.ActiveEscalationCounts(ctx)
	require.NoError(t, err)
	require.Zero(t, counts["crit"])
}

// An override naming an unconfigured channel is logged once, not on every
// sweep.
func TestEscalationBadOverrideLoggedOnce(t *testing.T) {
	ctx := context.Background()
	var buf safeBuffer
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&buf, nil)))
	t.Cleanup(func() { slog.SetDefault(prev) })

	s := newStore(t)
	w := newSweeper(t, s, escPlan())
	_, err := s.CreateOnCallOverride(ctx, config.OnCallOverride{Rotation: "primary", Channel: "gone",
		StartsAt: et0, EndsAt: et0.Add(time.Hour), CreatedBy: "alice", CreatedAt: et0})
	require.NoError(t, err)
	for i := range 5 {
		w.sweep(et0.Add(time.Duration(i) * 10 * time.Second))
	}
	require.Equal(t, 1, strings.Count(buf.String(), "unconfigured channel"))
}

type safeBuffer struct {
	mu sync.Mutex
	b  strings.Builder
}

func (b *safeBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.b.Write(p)
}

func (b *safeBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.b.String()
}

func TestEscalationStormMembersEscalatedStillEscalates(t *testing.T) {
	s := newStore(t)
	warn := critEsc()
	warn.Name, warn.Levels = "warn", config.StringList{"warning"}
	w := newSweeper(t, s, escPlan(warn))
	names, ids := burst(t, w, 10, 2*time.Second, check.StatusWarning, "warn")
	gid, _ := incidentGroup(t, s, ids[0])
	require.NotZero(t, gid)
	for _, name := range names {
		apply(t, s, escEv(name, et0.Add(40*time.Second), check.StatusDown, "slack"))
	}
	for _, id := range ids {
		_, held := incidentGroup(t, s, id)
		require.NotEmpty(t, held)
	}
	require.Equal(t, 1, w.sweep(et0.Add(48*time.Second)))
	rows := escRows(t, s)
	require.Len(t, rows, 1)
	require.Equal(t, gid, rows[0].GroupID)
	gcs := groupChains(t, s, gid)
	require.Nil(t, gcs[0].PausedAt)
}

func TestEscalationStormNotHeldByGroupingHolds(t *testing.T) {
	s := newStore(t)
	w := newSweeper(t, s, escPlan())
	names, ids := burst(t, w, 12, 2*time.Second, check.StatusDown, "crit")
	gid, _ := incidentGroup(t, s, ids[0])
	for _, name := range names[:9] {
		apply(t, s, resEv(name, et0.Add(30*time.Second)))
	}
	for _, id := range ids[9:] {
		_, held := incidentGroup(t, s, id)
		require.NotEmpty(t, held, "grouping holds every remaining member")
	}
	require.Equal(t, 1, w.sweep(et0.Add(48*time.Second)))
	rows := escRows(t, s)
	require.Len(t, rows, 1)
	require.Equal(t, gid, rows[0].GroupID)

	all := func(string) bool { return true }
	require.Equal(t, 0, w.sweepSkip(et0.Add(15*time.Minute+48*time.Second), all))
	gcs := groupChains(t, s, gid)
	require.Equal(t, "hold", gcs[0].PauseReason)
}

func TestEscalationStormAckAnyMemberStopsGroup(t *testing.T) {
	ctx := context.Background()
	t.Run("ack before the storm", func(t *testing.T) {
		s := newStore(t)
		w := newSweeper(t, s, escPlan())
		var names []string
		var rows []store.CheckRow
		for i := range 10 {
			names = append(names, fmt.Sprintf("web-%02d", i))
			rows = append(rows, row(names[i]))
		}
		_, err := s.SyncChecks(ctx, rows, et0)
		require.NoError(t, err)
		var ids []int64
		for i, name := range names {
			at := et0.Add(time.Duration(i) * 2 * time.Second)
			ids = append(ids, apply(t, s, taggedOpen(name, at, check.StatusDown, "crit")).ID)
			w.sweep(at)
			if i == 2 {
				_, ok, err := s.AckIncident(ctx, ids[0], "early", at)
				require.NoError(t, err)
				require.True(t, ok)
			}
		}
		gid, _ := incidentGroup(t, s, ids[0])
		require.NotZero(t, gid, "the acked incident is grouped too")
		require.Equal(t, 1, w.sweep(et0.Add(48*time.Second)))
		require.Equal(t, 1, w.sweep(et0.Add(15*time.Minute+48*time.Second)))
		got := escRows(t, s)
		require.Len(t, got, 2)
		require.Equal(t, 2, got[1].Payload.Escalation.Step)
		require.Equal(t, gid, got[1].GroupID)

		_, ok, err := s.AckIncident(ctx, ids[3], "alice", et0.Add(16*time.Minute))
		require.NoError(t, err)
		require.True(t, ok)
		require.Equal(t, "acked", groupChains(t, s, gid)[0].StopReason)
		for _, id := range ids[4:] {
			c := ownChain(t, s, id, "crit")
			require.Nil(t, c.DoneAt)
			require.Equal(t, "group", c.PauseReason)
		}
	})
	t.Run("ack before the group chain exists", func(t *testing.T) {
		s := newStore(t)
		w := newSweeper(t, s, escPlan())
		names, ids := burst(t, w, 10, 2*time.Second, check.StatusWarning, "crit")
		gid, _ := incidentGroup(t, s, ids[0])
		require.NotZero(t, gid)
		require.Empty(t, groupChains(t, s, gid))
		_, ok, err := s.AckIncident(ctx, ids[2], "alice", et0.Add(30*time.Second))
		require.NoError(t, err)
		require.True(t, ok)
		for _, name := range names {
			apply(t, s, escEv(name, et0.Add(40*time.Second), check.StatusDown, "slack"))
		}
		require.Equal(t, 0, w.sweep(et0.Add(48*time.Second)))
		require.Empty(t, escRows(t, s))
		gcs := groupChains(t, s, gid)
		require.Len(t, gcs, 1)
		require.Equal(t, "acked", gcs[0].StopReason)
		require.Equal(t, "alice", gcs[0].StoppedBy)
		require.Equal(t, 0, w.sweep(et0.Add(20*time.Minute)))
		require.Empty(t, escRows(t, s))
	})
}

func TestEscalationStormEligibleWaitsSettle(t *testing.T) {
	s := newStore(t)
	w := newSweeper(t, s, escPlan())
	syncOne(t, s, "solo", et0)
	inc := apply(t, s, taggedOpen("solo", et0, check.StatusDown, "crit"))
	require.Equal(t, 0, w.sweep(et0))
	require.Equal(t, 0, w.sweep(et0.Add(20*time.Second)))
	require.Equal(t, 1, w.sweep(et0.Add(30*time.Second)))
	require.True(t, et0.Add(15*time.Minute+30*time.Second).Equal(ownChain(t, s, inc.ID, "crit").NextDueAt))

	plain := openFor(t, s, "plain", et0.Add(time.Minute), check.StatusDown, []string{"slack"}, "crit")
	require.Equal(t, 1, w.sweep(et0.Add(time.Minute)))
	require.Len(t, rowsWhere(escRows(t, s), func(r ownedRow) bool { return r.IncidentID == plain.ID }), 1)
}

func TestEscalationSweepReconcilesOrphanChains(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)
	w := newSweeper(t, s, escPlan())
	acked := openFor(t, s, "a", et0, check.StatusDown, []string{"slack"}, "crit")
	resolved := openFor(t, s, "b", et0, check.StatusDown, []string{"slack"}, "crit")
	require.Equal(t, 2, w.sweep(et0))
	_, err := s.Pool().Exec(ctx, `UPDATE incidents SET acked_at = $2, acked_by = 'bob' WHERE id = $1`,
		acked.ID, et0.Add(time.Minute))
	require.NoError(t, err)
	_, err = s.Pool().Exec(ctx, `UPDATE incidents SET resolved_at = $2 WHERE id = $1`, resolved.ID, et0.Add(time.Minute))
	require.NoError(t, err)

	require.Equal(t, 0, w.sweep(et0.Add(2*time.Minute)))
	c := ownChain(t, s, acked.ID, "crit")
	require.Equal(t, "acked", c.StopReason)
	require.Equal(t, "bob", c.StoppedBy)
	c = ownChain(t, s, resolved.ID, "crit")
	require.Equal(t, "resolved", c.StopReason)
	for _, r := range escRows(t, s) {
		require.Equal(t, "cancelled", r.Status)
	}
}

func TestEscalationOwnerErrorDoesNotBlockOthers(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)
	w := newSweeper(t, s, escPlan())
	bad := openFor(t, s, "bad", et0, check.StatusDown, []string{"slack"}, "crit")
	good := openFor(t, s, "good", et0, check.StatusDown, []string{"slack"}, "crit")
	require.Equal(t, 2, w.sweep(et0))

	// Delete bad's checks row, so its payload lookup fails.
	rs, err := s.Pool().Query(ctx, `SELECT conrelid::regclass::text, conname FROM pg_constraint
		WHERE confrelid = 'checks'::regclass AND contype = 'f'`)
	require.NoError(t, err)
	var drops []string
	for rs.Next() {
		var table, name string
		require.NoError(t, rs.Scan(&table, &name))
		drops = append(drops, fmt.Sprintf(`ALTER TABLE %s DROP CONSTRAINT %s`, table, name))
	}
	rs.Close()
	for _, q := range drops {
		_, err := s.Pool().Exec(ctx, q)
		require.NoError(t, err)
	}
	_, err = s.Pool().Exec(ctx, `DELETE FROM checks WHERE name = 'bad'`)
	require.NoError(t, err)

	require.Equal(t, 1, w.sweep(et0.Add(15*time.Minute)))
	rows := rowsWhere(escRows(t, s), func(r ownedRow) bool { return r.Payload.Escalation.Step == 2 })
	require.Len(t, rows, 1)
	require.Equal(t, good.ID, rows[0].IncidentID)
	c := ownChain(t, s, bad.ID, "crit")
	require.Equal(t, 1, c.NextStep)
	require.Len(t, c.Sends, 1)
}

func TestEscalationFlappingMemberPaused(t *testing.T) {
	s := newStore(t)
	w := newSweeper(t, s, escPlan())
	inc := openFor(t, s, "site", et0, check.StatusDown, []string{"slack"}, "crit")
	require.Equal(t, 1, w.sweep(et0))

	ev := openEv("site", et0.Add(time.Minute), check.StatusDown, "slack")
	ev.Action = eval.Action{Kind: eval.ActNone}
	applyNone(t, s, flapStart(ev))
	require.Equal(t, 0, w.sweep(et0.Add(16*time.Minute)))
	require.Equal(t, "group", ownChain(t, s, inc.ID, "crit").PauseReason)
	require.Len(t, chainsOf(t, s, inc.ID), 1, "flapping groups get no chains")

	end := et0.Add(30 * time.Minute)
	applyNone(t, s, flapEnd("site", end, check.StatusDown))
	require.Equal(t, 0, w.sweep(end))
	c := ownChain(t, s, inc.ID, "crit")
	require.Nil(t, c.PausedAt)
	require.True(t, end.Add(15*time.Minute).Equal(c.NextDueAt), "next due %v", c.NextDueAt)
	require.Len(t, escRows(t, s), 1)
}

func TestEscalationDedupAcrossChains(t *testing.T) {
	s := newStore(t)
	a := config.Escalation{Name: "a", Steps: []config.EscalationStep{escStep(0, "pager-a")}}
	b := config.Escalation{Name: "b", Steps: []config.EscalationStep{escStep(0, "pager-a")}}
	w := newSweeper(t, s, escPlan(a, b))
	inc := openFor(t, s, "api", et0, check.StatusDown, []string{"slack"}, "a", "b")
	require.Equal(t, 2, w.sweep(et0))
	rows := escRows(t, s)
	require.Len(t, rows, 1)
	require.Equal(t, "pager-a", rows[0].Channel)
	cs := chainsOf(t, s, inc.ID)
	require.Len(t, cs, 2)
	for _, c := range cs {
		require.Len(t, c.Sends, 1)
		require.Equal(t, []string{"pager-a"}, c.Sends[0].Channels)
	}
}

func TestEscalationRemovedFromConfig(t *testing.T) {
	t.Run("removed", func(t *testing.T) {
		s := newStore(t)
		w := newSweeper(t, s, escPlan())
		inc := openFor(t, s, "api", et0, check.StatusDown, []string{"slack"}, "crit")
		require.Equal(t, 1, w.sweep(et0))
		w.plan.Escalations = map[string]config.Escalation{}
		require.Equal(t, 0, w.sweep(et0.Add(15*time.Minute)))
		require.Equal(t, "removed", ownChain(t, s, inc.ID, "crit").StopReason)
		require.Len(t, escRows(t, s), 1)
	})
	t.Run("shortened", func(t *testing.T) {
		s := newStore(t)
		w := newSweeper(t, s, escPlan())
		inc := openFor(t, s, "api", et0, check.StatusDown, []string{"slack"}, "crit")
		require.Equal(t, 1, w.sweep(et0))
		short := critEsc()
		short.Steps = short.Steps[:1]
		w.plan = escPlan(short)
		require.Equal(t, 0, w.sweep(et0.Add(time.Minute)))
		require.Equal(t, "finished", ownChain(t, s, inc.ID, "crit").StopReason)
		require.Len(t, escRows(t, s), 1)
	})
}

func TestEscalationFenced(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)
	openFor(t, s, "api", et0, check.StatusDown, []string{"slack"}, "crit")
	count := func() [3]int {
		var c [3]int
		require.NoError(t, s.Pool().QueryRow(ctx, `SELECT (SELECT count(*) FROM outbox),
			(SELECT count(*) FROM escalation_sends), (SELECT count(*) FROM escalation_chains)`).Scan(&c[0], &c[1], &c[2]))
		return c
	}
	before := count()
	_, err := s.EnqueueEscalations(ctx, et0, escPlan(), nil, &store.Fence{Holder: "gone/1", Epoch: 42})
	require.ErrorIs(t, err, store.ErrNotLeader)
	require.Equal(t, before, count())
}

func TestEscalationConcurrentSweepsNoDuplicate(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)
	w := newSweeper(t, s, escPlan())
	openFor(t, s, "api", et0, check.StatusDown, []string{"slack"}, "crit")
	require.Equal(t, 1, w.sweep(et0))
	var wg sync.WaitGroup
	errs := make(chan error, 40)
	for range 2 {
		wg.Go(func() {
			for range 20 {
				if _, err := s.EnqueueEscalations(ctx, et0.Add(15*time.Minute), w.plan, nil, nil); err != nil {
					errs <- err
				}
			}
		})
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		require.NoError(t, err)
	}
	require.Equal(t, 1, countEsc(escRows(t, s), func(r ownedRow) bool { return r.Payload.Escalation.Step == 2 }))
}

func TestEscalationCatchUpAfterOutage(t *testing.T) {
	s := newStore(t)
	crit := critEsc()
	crit.RepeatLastEvery = config.Duration{Duration: 20 * time.Minute}
	w := newSweeper(t, s, escPlan(crit))
	openFor(t, s, "api", et0, check.StatusDown, []string{"slack"}, "crit")
	require.Equal(t, 1, w.sweep(et0))
	require.Equal(t, 1, w.sweep(et0.Add(2*time.Hour)))
	rows := escRows(t, s)
	require.Len(t, rows, 2)
	require.Equal(t, "pager-b", rows[1].Channel)
	require.Equal(t, 1, w.sweep(et0.Add(2*time.Hour+10*time.Second)))
	rows = escRows(t, s)
	require.Len(t, rows, 3)
	require.Equal(t, "mail-mgr", rows[2].Channel)
	require.False(t, rows[2].Payload.Escalation.Repeat)
	for at := 2*time.Hour + 20*time.Second; at <= 2*time.Hour+20*time.Minute; at += 10 * time.Second {
		require.Equal(t, 0, w.sweep(et0.Add(at)), "at +%v", at)
	}
}

func TestIncidentEscalationsListsGroupChains(t *testing.T) {
	s := newStore(t)
	w := newSweeper(t, s, escPlan())
	_, ids := burst(t, w, 12, 2*time.Second, check.StatusDown, "crit")
	require.Equal(t, 1, w.sweep(et0.Add(48*time.Second)))
	gid, _ := incidentGroup(t, s, ids[1])
	cs := chainsOf(t, s, ids[1])
	require.Len(t, cs, 2)
	require.Equal(t, ids[1], cs[0].IncidentID)
	require.Equal(t, "group", cs[0].PauseReason)
	require.Empty(t, cs[0].Sends)
	require.Equal(t, gid, cs[1].GroupID)
	require.Zero(t, cs[1].IncidentID)
	require.Len(t, cs[1].Sends, 1)
	require.Equal(t, []string{"slack", "pager-a"}, cs[1].Sends[0].Channels)

	none := openFor(t, s, "lonely", et0, check.StatusDown, []string{"slack"})
	got := chainsOf(t, s, none.ID)
	require.NotNil(t, got)
	require.Empty(t, got)

	counts, err := s.ActiveEscalationCounts(context.Background())
	require.NoError(t, err)
	require.Equal(t, map[string]int{"crit": 13}, counts)
}

func TestEscalationFlapStableStillOpenReachesChainChannels(t *testing.T) {
	s := newStore(t)
	w := newSweeper(t, s, escPlan())
	inc := openFor(t, s, "site", et0, check.StatusDown, []string{"slack"}, "crit")
	require.Equal(t, 1, w.sweep(et0), "step 1 pages pager-a")

	ev := openEv("site", et0.Add(time.Minute), check.StatusDown, "slack")
	ev.Action = eval.Action{Kind: eval.ActNone}
	applyNone(t, s, flapStart(ev))
	applyNone(t, s, flapEnd("site", et0.Add(30*time.Minute), check.StatusDown))

	var stable []string
	for _, r := range ownedRows(t, s) {
		if r.Event == string(alert.EventStable) && r.IncidentID == inc.ID {
			stable = append(stable, r.Channel)
		}
	}
	require.ElementsMatch(t, []string{"slack", "pager-a"}, stable,
		"the still-open incident's STABLE reaches the channel its escalation paged")
}

func TestEscalationResolveCountsClaimedCancelledRow(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)
	w := newSweeper(t, s, escPlan())
	inc := openFor(t, s, "api", et0, check.StatusDown, []string{"slack"}, "crit")
	require.Equal(t, 1, w.sweep(et0))
	// The dispatcher claims step 1 (pager-a) and is mid-send.
	items, err := s.ClaimOutbox(ctx, et0, 10, nil)
	require.NoError(t, err)
	var claimed bool
	for _, it := range items {
		claimed = claimed || it.Channel == "pager-a"
	}
	require.True(t, claimed)
	// Step 2 (pager-b) is queued but not claimed.
	require.Equal(t, 1, w.sweep(et0.Add(15*time.Minute)))

	apply(t, s, store.Evaluation{Subject: subject("api"), At: et0.Add(16 * time.Minute),
		Action: eval.Action{Kind: eval.ActResolve}})

	var resolved []string
	for _, r := range ownedRows(t, s) {
		if r.IncidentID != inc.ID {
			continue
		}
		switch {
		case r.Event == string(alert.EventResolved):
			resolved = append(resolved, r.Channel)
		case r.Event == "escalation":
			require.Equal(t, "cancelled", r.Status)
		}
	}
	require.ElementsMatch(t, []string{"slack", "pager-a"}, resolved,
		"a claimed step may have been sent, so its channel hears the resolve; an unclaimed one did not")

	var pagerA, pagerB string
	require.NoError(t, s.Pool().QueryRow(ctx, `SELECT last_error FROM outbox WHERE event = 'escalation' AND channel = 'pager-a'`).Scan(&pagerA))
	require.NoError(t, s.Pool().QueryRow(ctx, `SELECT last_error FROM outbox WHERE event = 'escalation' AND channel = 'pager-b'`).Scan(&pagerB))
	require.Equal(t, "resolved; may have been sent", pagerA)
	require.Equal(t, "resolved", pagerB)
}

// A member that joins a storm after the sweep's unlocked read is not locked
// by the sweep, so the storm is skipped for that sweep (writing the member's
// escalation event could deadlock with its ack or resolve) and escalated on
// the next one, with the new member, once.
func TestEscalationStormSkipsMemberJoinedBeforeLock(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)
	w := newSweeper(t, s, escPlan())
	_, ids := burst(t, w, 12, 2*time.Second, check.StatusDown, "crit")
	gid, _ := incidentGroup(t, s, ids[0])
	require.NotZero(t, gid)
	_, err := s.SyncChecks(ctx, []store.CheckRow{row("web-12")}, et0)
	require.NoError(t, err)

	var late *store.Incident
	restore := store.SetEscalationBeforeLock(func() {
		late = apply(t, s, taggedOpen("web-12", et0.Add(47*time.Second), check.StatusDown, "crit"))
	})
	n := w.sweep(et0.Add(48 * time.Second))
	restore()
	require.Equal(t, 0, n, "the storm is skipped while it has an unlocked member")
	lateGroup, _ := incidentGroup(t, s, late.ID)
	require.Equal(t, gid, lateGroup)
	require.Empty(t, escRows(t, s))

	require.Equal(t, 1, w.sweep(et0.Add(58*time.Second)))
	rows := escRows(t, s)
	require.Len(t, rows, 1)
	require.Equal(t, gid, rows[0].GroupID)
	require.Equal(t, []string{"step 1 of crit: slack, pager-a"}, escalationMessages(t, s, late.ID))
}
