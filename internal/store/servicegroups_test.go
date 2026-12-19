package store_test

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"uptight.io/uptight/internal/alert"
	"uptight.io/uptight/internal/check"
	"uptight.io/uptight/internal/config"
	"uptight.io/uptight/internal/eval"
	"uptight.io/uptight/internal/noise"
	"uptight.io/uptight/internal/store"
)

func syncServiceChecks(t *testing.T, s *store.Store, names ...string) {
	t.Helper()
	var rows []store.CheckRow
	for _, n := range names {
		rows = append(rows, store.CheckRow{Name: n, Type: "http", Env: "prod", Severity: "critical", Owner: "git", Spec: []byte("{}")})
	}
	_, err := s.SyncChecks(context.Background(), rows, t0)
	require.NoError(t, err)
}

func svcOpenEv(name string, at time.Time, lvl check.Status, svc *store.ServiceGroupSpec, channels ...string) store.Evaluation {
	ev := openEv(name, at, lvl, channels...)
	ev.ServiceGroup = svc
	return ev
}

func markOutboxSent(t *testing.T, s *store.Store, at time.Time) []alert.Notification {
	t.Helper()
	ctx := context.Background()
	items, err := s.ClaimOutbox(ctx, at, 100, nil)
	require.NoError(t, err)
	out := make([]alert.Notification, 0, len(items))
	for _, it := range items {
		require.NoError(t, s.MarkSent(ctx, it.ID, it.ClaimEpoch, at))
		out = append(out, it.Notification)
	}
	return out
}

func TestServiceGroupLifecycleCoalesceUpdateAndResolve(t *testing.T) {
	s := newStore(t)
	syncServiceChecks(t, s, "dsa-a", "dsa-b", "dsa-c")
	svc := &store.ServiceGroupSpec{Name: "dsa", Display: "DSA", Total: 3}

	// Simultaneous opens before Dispatcher claims coalesce into one grouped alert: 3 of 3 DOWN.
	incA := apply(t, s, svcOpenEv("dsa-a", t0, check.StatusDown, svc, "slack"))
	incB := apply(t, s, svcOpenEv("dsa-b", t0.Add(time.Second), check.StatusDown, svc, "slack"))
	incC := apply(t, s, svcOpenEv("dsa-c", t0.Add(2*time.Second), check.StatusDown, svc, "slack"))
	require.Positive(t, incA.GroupID)
	require.Equal(t, incA.GroupID, incB.GroupID)
	require.Equal(t, incA.GroupID, incC.GroupID)

	sent := markOutboxSent(t, s, t0.Add(3*time.Second))
	require.Len(t, sent, 1)
	require.Equal(t, alert.EventGrouped, sent[0].Event)
	require.Equal(t, "DSA DOWN: 3 of 3 checks failing", alert.Title(sent[0]))
	require.Equal(t, "down", sent[0].Group.Status)
	require.Equal(t, 3, sent[0].Group.Count)
	require.Equal(t, 3, sent[0].Group.Total)

	// One check recovers while 2 remain failing -> update: DSA DEGRADED: 2 of 3 checks failing.
	apply(t, s, store.Evaluation{
		Subject:      subject("dsa-b"),
		State:        eval.State{Status: check.StatusUp, Since: t0.Add(time.Minute), LastResultAt: t0.Add(time.Minute)},
		Action:       eval.Action{Kind: eval.ActResolve},
		At:           t0.Add(time.Minute),
		ServiceGroup: svc,
	})
	sent = markOutboxSent(t, s, t0.Add(time.Minute))
	require.Len(t, sent, 1)
	require.Equal(t, alert.EventUpdated, sent[0].Event)
	require.Equal(t, "DSA DEGRADED: 2 of 3 checks failing", alert.Title(sent[0]))
	require.Equal(t, "degraded", sent[0].Group.Status)
	require.Equal(t, 2, sent[0].Group.Count)
	require.Len(t, sent[0].Group.Members, 2)

	// dsa-b fails again while another recovers? First coalesce dsa-a recover + dsa-b fail, or test re-fail.
	apply(t, s, svcOpenEv("dsa-b", t0.Add(2*time.Minute), check.StatusDown, svc, "slack"))
	sent = markOutboxSent(t, s, t0.Add(2*time.Minute))
	require.Len(t, sent, 1)
	require.Equal(t, alert.EventUpdated, sent[0].Event)
	require.Equal(t, "DSA DOWN: 3 of 3 checks failing", alert.Title(sent[0]))

	// Resolve remaining members (two in one batch: dsa-a leaves 2 open -> update queued; dsa-b & dsa-c close -> update cancelled, one RESOLVED sent).
	apply(t, s, store.Evaluation{
		Subject:      subject("dsa-a"),
		State:        eval.State{Status: check.StatusUp, Since: t0.Add(5 * time.Minute), LastResultAt: t0.Add(5 * time.Minute)},
		Action:       eval.Action{Kind: eval.ActResolve},
		At:           t0.Add(5 * time.Minute),
		ServiceGroup: svc,
	})
	apply(t, s, store.Evaluation{
		Subject:      subject("dsa-b"),
		State:        eval.State{Status: check.StatusUp, Since: t0.Add(5*time.Minute + time.Second), LastResultAt: t0.Add(5*time.Minute + time.Second)},
		Action:       eval.Action{Kind: eval.ActResolve},
		At:           t0.Add(5*time.Minute + time.Second),
		ServiceGroup: svc,
	})
	apply(t, s, store.Evaluation{
		Subject:      subject("dsa-c"),
		State:        eval.State{Status: check.StatusUp, Since: t0.Add(10 * time.Minute), LastResultAt: t0.Add(10 * time.Minute)},
		Action:       eval.Action{Kind: eval.ActResolve},
		At:           t0.Add(10 * time.Minute),
		ServiceGroup: svc,
	})
	sent = markOutboxSent(t, s, t0.Add(10*time.Minute))
	require.Len(t, sent, 1)
	require.Equal(t, alert.EventResolved, sent[0].Event)
	require.Equal(t, "RESOLVED after 10m: DSA (3 checks)", alert.Title(sent[0]))
	require.Equal(t, check.StatusUp, sent[0].Level)

	// Reopening later creates a fresh group and new EventGrouped.
	incNext := apply(t, s, svcOpenEv("dsa-a", t0.Add(15*time.Minute), check.StatusWarning, svc, "slack"))
	require.NotEqual(t, incA.GroupID, incNext.GroupID)
	sent = markOutboxSent(t, s, t0.Add(15*time.Minute))
	require.Len(t, sent, 1)
	require.Equal(t, alert.EventGrouped, sent[0].Event)
	require.Equal(t, "DSA DEGRADED: 1 of 3 checks failing", alert.Title(sent[0]))
}

func TestServiceGroupMinUpCriticalMembersAndEscalation(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)
	syncServiceChecks(t, s, "db", "api", "web")
	svc := &store.ServiceGroupSpec{Name: "core", Display: "Core", Total: 3, MinUp: 2, CriticalMembers: []string{"db"}}

	// api starts warning -> DEGRADED (up=2 >= MinUp=2, critical db is up).
	incAPI := apply(t, s, svcOpenEv("api", t0, check.StatusWarning, svc, "slack"))
	sent := markOutboxSent(t, s, t0)
	require.Len(t, sent, 1)
	require.Equal(t, "Core DEGRADED: 1 of 3 checks failing", alert.Title(sent[0]))

	// api escalates warning -> down: still up=2 >= 2 -> DEGRADED, but updated with Level=down!
	apply(t, s, store.Evaluation{
		Subject:      subject("api"),
		State:        eval.State{Status: check.StatusDown, Candidate: check.StatusDown, Since: t0.Add(time.Minute), LastResultAt: t0.Add(time.Minute)},
		Action:       eval.Action{Kind: eval.ActEscalate, Level: check.StatusDown},
		At:           t0.Add(time.Minute),
		Message:      "500",
		ServiceGroup: svc,
	})
	sent = markOutboxSent(t, s, t0.Add(time.Minute))
	require.Len(t, sent, 1)
	require.Equal(t, alert.EventUpdated, sent[0].Event)
	require.Equal(t, "Core DEGRADED: 1 of 3 checks failing", alert.Title(sent[0]))
	require.Equal(t, check.StatusDown, sent[0].Level)

	// Critical member db fails at warning -> still degraded, then escalates to down -> Core DOWN!
	apply(t, s, svcOpenEv("db", t0.Add(2*time.Minute), check.StatusWarning, svc, "slack"))
	sent = markOutboxSent(t, s, t0.Add(2*time.Minute))
	require.Len(t, sent, 1)
	require.Equal(t, "Core DOWN: 2 of 3 checks failing", alert.Title(sent[0]), "MinUp 2 breached (only 1 of 3 up)")

	// db recovers while api stays down -> back to 1 of 3 (up=2 >= 2, no critical down) -> DEGRADED.
	apply(t, s, store.Evaluation{
		Subject:      subject("db"),
		State:        eval.State{Status: check.StatusUp, Since: t0.Add(3 * time.Minute), LastResultAt: t0.Add(3 * time.Minute)},
		Action:       eval.Action{Kind: eval.ActResolve},
		At:           t0.Add(3 * time.Minute),
		ServiceGroup: svc,
	})
	sent = markOutboxSent(t, s, t0.Add(3*time.Minute))
	require.Len(t, sent, 1)
	require.Equal(t, "Core DEGRADED: 1 of 3 checks failing", alert.Title(sent[0]))

	// Group escalation fires immediately without 30s storm settle and stops when a member is acked.
	evWeb := svcOpenEv("web", t0.Add(4*time.Minute), check.StatusDown, svc, "slack")
	evWeb.Route.Escalations = []string{"oncall"}
	evWeb.HasRoute = true
	apply(t, s, evWeb)
	sent = markOutboxSent(t, s, t0.Add(4*time.Minute))
	require.Len(t, sent, 1)

	plan := store.EscalationPlan{
		Escalations: map[string]config.Escalation{
			"oncall": {
				Name:   "oncall",
				Levels: config.StringList{"down"},
				Steps: []config.EscalationStep{
					{After: config.Duration{}, Notify: config.StringList{"pager"}},
					{After: config.Duration{Duration: 15 * time.Minute}, Notify: config.StringList{"email"}},
				},
			},
		},
		Channels: map[string]bool{"slack": true, "pager": true, "email": true},
	}
	nEsc, err := s.EnqueueEscalations(ctx, t0.Add(4*time.Minute), plan, nil, nil)
	require.NoError(t, err)
	require.Equal(t, 1, nEsc)
	escSent := markOutboxSent(t, s, t0.Add(4*time.Minute))
	require.Len(t, escSent, 1)
	require.Equal(t, alert.EventEscalation, escSent[0].Event)
	require.Equal(t, "ESCALATION (step 1, not acknowledged after 0s): Core DOWN: 2 of 3 checks failing", alert.Title(escSent[0]))

	// Acking any member stops the group escalation chain (step 2 never fires).
	_, acked, err := s.AckIncident(ctx, incAPI.ID, "alice", t0.Add(5*time.Minute))
	require.NoError(t, err)
	require.True(t, acked)
	chains, err := s.IncidentEscalations(ctx, incAPI.ID)
	require.NoError(t, err)
	require.Len(t, chains, 1)
	require.Equal(t, incAPI.GroupID, chains[0].GroupID)
	require.NotNil(t, chains[0].DoneAt)
	require.Equal(t, "acked", chains[0].StopReason)
	require.Equal(t, "alice", chains[0].StoppedBy)
}

func TestServiceGroupPreemptsStormAndCoalescesMuteRelease(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)
	var names []string
	for i := range noise.StormThreshold {
		names = append(names, fmt.Sprintf("svc-%02d", i))
	}
	syncServiceChecks(t, s, names...)
	svc := &store.ServiceGroupSpec{Name: "big", Display: "Big Svc", Total: len(names)}

	for i, n := range names {
		ev := svcOpenEv(n, t0.Add(time.Duration(i)*time.Second), check.StatusDown, svc, "slack")
		ev.Muted = true // first held by mute
		apply(t, s, ev)
	}
	require.Empty(t, markOutboxSent(t, s, t0.Add(time.Minute)), "muted members must stay quiet")

	// Mute ends -> release sweep releases every held incident into one service group (not storm!).
	open, err := s.OpenIncidents(ctx)
	require.NoError(t, err)
	for _, n := range names {
		ok, err := s.ReleaseIncidentServiceRouted(ctx, open[n].ID, t0.Add(2*time.Minute), "", "", nil, svc, nil)
		require.NoError(t, err)
		require.True(t, ok)
	}
	sent := markOutboxSent(t, s, t0.Add(2*time.Minute))
	require.Len(t, sent, 1)
	require.Equal(t, "service", sent[0].Group.Kind)
	require.Equal(t, fmt.Sprintf("Big Svc DOWN: %d of %d checks failing", len(names), len(names)), alert.Title(sent[0]))

	var stormCount int
	require.NoError(t, s.Pool().QueryRow(ctx, `SELECT count(*) FROM alert_groups WHERE kind = 'storm'`).Scan(&stormCount))
	require.Zero(t, stormCount)

	// Silenced check joins empty-channel group with 0 notifications sent, then resolves quietly.
	syncServiceChecks(t, s, "quiet-1")
	quietSvc := &store.ServiceGroupSpec{Name: "silent", Display: "Silent", Total: 1}
	apply(t, s, svcOpenEv("quiet-1", t0.Add(3*time.Minute), check.StatusDown, quietSvc))
	require.Empty(t, markOutboxSent(t, s, t0.Add(3*time.Minute)))
	apply(t, s, store.Evaluation{
		Subject:      subject("quiet-1"),
		State:        eval.State{Status: check.StatusUp, Since: t0.Add(4 * time.Minute), LastResultAt: t0.Add(4 * time.Minute)},
		Action:       eval.Action{Kind: eval.ActResolve},
		At:           t0.Add(4 * time.Minute),
		ServiceGroup: quietSvc,
	})
	require.Empty(t, markOutboxSent(t, s, t0.Add(4*time.Minute)))
}

func TestServiceGroupSummaryAndQuickResolveSnapshot(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)
	syncServiceChecks(t, s, "s1", "s2")
	svc := &store.ServiceGroupSpec{Name: "web", Display: "Web", Total: 2}

	apply(t, s, svcOpenEv("s1", t0, check.StatusDown, svc, "slack"))
	apply(t, s, svcOpenEv("s2", t0.Add(time.Second), check.StatusDown, svc, "slack"))
	// Both resolve before Dispatcher claims EventGrouped -> stored snapshot preserved ahead of RESOLVED!
	apply(t, s, store.Evaluation{
		Subject:      subject("s1"),
		State:        eval.State{Status: check.StatusUp, Since: t0.Add(5 * time.Second), LastResultAt: t0.Add(5 * time.Second)},
		Action:       eval.Action{Kind: eval.ActResolve},
		At:           t0.Add(5 * time.Second),
		ServiceGroup: svc,
	})
	apply(t, s, store.Evaluation{
		Subject:      subject("s2"),
		State:        eval.State{Status: check.StatusUp, Since: t0.Add(10 * time.Second), LastResultAt: t0.Add(10 * time.Second)},
		Action:       eval.Action{Kind: eval.ActResolve},
		At:           t0.Add(10 * time.Second),
		ServiceGroup: svc,
	})

	sent1 := markOutboxSent(t, s, t0.Add(10*time.Second))
	require.Len(t, sent1, 1)
	require.Equal(t, alert.EventGrouped, sent1[0].Event)
	require.Equal(t, "Web DEGRADED: 1 of 2 checks failing", alert.Title(sent1[0]), "snapshot before final close preserves last non-zero state")
	sent2 := markOutboxSent(t, s, t0.Add(10*time.Second))
	require.Len(t, sent2, 1)
	require.Equal(t, alert.EventResolved, sent2[0].Event)
	require.Equal(t, "RESOLVED after 10s: Web (2 checks)", alert.Title(sent2[0]))

	// ListIncidents includes GroupService and GroupDisplay.
	sums, err := s.ListIncidents(ctx, store.IncidentFilter{Check: "s1"})
	require.NoError(t, err)
	require.Len(t, sums, 1)
	require.Equal(t, "service", sums[0].GroupKind)
	require.Equal(t, "web", sums[0].GroupService)
	require.Equal(t, "Web", sums[0].GroupDisplay)
}

func TestServiceGroupRetainsNotifiedChannelsOnRecoveryAndDeescalation(t *testing.T) {
	ctx := context.Background()

	t.Run("distinct member channels stay notified on recovery", func(t *testing.T) {
		s := newStore(t)
		syncServiceChecks(t, s, "db", "api")
		svc := &store.ServiceGroupSpec{Name: "dsa", Display: "DSA", Total: 2}

		apply(t, s, svcOpenEv("db", t0, check.StatusDown, svc, "pager", "slack"))
		apply(t, s, svcOpenEv("api", t0.Add(time.Second), check.StatusDown, svc, "slack"))
		require.Len(t, markOutboxSent(t, s, t0.Add(2*time.Second)), 2)

		// db ([pager, slack]) recovers while api ([slack]) remains open -> pager keeps getting updates and resolved.
		apply(t, s, store.Evaluation{
			Subject:      subject("db"),
			State:        eval.State{Status: check.StatusUp, Since: t0.Add(time.Minute), LastResultAt: t0.Add(time.Minute)},
			Action:       eval.Action{Kind: eval.ActResolve},
			At:           t0.Add(time.Minute),
			ServiceGroup: svc,
		})
		require.Len(t, markOutboxSent(t, s, t0.Add(time.Minute)), 2)

		apply(t, s, store.Evaluation{
			Subject:      subject("api"),
			State:        eval.State{Status: check.StatusUp, Since: t0.Add(2 * time.Minute), LastResultAt: t0.Add(2 * time.Minute)},
			Action:       eval.Action{Kind: eval.ActResolve},
			At:           t0.Add(2 * time.Minute),
			ServiceGroup: svc,
		})
		require.Len(t, markOutboxSent(t, s, t0.Add(2*time.Minute)), 2)

		var pagerEvents, slackEvents []string
		for _, r := range outboxRows(t, s) {
			switch r.Channel {
			case "pager":
				pagerEvents = append(pagerEvents, r.Event)
			case "slack":
				slackEvents = append(slackEvents, r.Event)
			}
		}
		require.Equal(t, []string{"grouped", "updated", "resolved"}, pagerEvents)
		require.Equal(t, []string{"grouped", "updated", "resolved"}, slackEvents)
	})

	t.Run("silenced remaining member does not drop notified channel", func(t *testing.T) {
		s := newStore(t)
		syncServiceChecks(t, s, "api", "silent")
		svc := &store.ServiceGroupSpec{Name: "mix", Display: "Mix", Total: 2}

		apply(t, s, svcOpenEv("api", t0, check.StatusDown, svc, "slack"))
		apply(t, s, svcOpenEv("silent", t0.Add(time.Second), check.StatusDown, svc))
		require.Len(t, markOutboxSent(t, s, t0.Add(2*time.Second)), 1)

		// api recovers while silent ([]) stays open -> slack still gets updated and then resolved.
		apply(t, s, store.Evaluation{
			Subject:      subject("api"),
			State:        eval.State{Status: check.StatusUp, Since: t0.Add(time.Minute), LastResultAt: t0.Add(time.Minute)},
			Action:       eval.Action{Kind: eval.ActResolve},
			At:           t0.Add(time.Minute),
			ServiceGroup: svc,
		})
		require.Len(t, markOutboxSent(t, s, t0.Add(time.Minute)), 1)

		apply(t, s, store.Evaluation{
			Subject:      subject("silent"),
			State:        eval.State{Status: check.StatusUp, Since: t0.Add(2 * time.Minute), LastResultAt: t0.Add(2 * time.Minute)},
			Action:       eval.Action{Kind: eval.ActResolve},
			At:           t0.Add(2 * time.Minute),
			ServiceGroup: svc,
		})
		require.Len(t, markOutboxSent(t, s, t0.Add(2*time.Minute)), 1)

		var slackEvents []string
		for _, r := range outboxRows(t, s) {
			if r.Channel == "slack" {
				slackEvents = append(slackEvents, r.Event)
			}
		}
		require.Equal(t, []string{"grouped", "updated", "resolved"}, slackEvents)
	})

	t.Run("deescalation retains down-only channel and SyncIncidentRoutes still resets", func(t *testing.T) {
		s := newStore(t)
		syncServiceChecks(t, s, "db", "api")
		svc := &store.ServiceGroupSpec{Name: "web", Display: "Web", Total: 2}

		apply(t, s, svcOpenEv("db", t0, check.StatusDown, svc, "pager", "slack"))
		incAPI := apply(t, s, svcOpenEv("api", t0.Add(time.Second), check.StatusWarning, svc, "slack"))
		require.Len(t, markOutboxSent(t, s, t0.Add(2*time.Second)), 2)

		// db de-escalates to warning where HasRoute drops pager; pager still gets updated.
		de := deEv("db", t0.Add(time.Minute), check.StatusWarning, "slack")
		de.HasRoute = true
		de.ServiceGroup = svc
		apply(t, s, de)
		require.Len(t, markOutboxSent(t, s, t0.Add(time.Minute)), 2)

		// Config reload via SyncIncidentRoutes resets group channels to live open routes.
		require.NoError(t, s.SyncIncidentRoutes(ctx, []store.IncidentRouteUpdate{
			{ID: incAPI.ID, Level: check.StatusWarning, Channels: []string{"slack"}},
		}, nil, t0.Add(2*time.Minute), nil))
		var chans []string
		require.NoError(t, s.Pool().QueryRow(ctx, `SELECT channels FROM alert_groups WHERE id = $1`, incAPI.GroupID).Scan(&chans))
		require.Equal(t, []string{"slack"}, chans)
	})
}
