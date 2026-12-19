package store_test

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"uptight.io/uptight/internal/alert"
	"uptight.io/uptight/internal/check"
	"uptight.io/uptight/internal/eval"
	"uptight.io/uptight/internal/noise"
	"uptight.io/uptight/internal/store"
)

func TestQuietResolveBatchPerChannelAndDeliveries(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)
	syncRows(t, s, row("a"), row("b"), row("held"), row("silenced"))

	incA := apply(t, s, openEv("a", t0, check.StatusDown, "slack", "pager"))
	incB := apply(t, s, openEv("b", t0, check.StatusWarning, "slack"))
	apply(t, s, muted(openEv("held", t0, check.StatusDown, "slack")))
	apply(t, s, openEv("silenced", t0, check.StatusDown, "slack"))

	// Clear initial opened notifications on pager so only slack still has a pending opened row.
	items, err := s.ClaimOutbox(ctx, t0, 10, nil)
	require.NoError(t, err)
	for _, it := range items {
		if it.Channel == "pager" {
			require.NoError(t, s.MarkSent(ctx, it.ID, it.ClaimEpoch, t0))
		} else {
			require.NoError(t, s.ReleaseClaim(ctx, it.ID, it.ClaimEpoch, t0))
		}
	}

	at := t0.Add(2 * time.Minute)
	batch := store.NewQuietResolveBatch(alert.QuietCauseConfig, "", at, "https://uptight.example/incidents")
	for _, tc := range []struct {
		name, reason string
		live         alert.Route
		hasRoute     bool
	}{
		{"a", "check removed from config", alert.Route{Channels: []string{"slack", "pager"}}, true},
		{"b", "check removed from config", alert.Route{Channels: []string{"slack"}}, true},
		{"held", "check removed from config", alert.Route{Channels: []string{"slack"}}, true},
		{"silenced", "check removed from config", alert.Route{}, true},
	} {
		_, err := s.ApplyEvaluation(ctx, store.Evaluation{
			Subject:       subject(tc.name),
			State:         eval.State{},
			Action:        eval.Action{Kind: eval.ActResolve},
			At:            at,
			ResolveReason: tc.reason,
			Route:         tc.live,
			HasRoute:      tc.hasRoute,
			GroupLink:     "https://uptight.example/incidents",
			Quiet:         batch,
		})
		require.NoError(t, err)
	}
	require.NoError(t, s.FlushQuietResolves(ctx, batch, nil))
	// Second flush is a no-op.
	require.NoError(t, s.FlushQuietResolves(ctx, batch, nil))

	var slackResolved, pagerResolved []alert.Notification
	for _, r := range outboxRows(t, s) {
		if r.Event != string(alert.EventResolved) {
			continue
		}
		switch r.Channel {
		case "slack":
			slackResolved = append(slackResolved, r.Payload)
		case "pager":
			pagerResolved = append(pagerResolved, r.Payload)
		}
	}
	// pager had only 1 incident ("a") -> normal individual EventResolved.
	require.Len(t, pagerResolved, 1)
	require.Nil(t, pagerResolved[0].QuietResolve)
	require.Equal(t, "a", pagerResolved[0].Check)
	require.Equal(t, incA.ID, pagerResolved[0].IncidentID)

	// slack had 2 non-held, non-silenced incidents ("a" and "b") -> 1 quiet summary.
	require.Len(t, slackResolved, 1)
	qr := slackResolved[0].QuietResolve
	require.NotNil(t, qr)
	require.Equal(t, alert.QuietCauseConfig, qr.Cause)
	require.Equal(t, 2, qr.Count)
	require.Equal(t, "check removed from config", qr.Reason)
	require.Equal(t, "https://uptight.example/incidents", slackResolved[0].Link)
	require.Len(t, qr.Items, 2)
	require.Equal(t, []string{"a", "b"}, []string{qr.Items[0].Check, qr.Items[1].Check})

	// ClaimOutbox waits for pending opened rows on slack before claiming the quiet resolve!
	claimed1, err := s.ClaimOutbox(ctx, at, 10, nil)
	require.NoError(t, err)
	for _, it := range claimed1 {
		if it.Channel == "slack" {
			require.Equal(t, alert.EventOpened, it.Notification.Event, "opened must arrive before quiet_resolve")
		}
		require.NoError(t, s.MarkSent(ctx, it.ID, it.ClaimEpoch, at))
	}
	claimed2, err := s.ClaimOutbox(ctx, at, 10, nil)
	require.NoError(t, err)
	require.Len(t, claimed2, 1)
	require.Equal(t, "slack", claimed2[0].Channel)
	require.NotNil(t, claimed2[0].Notification.QuietResolve)
	require.NoError(t, s.MarkSent(ctx, claimed2[0].ID, claimed2[0].ClaimEpoch, at))

	// IncidentDeliveries on both a and b show the quiet summary delivery on slack.
	delsA, err := s.IncidentDeliveries(ctx, incA.ID)
	require.NoError(t, err)
	var aChans []string
	for _, d := range delsA {
		if d.Event == string(alert.EventResolved) {
			aChans = append(aChans, d.Channel)
			require.Equal(t, "sent", d.Status)
		}
	}
	require.ElementsMatch(t, []string{"pager", "slack"}, aChans)

	delsB, err := s.IncidentDeliveries(ctx, incB.ID)
	require.NoError(t, err)
	var bResolved int
	for _, d := range delsB {
		if d.Event == string(alert.EventResolved) && d.Channel == "slack" {
			bResolved++
		}
	}
	require.Equal(t, 1, bResolved)
}

func TestQuietResolveGroupsFlappingStormAndService(t *testing.T) {
	ctx := context.Background()

	t.Run("multiple flapping checks fold into one quiet summary", func(t *testing.T) {
		s := newStore(t)
		syncRows(t, s, row("f1"), row("f2"))
		for _, n := range []string{"f1", "f2"} {
			apply(t, s, openEv(n, t0, check.StatusDown, "slack"))
			ev := openEv(n, t0.Add(time.Minute), check.StatusDown, "slack")
			ev.Action = eval.Action{Kind: eval.ActNone}
			ev.Flap = eval.FlapStart
			ev.State.FlappingSince = ev.At
			applyNone(t, s, ev)
		}
		at := t0.Add(5 * time.Minute)
		batch := store.NewQuietResolveBatch(alert.QuietCauseRetire, "web1", at, "")
		for _, n := range []string{"f1", "f2"} {
			_, err := s.ApplyEvaluation(ctx, store.Evaluation{
				Subject: subject(n), State: eval.State{}, Action: eval.Action{Kind: eval.ActResolve},
				At: at, ResolveReason: "agent retired", Flap: eval.FlapEnd, Quiet: batch,
			})
			require.NoError(t, err)
		}
		require.NoError(t, s.FlushQuietResolves(ctx, batch, nil))

		var res []alert.Notification
		for _, r := range outboxRows(t, s) {
			if r.Event == string(alert.EventResolved) {
				res = append(res, r.Payload)
			}
			require.NotEqual(t, string(alert.EventStable), r.Event, "folded into quiet resolve")
		}
		require.Len(t, res, 1)
		require.NotNil(t, res[0].QuietResolve)
		require.Equal(t, alert.QuietCauseRetire, res[0].QuietResolve.Cause)
		require.Equal(t, "web1", res[0].QuietResolve.Target)
		require.Equal(t, 2, res[0].QuietResolve.Count)
	})

	t.Run("service groups and storm fold cleanly when two or more resolve", func(t *testing.T) {
		s := newStore(t)
		syncServiceChecks(t, s, "s1a", "s1b", "s2a")
		svc1 := &store.ServiceGroupSpec{Name: "svc1", Display: "Svc1", Total: 2}
		svc2 := &store.ServiceGroupSpec{Name: "svc2", Display: "Svc2", Total: 1}
		apply(t, s, svcOpenEv("s1a", t0, check.StatusDown, svc1, "slack"))
		apply(t, s, svcOpenEv("s1b", t0.Add(time.Second), check.StatusDown, svc1, "slack"))
		apply(t, s, svcOpenEv("s2a", t0.Add(2*time.Second), check.StatusDown, svc2, "slack"))
		require.NotEmpty(t, markOutboxSent(t, s, t0.Add(3*time.Second)))

		at := t0.Add(time.Minute)
		batch := store.NewQuietResolveBatch(alert.QuietCauseConfig, "", at, "")
		for _, tc := range []struct {
			name string
			svc  *store.ServiceGroupSpec
		}{
			{"s1a", svc1},
			{"s1b", svc1},
			{"s2a", svc2},
		} {
			_, err := s.ApplyEvaluation(ctx, store.Evaluation{
				Subject: subject(tc.name), State: eval.State{}, Action: eval.Action{Kind: eval.ActResolve},
				At: at, ResolveReason: "check removed from config", ServiceGroup: tc.svc, Quiet: batch,
			})
			require.NoError(t, err)
		}
		require.NoError(t, s.FlushQuietResolves(ctx, batch, nil))

		var res []alert.Notification
		for _, r := range outboxRows(t, s) {
			if r.Event == string(alert.EventResolved) {
				res = append(res, r.Payload)
			}
		}
		require.Len(t, res, 1)
		require.NotNil(t, res[0].QuietResolve)
		require.Equal(t, 3, res[0].QuietResolve.Count)
		require.Equal(t, []string{"s1a", "s1b", "s2a"}, []string{
			res[0].QuietResolve.Items[0].Check,
			res[0].QuietResolve.Items[1].Check,
			res[0].QuietResolve.Items[2].Check,
		})
	})

	t.Run("storm alone emits normal storm resolved", func(t *testing.T) {
		s := newStore(t)
		var names []string
		for i := range noise.StormThreshold {
			names = append(names, fmt.Sprintf("st-%02d", i))
		}
		syncServiceChecks(t, s, names...)
		for i, n := range names {
			ev := openEv(n, t0.Add(time.Duration(i)*time.Second), check.StatusDown, "slack")
			ev.Subject.Tags = map[string]string{"dc": "east"}
			apply(t, s, ev)
		}
		at := t0.Add(2 * time.Minute)
		batch := store.NewQuietResolveBatch(alert.QuietCauseIgnore, "/tmp", at, "")
		for _, n := range names {
			_, err := s.ApplyEvaluation(ctx, store.Evaluation{
				Subject: subject(n), State: eval.State{}, Action: eval.Action{Kind: eval.ActResolve},
				At: at, ResolveReason: "check removed from assignment", Quiet: batch,
			})
			require.NoError(t, err)
		}
		require.NoError(t, s.FlushQuietResolves(ctx, batch, nil))

		var groupRes int
		for _, r := range outboxRows(t, s) {
			if r.Event == string(alert.EventResolved) && r.Payload.Group != nil && r.Payload.Group.Kind == "storm" {
				groupRes++
				require.Nil(t, r.Payload.QuietResolve)
			}
		}
		require.Equal(t, 1, groupRes)
	})
}

func TestQuietResolveRespectsFence(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)
	syncRows(t, s, row("a"), row("b"))
	apply(t, s, openEv("a", t0, check.StatusDown, "slack"))
	apply(t, s, openEv("b", t0, check.StatusDown, "slack"))

	fence := lead(t, s, "a/1")
	batch := store.NewQuietResolveBatch(alert.QuietCauseConfig, "", t0.Add(time.Minute), "")
	for _, n := range []string{"a", "b"} {
		_, err := s.ApplyEvaluation(ctx, store.Evaluation{
			Subject:       subject(n),
			State:         eval.State{},
			Action:        eval.Action{Kind: eval.ActResolve},
			At:            t0.Add(time.Minute),
			ResolveReason: "check removed from config",
			Fence:         &fence,
			Quiet:         batch,
		})
		require.NoError(t, err)
	}
	require.NoError(t, s.ReleaseLease(ctx, fence.Holder, fence.Epoch))
	_ = lead(t, s, "b/1")
	require.ErrorIs(t, s.FlushQuietResolves(ctx, batch, &fence), store.ErrNotLeader)
}
