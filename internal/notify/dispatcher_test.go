package notify_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/brandonmc21/uptight/internal/alert"
	"github.com/brandonmc21/uptight/internal/check"
	"github.com/brandonmc21/uptight/internal/eval"
	"github.com/brandonmc21/uptight/internal/notify"
	"github.com/brandonmc21/uptight/internal/secrets"
	"github.com/brandonmc21/uptight/internal/store"
	"github.com/brandonmc21/uptight/internal/testutil"
)

type fakeSender struct {
	mu    sync.Mutex
	calls int
	errs  []error // returned in order; nil once exhausted
}

func (f *fakeSender) Send(_ context.Context, _ alert.Notification) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	if f.calls <= len(f.errs) {
		return f.errs[f.calls-1]
	}
	return nil
}

func (f *fakeSender) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.calls
}

func newStore(t *testing.T) *store.Store {
	t.Helper()
	s, err := store.Open(context.Background(), testutil.NewDB(t))
	require.NoError(t, err)
	t.Cleanup(s.Close)
	require.NoError(t, s.Migrate(context.Background()))
	return s
}

// openIncident syncs a check "api" and opens an incident notifying chans.
func openIncident(t *testing.T, s *store.Store, at time.Time, chans ...string) {
	t.Helper()
	ctx := context.Background()
	_, err := s.SyncChecks(ctx, []store.CheckRow{{Name: "api", Type: "http", Env: "prod", Severity: "critical", Spec: json.RawMessage(`{"url":"x"}`)}}, at)
	require.NoError(t, err)
	_, err = s.ApplyEvaluation(ctx, store.Evaluation{
		Subject: alert.Subject{Check: "api", Type: "http", Env: "prod", Severity: "critical"},
		At:      at, Message: "open msg",
		State:  eval.State{Status: check.StatusDown, Candidate: check.StatusDown, Since: at, LastResultAt: at},
		Action: eval.Action{Kind: eval.ActOpen, Level: check.StatusDown},
		Route:  alert.Route{Channels: chans, RemindEvery: 30 * time.Minute},
	})
	require.NoError(t, err)
}

type outboxState struct {
	Channel, Status, Err string
	Attempts             int
	Next                 time.Time
}

func outbox(t *testing.T, s *store.Store) []outboxState {
	t.Helper()
	rs, err := s.Pool().Query(context.Background(), `SELECT channel, status, attempts, COALESCE(last_error,''), next_attempt_at FROM outbox ORDER BY id`)
	require.NoError(t, err)
	defer rs.Close()
	var out []outboxState
	for rs.Next() {
		var o outboxState
		require.NoError(t, rs.Scan(&o.Channel, &o.Status, &o.Attempts, &o.Err, &o.Next))
		out = append(out, o)
	}
	require.NoError(t, rs.Err())
	return out
}

func newDispatcher(s *store.Store, senders map[string]alert.Sender, now *time.Time) *notify.Dispatcher {
	return &notify.Dispatcher{
		Store:       s,
		Senders:     func() map[string]alert.Sender { return senders },
		Now:         func() time.Time { return *now },
		MaxAttempts: 6,
	}
}

func TestBackoff(t *testing.T) {
	require.Equal(t, 30*time.Second, notify.Backoff(1))
	require.Equal(t, time.Minute, notify.Backoff(2))
	require.Equal(t, 8*time.Minute, notify.Backoff(5))
	require.Equal(t, 10*time.Minute, notify.Backoff(6))
	require.Equal(t, 10*time.Minute, notify.Backoff(50))
}

func TestDispatcherRetriesOnlyFailedChannel(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)
	t0 := time.Now().UTC().Truncate(time.Second)
	openIncident(t, s, t0, "slack", "email")
	slack := &fakeSender{errs: []error{errors.New("slack 500")}}
	email := &fakeSender{}
	now := t0
	d := newDispatcher(s, map[string]alert.Sender{"slack": slack, "email": email}, &now)

	sent, failed, err := d.RunOnce(ctx)
	require.NoError(t, err)
	require.Equal(t, 1, sent)
	require.Equal(t, 0, failed)
	require.Equal(t, 1, email.count())
	require.Equal(t, 1, slack.count())
	for _, o := range outbox(t, s) {
		if o.Channel == "slack" {
			require.Equal(t, "pending", o.Status)
			require.Equal(t, 1, o.Attempts)
			require.True(t, t0.Add(30*time.Second).Equal(o.Next), "next=%s", o.Next)
		}
	}

	now = t0.Add(10 * time.Second)
	sent, _, err = d.RunOnce(ctx)
	require.NoError(t, err)
	require.Equal(t, 0, sent)

	now = t0.Add(31 * time.Second)
	sent, _, err = d.RunOnce(ctx)
	require.NoError(t, err)
	require.Equal(t, 1, sent)
	require.Equal(t, 1, email.count())
	require.Equal(t, 2, slack.count())

	now = t0.Add(10 * time.Minute)
	sent, failed, err = d.RunOnce(ctx)
	require.NoError(t, err)
	require.Equal(t, 0, sent)
	require.Equal(t, 0, failed)
}

func TestDispatcherGivesUp(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)
	t0 := time.Now().UTC().Truncate(time.Second)
	openIncident(t, s, t0, "slack")
	slack := &fakeSender{errs: []error{errors.New("boom"), errors.New("boom"), errors.New("boom")}}
	now := t0
	d := newDispatcher(s, map[string]alert.Sender{"slack": slack}, &now)
	d.MaxAttempts = 2

	_, failed, err := d.RunOnce(ctx)
	require.NoError(t, err)
	require.Equal(t, 0, failed)
	now = t0.Add(31 * time.Second)
	_, failed, err = d.RunOnce(ctx)
	require.NoError(t, err)
	require.Equal(t, 1, failed)

	rows := outbox(t, s)
	require.Len(t, rows, 1)
	require.Equal(t, "failed", rows[0].Status)
	require.Equal(t, 2, rows[0].Attempts)
	require.Equal(t, 2, slack.count())
}

func TestDispatcherUnknownChannel(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)
	t0 := time.Now().UTC().Truncate(time.Second)
	openIncident(t, s, t0, "gone")
	now := t0
	d := newDispatcher(s, map[string]alert.Sender{}, &now)

	_, failed, err := d.RunOnce(ctx)
	require.NoError(t, err)
	require.Equal(t, 1, failed)
	rows := outbox(t, s)
	require.Len(t, rows, 1)
	require.Equal(t, "failed", rows[0].Status)
	require.Equal(t, `channel "gone" is no longer configured`, rows[0].Err)
}

func TestDispatcherScrubsErrors(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)
	t0 := time.Now().UTC().Truncate(time.Second)
	openIncident(t, s, t0, "slack")
	slack := &fakeSender{errs: []error{errors.New(`Post "https://hooks.example/s3cr3tvalue": dial tcp: refused`)}}
	now := t0
	d := newDispatcher(s, map[string]alert.Sender{"slack": slack}, &now)
	sc := secrets.NewScrubber([]string{"s3cr3tvalue"})
	d.Scrubber = func() *secrets.Scrubber { return sc }

	_, _, err := d.RunOnce(ctx)
	require.NoError(t, err)
	rows := outbox(t, s)
	require.Len(t, rows, 1)
	require.Contains(t, rows[0].Err, "[redacted]")
	require.NotContains(t, rows[0].Err, "s3cr3tvalue")
}

// slowSender blocks each Send for d.
type slowSender struct{ d time.Duration }

func (s slowSender) Send(ctx context.Context, _ alert.Notification) error {
	select {
	case <-time.After(s.d):
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func TestDispatcherHungChannelDoesNotDelayOthers(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)
	t0 := time.Now().UTC().Truncate(time.Second)
	openIncident(t, s, t0, "a", "b")
	b := &fakeSender{}
	now := t0
	d := newDispatcher(s, map[string]alert.Sender{"a": slowSender{2 * time.Second}, "b": b}, &now)

	start := time.Now()
	done := make(chan struct{})
	var sent int
	var runErr error
	go func() {
		defer close(done)
		sent, _, runErr = d.RunOnce(ctx)
	}()
	require.Eventually(t, func() bool {
		for _, o := range outbox(t, s) {
			if o.Channel == "b" && o.Status == "sent" {
				return true
			}
		}
		return false
	}, time.Second, 20*time.Millisecond, "channel b waited for channel a")
	require.Less(t, time.Since(start), time.Second)
	<-done
	require.NoError(t, runErr)
	require.Equal(t, 2, sent)
}

// cancelSender cancels the dispatcher's context (as a shutdown would) while
// sending, then reports success.
type cancelSender struct{ cancel context.CancelFunc }

func (c cancelSender) Send(context.Context, alert.Notification) error {
	c.cancel()
	return nil
}

func TestDispatcherRecordsSendDuringShutdown(t *testing.T) {
	s := newStore(t)
	t0 := time.Now().UTC().Truncate(time.Second)
	openIncident(t, s, t0, "slack")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	now := t0
	d := newDispatcher(s, map[string]alert.Sender{"slack": cancelSender{cancel}}, &now)

	sent, _, err := d.RunOnce(ctx)
	require.NoError(t, err)
	require.Equal(t, 1, sent)
	rows := outbox(t, s)
	require.Len(t, rows, 1)
	require.Equal(t, "sent", rows[0].Status, "a delivered row must not be re-sent")
}

func TestDispatcherPassesSkipReminder(t *testing.T) {
	s := newStore(t)
	t0 := time.Now().UTC().Truncate(time.Second)
	openIncident(t, s, t0, "slack")
	now := t0.Add(31 * time.Minute) // the reminder is due
	d := newDispatcher(s, map[string]alert.Sender{"slack": &fakeSender{}}, &now)
	d.Interval = time.Hour
	d.ReminderInterval = 10 * time.Millisecond
	asked := make(chan string, 10)
	d.SkipReminder = func(check string) bool {
		asked <- check
		return true
	}

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		d.Run(ctx)
	}()
	select {
	case c := <-asked:
		require.Equal(t, "api", c)
	case <-time.After(5 * time.Second):
		t.Fatal("SkipReminder was never consulted")
	}
	cancel()
	<-done

	var reminders int
	require.NoError(t, s.Pool().QueryRow(context.Background(),
		`SELECT count(*) FROM outbox WHERE event = 'reminder'`).Scan(&reminders))
	require.Equal(t, 0, reminders)
}

func TestRetryMark(t *testing.T) {
	ctx := context.Background()
	var slept []time.Duration
	sleep := func(_ context.Context, d time.Duration) error {
		slept = append(slept, d)
		return nil
	}

	// Fails twice, then succeeds.
	calls := 0
	err := notify.RetryMark(ctx, notify.MarkDelays, sleep, func(mctx context.Context) error {
		calls++
		dl, ok := mctx.Deadline()
		require.True(t, ok, "attempt has no deadline")
		require.LessOrEqual(t, time.Until(dl), notify.MarkAttemptTimeout)
		if calls <= 2 {
			return errors.New("conn reset")
		}
		return nil
	})
	require.NoError(t, err)
	require.Equal(t, 3, calls)
	require.Equal(t, []time.Duration{time.Second, 2 * time.Second}, slept)
	require.Equal(t, 5*time.Second, notify.MarkAttemptTimeout)

	// A stale claim is not retried and is not an error.
	calls, slept = 0, nil
	err = notify.RetryMark(ctx, notify.MarkDelays, sleep, func(context.Context) error {
		calls++
		return fmt.Errorf("mark outbox 7: %w", store.ErrStaleClaim)
	})
	require.NoError(t, err)
	require.Equal(t, 1, calls)
	require.Empty(t, slept)

	// Always failing: one call per delay plus the first, then the last error.
	calls = 0
	err = notify.RetryMark(ctx, []time.Duration{time.Millisecond, time.Millisecond}, sleep, func(context.Context) error {
		calls++
		return fmt.Errorf("fail %d", calls)
	})
	require.EqualError(t, err, "fail 3")
	require.Equal(t, 3, calls)

	// A cancelled ctx ends the retries with ctx.Err().
	cctx, cancel := context.WithCancel(ctx)
	cancel()
	realSleep := func(ctx context.Context, d time.Duration) error {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(d):
			return nil
		}
	}
	err = notify.RetryMark(cctx, notify.MarkDelays, realSleep, func(mctx context.Context) error { return mctx.Err() })
	require.ErrorIs(t, err, context.Canceled)
}

func outboxClaimEpochs(t *testing.T, s *store.Store) []*int64 {
	t.Helper()
	rs, err := s.Pool().Query(context.Background(), `SELECT claim_epoch FROM outbox ORDER BY id`)
	require.NoError(t, err)
	defer rs.Close()
	var out []*int64
	for rs.Next() {
		var e *int64
		require.NoError(t, rs.Scan(&e))
		out = append(out, e)
	}
	require.NoError(t, rs.Err())
	return out
}

func TestDispatcherNilSendersLeavesRowsLeased(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)
	t0 := time.Now().UTC().Truncate(time.Second)
	openIncident(t, s, t0, "slack", "email")
	now := t0
	d := newDispatcher(s, nil, &now)

	sent, failed, err := d.RunOnce(ctx)
	require.NoError(t, err)
	require.Zero(t, sent)
	require.Zero(t, failed)
	rows := outbox(t, s)
	require.Len(t, rows, 2)
	for _, o := range rows {
		require.Equal(t, "pending", o.Status)
		require.Zero(t, o.Attempts)
		require.True(t, t0.Add(60*time.Second).Equal(o.Next), "row %s not leased: next=%s", o.Channel, o.Next)
	}
}

// fenceFlipSender reports success and makes the fence report lost.
type fenceFlipSender struct {
	mu    sync.Mutex
	calls int
	lost  *atomic.Bool
}

func (f *fenceFlipSender) Send(context.Context, alert.Notification) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	f.lost.Store(true)
	return nil
}

func TestDispatcherStopsWhenFenceLost(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)
	t0 := time.Now().UTC().Truncate(time.Second)
	// Two incidents (so neither row waits behind the other) on one channel.
	var rows []store.CheckRow
	for _, n := range []string{"api", "web"} {
		rows = append(rows, store.CheckRow{Name: n, Type: "http", Env: "prod", Severity: "critical", Spec: json.RawMessage(`{"url":"x"}`)})
	}
	_, err := s.SyncChecks(ctx, rows, t0)
	require.NoError(t, err)
	for _, n := range []string{"api", "web"} {
		_, err = s.ApplyEvaluation(ctx, store.Evaluation{
			Subject: alert.Subject{Check: n, Type: "http", Env: "prod", Severity: "critical"},
			At:      t0, Message: "open msg",
			State:  eval.State{Status: check.StatusDown, Candidate: check.StatusDown, Since: t0, LastResultAt: t0},
			Action: eval.Action{Kind: eval.ActOpen, Level: check.StatusDown},
			Route:  alert.Route{Channels: []string{"slack"}},
		})
		require.NoError(t, err)
	}
	epoch, ok, err := s.AcquireLease(ctx, "a/1", "a", "http://a", 10*time.Second)
	require.NoError(t, err)
	require.True(t, ok)
	f := &store.Fence{Holder: "a/1", Epoch: epoch}

	var lost atomic.Bool
	snd := &fenceFlipSender{lost: &lost}
	now := t0.Add(2 * time.Second)
	d := newDispatcher(s, map[string]alert.Sender{"slack": snd}, &now)
	d.Fence = func() (*store.Fence, bool) {
		if lost.Load() {
			return nil, false
		}
		return f, true
	}

	sent, _, err := d.RunOnce(ctx)
	require.NoError(t, err)
	require.Equal(t, 1, sent)
	require.Equal(t, 1, snd.calls)
	out := outbox(t, s)
	require.Len(t, out, 2)
	require.Equal(t, "sent", out[0].Status)
	require.Equal(t, "pending", out[1].Status)
	require.Zero(t, out[1].Attempts)
	epochs := outboxClaimEpochs(t, s)
	require.NotNil(t, epochs[1], "row 2 was claimed in the same batch")
	require.Equal(t, epoch, *epochs[1])
}

func TestDispatcherSkipsClaimWithoutFence(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)
	t0 := time.Now().UTC().Truncate(time.Second)
	openIncident(t, s, t0, "slack", "email")
	slack := &fakeSender{}
	now := t0
	d := newDispatcher(s, map[string]alert.Sender{"slack": slack, "email": slack}, &now)
	d.Fence = func() (*store.Fence, bool) { return nil, false }

	sent, failed, err := d.RunOnce(ctx)
	require.NoError(t, err)
	require.Zero(t, sent)
	require.Zero(t, failed)
	require.Zero(t, slack.count())
	epochs := outboxClaimEpochs(t, s)
	require.Len(t, epochs, 2)
	for _, e := range epochs {
		require.Nil(t, e)
	}
}

// blockSender blocks until its ctx ends, then reports the ctx error, as a
// send cut short by a demotion or shutdown does.
type blockSender struct{ started chan struct{} }

func (b blockSender) Send(ctx context.Context, _ alert.Notification) error {
	close(b.started)
	<-ctx.Done()
	return ctx.Err()
}

func TestDispatcherInterruptedSendKeepsClaim(t *testing.T) {
	s := newStore(t)
	t0 := time.Now().UTC().Truncate(time.Second)
	openIncident(t, s, t0, "slack")
	_, err := s.Pool().Exec(context.Background(), `UPDATE outbox SET attempts = 5`)
	require.NoError(t, err)
	epoch, ok, err := s.AcquireLease(context.Background(), "a/1", "a", "http://a", 10*time.Second)
	require.NoError(t, err)
	require.True(t, ok)
	f := &store.Fence{Holder: "a/1", Epoch: epoch}

	now := t0
	snd := blockSender{started: make(chan struct{})}
	d := newDispatcher(s, map[string]alert.Sender{"slack": snd}, &now)
	d.Fence = func() (*store.Fence, bool) { return f, true }
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	type result struct {
		sent, failed int
		err          error
	}
	done := make(chan result, 1)
	go func() {
		sent, failed, err := d.RunOnce(ctx)
		done <- result{sent, failed, err}
	}()
	<-snd.started
	cancel()
	r := <-done
	require.NoError(t, r.err)
	require.Zero(t, r.sent)
	require.Zero(t, r.failed)

	rows := outbox(t, s)
	require.Len(t, rows, 1)
	require.Equal(t, "pending", rows[0].Status)
	require.Equal(t, 5, rows[0].Attempts, "an interrupted send must not use up an attempt")
	require.Empty(t, rows[0].Err)
	epochs := outboxClaimEpochs(t, s)
	require.NotNil(t, epochs[0])
	require.Equal(t, epoch, *epochs[0], "the row keeps this term's claim")
	n, err := s.ResetStaleClaims(context.Background(), epoch+1, t0)
	require.NoError(t, err)
	require.Equal(t, 1, n, "the next leader releases it at promotion")
}

func TestDispatcherRunsEscalations(t *testing.T) {
	s := newStore(t)
	now := time.Now()
	run := func(fenced bool) int32 {
		d := newDispatcher(s, map[string]alert.Sender{}, &now)
		d.Interval = time.Hour
		d.EscalationInterval = 20 * time.Millisecond
		f := &store.Fence{Holder: "a/1", Epoch: 7}
		d.Fence = func() (*store.Fence, bool) { return f, fenced }
		var calls atomic.Int32
		d.Escalate = func(_ context.Context, at time.Time, got *store.Fence) (int, error) {
			require.Equal(t, f, got)
			require.True(t, now.Equal(at))
			calls.Add(1)
			return 0, nil
		}
		ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
		defer cancel()
		d.Run(ctx)
		return calls.Load()
	}
	require.GreaterOrEqual(t, run(true), int32(2))
	require.Zero(t, run(false))
}

// A slow channel with a backlog must not hold RunOnce (and with it every
// other channel's next claim) for backlog x send time: once a channel has
// used its budget, the rest of its rows are released for the next pass.
func TestDispatcherSlowChannelBacklogIsBounded(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)
	t0 := time.Now().UTC().Truncate(time.Second)
	names := []string{"api-1", "api-2", "api-3", "api-4"}
	var rows []store.CheckRow
	for _, n := range names {
		rows = append(rows, store.CheckRow{Name: n, Type: "http", Env: "prod", Severity: "critical", Spec: json.RawMessage(`{"url":"x"}`)})
	}
	_, err := s.SyncChecks(ctx, rows, t0)
	require.NoError(t, err)
	for _, n := range names {
		_, err = s.ApplyEvaluation(ctx, store.Evaluation{
			Subject: alert.Subject{Check: n, Type: "http", Env: "prod", Severity: "critical"},
			At:      t0, Message: "open msg",
			State:  eval.State{Status: check.StatusDown, Candidate: check.StatusDown, Since: t0, LastResultAt: t0},
			Action: eval.Action{Kind: eval.ActOpen, Level: check.StatusDown},
			Route:  alert.Route{Channels: []string{"slow"}},
		})
		require.NoError(t, err)
	}
	now := t0
	d := newDispatcher(s, map[string]alert.Sender{"slow": slowSender{300 * time.Millisecond}}, &now)
	d.ChannelBudget = 100 * time.Millisecond

	start := time.Now()
	sent, failed, err := d.RunOnce(ctx)
	require.NoError(t, err)
	require.Less(t, time.Since(start), 900*time.Millisecond, "RunOnce sent the whole backlog")
	require.Equal(t, 1, sent, "one send uses the budget")
	require.Zero(t, failed)
	var pending int
	for _, o := range outbox(t, s) {
		if o.Status == "pending" {
			pending++
			require.Zero(t, o.Attempts, "a row that was not tried keeps its attempts")
		}
	}
	require.Equal(t, 3, pending)

	// The unsent rows were released, not left leased: the next pass carries on.
	sent, _, err = d.RunOnce(ctx)
	require.NoError(t, err)
	require.Equal(t, 1, sent)
}
