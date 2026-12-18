// Package notify delivers queued notifications from the outbox.
package notify

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"time"

	"uptight.io/uptight/internal/alert"
	"uptight.io/uptight/internal/check"
	"uptight.io/uptight/internal/secrets"
	"uptight.io/uptight/internal/store"
)

const (
	claimLimit  = 100
	sendTimeout = 15 * time.Second
	maxBackoff  = 10 * time.Minute
	// markAttemptTimeout bounds one Mark* call; markTimeout bounds all the
	// attempts for one row, so a database outage delays a channel by at most
	// that much per row.
	markAttemptTimeout = 5 * time.Second
	markTimeout        = 30 * time.Second
)

// markDelays are the pauses between attempts to record a send's outcome.
var markDelays = []time.Duration{time.Second, 2 * time.Second, 4 * time.Second, 8 * time.Second, 15 * time.Second}

// retryMark calls mark until it succeeds, each attempt bounded by
// markAttemptTimeout, sleeping delays[i] after the (i+1)th failure. A stale
// claim (another leader owns the row now, or it was already marked) is logged
// and treated as done. It returns the last error once delays run out, or
// ctx's or the sleep's error when ctx ends first.
func retryMark(ctx context.Context, delays []time.Duration, sleep func(context.Context, time.Duration) error, mark func(ctx context.Context) error) error {
	for i := 0; ; i++ {
		if err := ctx.Err(); err != nil {
			return err
		}
		actx, cancel := context.WithTimeout(ctx, markAttemptTimeout)
		err := mark(actx)
		cancel()
		if err == nil {
			return nil
		}
		if errors.Is(err, store.ErrStaleClaim) {
			slog.Warn("outbox row no longer claimed, not marking it", "error", err)
			return nil
		}
		if i >= len(delays) {
			return err
		}
		if serr := sleep(ctx, delays[i]); serr != nil {
			return serr
		}
	}
}

// sleepCtx waits d or until ctx ends.
func sleepCtx(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

// Backoff is the delay before retrying after the given (1-based) failed
// attempt: 30s * 2^(attempt-1), capped at 10m.
func Backoff(attempt int) time.Duration {
	d := 30 * time.Second
	for i := 1; i < attempt; i++ {
		d *= 2
		if d >= maxBackoff {
			return maxBackoff
		}
	}
	return min(d, maxBackoff)
}

// Dispatcher sends outbox rows through the configured senders.
type Dispatcher struct {
	Store *store.Store
	// Senders returns the configured senders by channel; a nil map (no
	// runtime) claims rows without sending them.
	Senders          func() map[string]alert.Sender
	Scrubber         func() *secrets.Scrubber
	Now              func() time.Time
	MaxAttempts      int           // default 6
	Interval         time.Duration // default 2s
	ReminderInterval time.Duration // default 60s
	// SkipReminder reports whether a check's reminders are held back (it is
	// muted); nil skips none.
	SkipReminder func(check string) bool
	// ReminderRoute resolves live alert rules for open incidents before sending
	// a reminder (nil uses the route stored on the incident).
	ReminderRoute func(check string, level check.Status) (alert.Route, bool)
	// EscalationInterval is how often Escalate runs; default 10s.
	EscalationInterval time.Duration
	// Escalate advances the escalation chains at now under fence f (the
	// leader's sweep, store.EnqueueEscalations); nil means no escalations.
	Escalate func(ctx context.Context, now time.Time, f *store.Fence) (int, error)
	// ChannelBudget is how long one channel may spend sending in one pass;
	// default sendTimeout.
	ChannelBudget time.Duration
	// Fence returns the lease this node holds, and false when it holds none:
	// nothing is claimed, sent or reminded then. nil is unfenced.
	Fence func() (*store.Fence, bool)
}

func (d *Dispatcher) fence() (*store.Fence, bool) {
	if d.Fence == nil {
		return nil, true
	}
	return d.Fence()
}

func (d *Dispatcher) now() time.Time {
	if d.Now != nil {
		return d.Now()
	}
	return time.Now()
}

func (d *Dispatcher) scrub(s string) string {
	if d.Scrubber == nil {
		return s
	}
	return d.Scrubber().Scrub(s)
}

// RunOnce claims due outbox rows and sends them, returning how many were
// delivered and how many were given up on. Different channels are sent
// concurrently; each channel's rows are sent one at a time in id order, for
// at most ChannelBudget per pass (the rest is released for the next one).
// Without the fence it claims nothing; when the fence is lost mid-batch the
// rest of the batch stays leased for the next leader.
func (d *Dispatcher) RunOnce(ctx context.Context) (sent, failed int, err error) {
	maxAttempts := d.MaxAttempts
	if maxAttempts <= 0 {
		maxAttempts = 6
	}
	f, ok := d.fence()
	if !ok {
		return 0, 0, nil
	}
	now := d.now()
	items, err := d.Store.ClaimOutbox(ctx, now, claimLimit, f)
	if err != nil {
		return 0, 0, err
	}
	senders := d.Senders()
	if senders == nil {
		// No runtime: the rows stay leased until ResetStaleClaims or the lease ends.
		return 0, 0, nil
	}
	byChannel := map[string][]store.OutboxItem{}
	var channels []string
	for _, it := range items {
		if _, ok := byChannel[it.Channel]; !ok {
			channels = append(channels, it.Channel)
		}
		byChannel[it.Channel] = append(byChannel[it.Channel], it)
	}
	var mu sync.Mutex
	var wg sync.WaitGroup
	for _, ch := range channels {
		wg.Go(func() {
			s, f, cerr := d.sendChannel(ctx, senders[ch], byChannel[ch], now, maxAttempts)
			mu.Lock()
			defer mu.Unlock()
			sent += s
			failed += f
			if err == nil {
				err = cerr
			}
		})
	}
	wg.Wait()
	return sent, failed, err
}

// sendChannel sends one channel's rows in order. sender is nil when the
// channel is no longer configured.
func (d *Dispatcher) sendChannel(ctx context.Context, sender alert.Sender, items []store.OutboxItem, now time.Time, maxAttempts int) (sent, failed int, err error) {
	// Record outcomes even if ctx is cancelled mid-send (shutdown), so a
	// delivered row is not sent again.
	mctx := context.WithoutCancel(ctx)
	budget := d.ChannelBudget
	if budget <= 0 {
		budget = sendTimeout
	}
	start := time.Now()
	for i, it := range items {
		if _, ok := d.fence(); !ok {
			return sent, failed, nil
		}
		if i > 0 && time.Since(start) >= budget {
			// A slow or hung channel must not hold up the next claim for
			// every other channel: give the rest back for the next pass.
			slog.Warn("channel is slow, deferring the rest of its notifications", "channel", it.Channel,
				"deferred", len(items)-i)
			for _, rest := range items[i:] {
				if err := d.mark(mctx, rest.ID, func(c context.Context) error {
					return d.Store.ReleaseClaim(c, rest.ID, rest.ClaimEpoch, now)
				}); err != nil {
					return sent, failed, err
				}
			}
			return sent, failed, nil
		}
		var sendErr error
		if sender == nil {
			sendErr = fmt.Errorf("channel %q is no longer configured", it.Channel)
		} else {
			sctx, cancel := context.WithTimeout(ctx, sendTimeout)
			sendErr = sender.Send(sctx, it.Notification)
			cancel()
		}
		if sendErr == nil {
			if err := d.mark(mctx, it.ID, func(c context.Context) error { return d.Store.MarkSent(c, it.ID, it.ClaimEpoch, now) }); err != nil {
				return sent, failed, err
			}
			sent++
			continue
		}
		if sender != nil && ctx.Err() != nil {
			// The term ended (demotion) or the node is stopping: the send was
			// cut short, not refused. Leave the row claimed under this epoch so
			// the next promotion's ResetStaleClaims makes it due at once, with
			// its attempts unchanged.
			slog.Info("notification send interrupted, leaving it for the next leader", "outbox_id", it.ID,
				"channel", it.Channel)
			return sent, failed, nil
		}
		msg := d.scrub(sendErr.Error())
		if sender != nil && it.Attempts+1 < maxAttempts {
			next := now.Add(Backoff(it.Attempts + 1))
			slog.Warn("notification failed, will retry", "outbox_id", it.ID, "channel", it.Channel,
				"attempt", it.Attempts+1, "error", msg)
			if err := d.mark(mctx, it.ID, func(c context.Context) error { return d.Store.MarkRetry(c, it.ID, it.ClaimEpoch, msg, next) }); err != nil {
				return sent, failed, err
			}
			continue
		}
		slog.Error("notification failed permanently", "outbox_id", it.ID, "channel", it.Channel,
			"attempt", it.Attempts+1, "error", msg)
		if err := d.mark(mctx, it.ID, func(c context.Context) error { return d.Store.MarkFailed(c, it.ID, it.ClaimEpoch, msg) }); err != nil {
			return sent, failed, err
		}
		failed++
	}
	return sent, failed, nil
}

// mark records row id's outcome through retryMark, bounded by markTimeout.
func (d *Dispatcher) mark(ctx context.Context, id int64, mark func(context.Context) error) error {
	rctx, cancel := context.WithTimeout(ctx, markTimeout)
	defer cancel()
	return retryMark(rctx, markDelays, sleepCtx, func(c context.Context) error {
		if err := mark(c); err != nil {
			return fmt.Errorf("mark outbox %d: %w", id, err)
		}
		return nil
	})
}

// Run delivers the outbox every Interval, enqueues reminders every
// ReminderInterval and runs Escalate every EscalationInterval until ctx is
// done.
func (d *Dispatcher) Run(ctx context.Context) {
	interval, reminder, escalation := d.Interval, d.ReminderInterval, d.EscalationInterval
	if interval <= 0 {
		interval = 2 * time.Second
	}
	if reminder <= 0 {
		reminder = 60 * time.Second
	}
	if escalation <= 0 {
		escalation = 10 * time.Second
	}
	tick := time.NewTicker(interval)
	defer tick.Stop()
	rtick := time.NewTicker(reminder)
	defer rtick.Stop()
	etick := time.NewTicker(escalation)
	defer etick.Stop()
	for {
		if _, _, err := d.RunOnce(ctx); err != nil && ctx.Err() == nil {
			slog.Error("outbox dispatch failed", "error", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-rtick.C:
			f, ok := d.fence()
			if !ok {
				continue
			}
			if _, err := d.Store.EnqueueRemindersRouted(ctx, d.now(), d.SkipReminder, d.ReminderRoute, f); err != nil && ctx.Err() == nil {
				slog.Error("enqueue reminders failed", "error", err)
			}
		case <-etick.C:
			if d.Escalate == nil {
				continue
			}
			f, ok := d.fence()
			if !ok {
				continue
			}
			if _, err := d.Escalate(ctx, d.now(), f); err != nil && ctx.Err() == nil {
				slog.Error("enqueue escalations failed", "error", err)
			}
		case <-tick.C:
		}
	}
}
