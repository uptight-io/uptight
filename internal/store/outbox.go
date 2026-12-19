package store

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"

	"uptight.io/uptight/internal/alert"
	"uptight.io/uptight/internal/check"
	"uptight.io/uptight/internal/eval"
)

// OutboxItem is a leased outbox row ready to be sent.
type OutboxItem struct {
	ID           int64
	Channel      string
	Attempts     int
	Notification alert.Notification
	// ClaimEpoch is the lease epoch the row was claimed under (0 unfenced);
	// the Mark* calls must pass it back.
	ClaimEpoch int64
}

// ErrStaleClaim reports that a mark found the row no longer pending under the
// caller's claim: it was marked already, or another leader claimed it since.
var ErrStaleClaim = errors.New("outbox row no longer claimed")

// ClaimOutbox leases up to limit due rows by pushing their next_attempt_at 60
// seconds past now and stamping claim_epoch, so concurrent claimers never see
// the same row. A row waits while an earlier row for the same incident (or
// group) and channel is still pending, so a channel never gets "resolved"
// before "opened". A group's rows also wait for its members' earlier rows,
// and a member's rows for its group's earlier rows, so a storm's "resolved"
// never overtakes a member's retried "opened". A maintenance window's rows
// keep their order per channel too ("ended" never overtakes "started"). A group's "grouped" row is rebuilt at claim time, so it
// lists every member that joined while it waited. A non-nil f fences the claim (ErrNotLeader when stale, claiming
// nothing); the lease uses the claimer's clock, since only the leader claims
// and a new leader releases older epochs' leases with ResetStaleClaims.
func (s *Store) ClaimOutbox(ctx context.Context, now time.Time, limit int, f *Fence) ([]OutboxItem, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback(ctx) //nolint:errcheck
	if err := checkFence(ctx, tx, f); err != nil {
		return nil, err
	}
	var epoch int64
	if f != nil {
		epoch = f.Epoch
	}
	rows, err := tx.Query(ctx, `
		UPDATE outbox SET next_attempt_at = $1::timestamptz + interval '60 seconds', claim_epoch = $3
		WHERE id IN (SELECT id FROM outbox o WHERE o.status = 'pending' AND o.next_attempt_at <= $1
			AND NOT EXISTS (SELECT 1 FROM outbox p WHERE p.channel = o.channel AND p.status = 'pending' AND p.id < o.id
				AND (p.incident_id = o.incident_id OR p.group_id = o.group_id
					OR p.maintenance_window_id = o.maintenance_window_id
					OR p.digest_id = o.digest_id
					OR p.quiet_resolve_id = o.quiet_resolve_id
					OR (o.group_id IS NOT NULL AND p.incident_id IN (SELECT id FROM incidents WHERE group_id = o.group_id))
					OR (o.incident_id IS NOT NULL AND p.group_id = (SELECT group_id FROM incidents WHERE id = o.incident_id))
					OR (o.quiet_resolve_id IS NOT NULL AND p.incident_id IN (SELECT id FROM incidents WHERE quiet_resolve_id = o.quiet_resolve_id))
					OR (o.quiet_resolve_id IS NOT NULL AND p.group_id IN (SELECT group_id FROM incidents WHERE quiet_resolve_id = o.quiet_resolve_id AND group_id IS NOT NULL))))
			ORDER BY o.id LIMIT $2 FOR UPDATE SKIP LOCKED)
		RETURNING id, channel, attempts, payload, claim_epoch, event, COALESCE(group_id, 0)`, now, limit, epoch)
	if err != nil {
		return nil, err
	}
	items := []OutboxItem{}
	groups := map[int]int64{} // index in items of a "grouped" row -> its group
	for rows.Next() {
		var it OutboxItem
		var payload []byte
		var event string
		var gid int64
		if err := rows.Scan(&it.ID, &it.Channel, &it.Attempts, &payload, &it.ClaimEpoch, &event, &gid); err != nil {
			rows.Close()
			return nil, err
		}
		if err := json.Unmarshal(payload, &it.Notification); err != nil {
			rows.Close()
			return nil, fmt.Errorf("decode outbox %d: %w", it.ID, err)
		}
		if gid != 0 && (event == string(alert.EventGrouped) || event == string(alert.EventUpdated)) {
			groups[len(items)] = gid
		}
		items = append(items, it)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	for i, gid := range groups {
		var resolved bool
		if err := tx.QueryRow(ctx, `SELECT resolved_at IS NOT NULL FROM alert_groups WHERE id = $1`, gid).Scan(&resolved); err != nil {
			return nil, fmt.Errorf("read alert group %d state: %w", gid, err)
		}
		if resolved {
			continue
		}
		stored := items[i].Notification
		n, err := groupNotification(ctx, tx, gid, stored.Event, stored.At, stored.Link)
		if err != nil {
			return nil, fmt.Errorf("render outbox %d: %w", items[i].ID, err)
		}
		items[i].Notification = n
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, err
	}
	slices.SortFunc(items, func(a, b OutboxItem) int { return cmp.Compare(a.ID, b.ID) })
	return items, nil
}

// markOutbox runs one mark UPDATE, whose WHERE ends with
// "id = $1 AND claim_epoch = $2 AND status = 'pending'", and maps no row
// changed to ErrStaleClaim.
func (s *Store) markOutbox(ctx context.Context, sql string, args ...any) error {
	tag, err := s.pool.Exec(ctx, sql, args...)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrStaleClaim
	}
	return nil
}

// MarkSent records a successful delivery of a row claimed at epoch.
func (s *Store) MarkSent(ctx context.Context, id, epoch int64, at time.Time) error {
	return s.markOutbox(ctx, `UPDATE outbox SET status = 'sent', sent_at = $3, last_error = NULL
		WHERE id = $1 AND claim_epoch = $2 AND status = 'pending'`, id, epoch, at)
}

// MarkRetry records a failed attempt of a row claimed at epoch, schedules the
// next one and releases the claim.
func (s *Store) MarkRetry(ctx context.Context, id, epoch int64, errMsg string, next time.Time) error {
	return s.markOutbox(ctx, `UPDATE outbox SET attempts = attempts + 1, last_error = $3, next_attempt_at = $4,
			claim_epoch = NULL
		WHERE id = $1 AND claim_epoch = $2 AND status = 'pending'`, id, epoch, errMsg, next)
}

// ReleaseClaim gives back a row claimed at epoch that was not tried: it is
// due again at now, with its attempts unchanged.
func (s *Store) ReleaseClaim(ctx context.Context, id, epoch int64, now time.Time) error {
	return s.markOutbox(ctx, `UPDATE outbox SET next_attempt_at = $3, claim_epoch = NULL
		WHERE id = $1 AND claim_epoch = $2 AND status = 'pending'`, id, epoch, now)
}

// MarkFailed records a final failed attempt of a row claimed at epoch; the
// row is not retried again.
func (s *Store) MarkFailed(ctx context.Context, id, epoch int64, errMsg string) error {
	return s.markOutbox(ctx, `UPDATE outbox SET attempts = attempts + 1, last_error = $3, status = 'failed'
		WHERE id = $1 AND claim_epoch = $2 AND status = 'pending'`, id, epoch, errMsg)
}

// ResetStaleClaims makes rows still leased by an epoch older than epoch due at
// now, so a new leader resends them at once instead of after the 60s lease.
// It returns how many rows it released.
func (s *Store) ResetStaleClaims(ctx context.Context, epoch int64, now time.Time) (int, error) {
	tag, err := s.pool.Exec(ctx, `UPDATE outbox SET next_attempt_at = $2
		WHERE status = 'pending' AND claim_epoch < $1 AND next_attempt_at > $2`, epoch, now)
	if err != nil {
		return 0, fmt.Errorf("reset stale claims: %w", err)
	}
	return int(tag.RowsAffected()), nil
}

// EnqueueReminders queues a reminder per channel for every open, un-acked,
// un-held incident whose reminder interval has elapsed, and returns how many
// incidents were reminded. A member of an unresolved alert group is skipped
// (groups get no reminders). An incident whose check skip reports true (a muted
// check; nil skips none) gets no row and keeps its last_notified_at, so its
// reminder fires once the mute is over. A non-nil f fences the write
// (ErrNotLeader when stale).
func (s *Store) EnqueueReminders(ctx context.Context, now time.Time, skip func(check string) bool, f *Fence) (int, error) {
	return s.EnqueueRemindersRouted(ctx, now, skip, nil, f)
}

// EnqueueRemindersRouted is EnqueueReminders with an optional live-route
// callback (nil uses each incident's stored channels and remind_every). When
// route returns ok=true, reminders follow the live channels and interval,
// stop when silenced or remind_every is 0, and sync changes back to the row.
func (s *Store) EnqueueRemindersRouted(ctx context.Context, now time.Time, skip func(check string) bool,
	route func(check string, level check.Status) (alert.Route, bool), f *Fence) (int, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback(ctx) //nolint:errcheck
	if err := checkFence(ctx, tx, f); err != nil {
		return 0, err
	}

	var rows pgx.Rows
	if route == nil {
		rows, err = tx.Query(ctx, `
			SELECT i.id, i.check_name, i.level, i.opened_at, i.resolved_at, i.acked_at, i.message, i.channels,
				i.remind_every, i.last_notified_at, c.type, c.env, c.severity
			FROM incidents i JOIN checks c ON c.name = i.check_name
			WHERE i.resolved_at IS NULL AND i.acked_at IS NULL AND i.held_event IS NULL
				AND i.remind_every > interval '0' AND i.last_notified_at + i.remind_every <= $1
				AND `+notInActiveGroup+`
			ORDER BY i.id
			FOR UPDATE OF i`, now)
	} else {
		rows, err = tx.Query(ctx, `
			SELECT i.id, i.check_name, i.level, i.opened_at, i.resolved_at, i.acked_at, i.message, i.channels,
				i.remind_every, i.last_notified_at, c.type, c.env, c.severity
			FROM incidents i JOIN checks c ON c.name = i.check_name
			WHERE i.resolved_at IS NULL AND i.acked_at IS NULL AND i.held_event IS NULL
				AND `+notInActiveGroup+`
			ORDER BY i.id
			FOR UPDATE OF i`)
	}
	if err != nil {
		return 0, err
	}
	type due struct {
		inc                Incident
		typ, env, severity string
		routed             bool
	}
	var dues []due
	for rows.Next() {
		var d due
		var level int16
		var remind pgtype.Interval
		if err := rows.Scan(&d.inc.ID, &d.inc.Check, &level, &d.inc.OpenedAt, &d.inc.ResolvedAt, &d.inc.AckedAt,
			&d.inc.Message, &d.inc.Channels, &remind, &d.inc.LastNotifiedAt, &d.typ, &d.env, &d.severity); err != nil {
			rows.Close()
			return 0, err
		}
		if skip != nil && skip(d.inc.Check) {
			continue
		}
		d.inc.Level = check.Status(level)
		d.inc.Channels = nonNilStrings(d.inc.Channels)
		d.inc.RemindEvery = durationOf(remind)
		if route != nil {
			if live, ok := route(d.inc.Check, d.inc.Level); ok {
				d.inc.Channels = nonNilStrings(live.Channels)
				d.inc.RemindEvery = live.RemindEvery
				d.routed = true
			}
		}
		if d.inc.RemindEvery <= 0 || len(d.inc.Channels) == 0 || d.inc.LastNotifiedAt.Add(d.inc.RemindEvery).After(now) {
			continue
		}
		dues = append(dues, d)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return 0, err
	}

	for _, d := range dues {
		n := alert.Notification{
			Event: alert.EventReminder, IncidentID: d.inc.ID, Check: d.inc.Check, Type: d.typ, Env: d.env,
			Severity: d.severity, Level: d.inc.Level, Message: d.inc.Message, OpenedAt: d.inc.OpenedAt, At: now,
			Intermittent: eval.IsIntermittent(d.inc.Message),
		}
		if err := insertOutbox(ctx, tx, d.inc, alert.EventReminder, d.inc.Channels, n); err != nil {
			return 0, err
		}
		if d.routed {
			if _, err := tx.Exec(ctx, `UPDATE incidents SET last_notified_at = $2, channels = $3, remind_every = $4 WHERE id = $1`,
				d.inc.ID, now, d.inc.Channels, intervalOf(d.inc.RemindEvery)); err != nil {
				return 0, err
			}
		} else {
			if _, err := tx.Exec(ctx, `UPDATE incidents SET last_notified_at = $2 WHERE id = $1`, d.inc.ID, now); err != nil {
				return 0, err
			}
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return 0, err
	}
	return len(dues), nil
}
