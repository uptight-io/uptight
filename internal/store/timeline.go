package store

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/brandonmc21/uptight/internal/alert"
	"github.com/brandonmc21/uptight/internal/check"
)

// IncidentFilter selects incidents, newest (highest id) first. State is
// "open", "recent" (open, or opened at or after Since) or "all" ("" is all).
// Empty Check, Env and Severity match everything. BeforeID is a cursor and
// Limit <= 0 means no limit.
type IncidentFilter struct {
	State                string
	Check, Env, Severity string
	Since                time.Time
	BeforeID             int64
	Limit                int
}

// IncidentSummary is an incident with its check's labels, for an agent
// check its agent, and the kind, key and value of its alert group ("" when
// none).
type IncidentSummary struct {
	Incident
	Type, Env, Severity, AgentID, DisplayHost string
	GroupKind, GroupKey, GroupValue           string
}

const summarySelect = `
	SELECT i.*, c.type, c.env, c.severity, COALESCE(c.agent_id, ''), COALESCE(a.display_host, ''),
		COALESCE(g.kind, ''), COALESCE(g.tag_key, ''), COALESCE(g.tag_value, '')
	FROM (SELECT ` + incidentCols + ` FROM incidents) i
	JOIN checks c ON c.name = i.check_name
	LEFT JOIN agents a ON a.id = c.agent_id
	LEFT JOIN alert_groups g ON g.id = i.group_id`

func scanSummary(row pgx.Row) (IncidentSummary, error) {
	var sum IncidentSummary
	inc, err := scanIncident(row, &sum.Type, &sum.Env, &sum.Severity, &sum.AgentID, &sum.DisplayHost,
		&sum.GroupKind, &sum.GroupKey, &sum.GroupValue)
	sum.Incident = inc
	return sum, err
}

// ListIncidents returns the incidents matching f, strictly by id descending
// for every state, so a before_id cursor never repeats or skips a row.
func (s *Store) ListIncidents(ctx context.Context, f IncidentFilter) ([]IncidentSummary, error) {
	var where []string
	var args []any
	arg := func(v any) string {
		args = append(args, v)
		return "$" + strconv.Itoa(len(args))
	}
	switch f.State {
	case "open":
		where = append(where, "i.resolved_at IS NULL")
	case "recent":
		where = append(where, "(i.resolved_at IS NULL OR i.opened_at >= "+arg(f.Since)+")")
	case "all", "":
	default:
		return nil, fmt.Errorf("invalid incident state %q", f.State)
	}
	if f.Check != "" {
		where = append(where, "i.check_name = "+arg(f.Check))
	}
	if f.Env != "" {
		where = append(where, "c.env = "+arg(f.Env))
	}
	if f.Severity != "" {
		where = append(where, "c.severity = "+arg(f.Severity))
	}
	if f.BeforeID > 0 {
		where = append(where, "i.id < "+arg(f.BeforeID))
	}
	q := summarySelect
	if len(where) > 0 {
		q += " WHERE " + strings.Join(where, " AND ")
	}
	q += " ORDER BY i.id DESC"
	if f.Limit > 0 {
		q += " LIMIT " + arg(f.Limit)
	}
	rows, err := s.pool.Query(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []IncidentSummary{}
	for rows.Next() {
		sum, err := scanSummary(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, sum)
	}
	return out, rows.Err()
}

// IncidentByID returns one incident, or ErrIncidentNotFound.
func (s *Store) IncidentByID(ctx context.Context, id int64) (IncidentSummary, error) {
	sum, err := scanSummary(s.pool.QueryRow(ctx, summarySelect+` WHERE i.id = $1`, id))
	if errors.Is(err, pgx.ErrNoRows) {
		return IncidentSummary{}, ErrIncidentNotFound
	}
	return sum, err
}

// Delivery is one outbox row of an incident, or of the alert group
// (GroupID, 0 when none) that covered it.
type Delivery struct {
	ID                     int64
	Channel, Event, Status string
	Attempts               int
	LastError              string
	CreatedAt              time.Time
	SentAt                 *time.Time
	GroupID                int64
}

// IncidentDeliveries returns the outbox rows of an incident and of its alert
// group in id order.
func (s *Store) IncidentDeliveries(ctx context.Context, id int64) ([]Delivery, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT id, channel, event, status, attempts, COALESCE(last_error, ''), created_at, sent_at, COALESCE(group_id, 0)
		FROM outbox WHERE incident_id = $1
			OR (group_id IS NOT NULL AND group_id = (SELECT group_id FROM incidents WHERE id = $1))
		ORDER BY id`, id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Delivery{}
	for rows.Next() {
		var d Delivery
		if err := rows.Scan(&d.ID, &d.Channel, &d.Event, &d.Status, &d.Attempts, &d.LastError, &d.CreatedAt, &d.SentAt, &d.GroupID); err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

// IncidentEvent is one entry of an incident's timeline.
type IncidentEvent struct {
	ID             int64
	At             time.Time
	Kind           string
	Level          check.Status
	Message, Actor string
}

// IncidentEvents returns an incident's timeline in id order.
func (s *Store) IncidentEvents(ctx context.Context, id int64) ([]IncidentEvent, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT id, at, kind, level, message, actor FROM incident_events WHERE incident_id = $1 ORDER BY id`, id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []IncidentEvent{}
	for rows.Next() {
		var e IncidentEvent
		var level int16
		if err := rows.Scan(&e.ID, &e.At, &e.Kind, &level, &e.Message, &e.Actor); err != nil {
			return nil, err
		}
		e.Level = check.Status(level)
		out = append(out, e)
	}
	return out, rows.Err()
}

// ChannelHealth summarizes a channel's deliveries: its latest outbox row,
// failures in the last 24h and rows waiting to be retried.
type ChannelHealth struct {
	LastAt                time.Time
	LastStatus, LastError string
	Failed24h, Retrying   int
}

// channelHealthSQL reads the newest outbox row of each channel and the
// failed (since $1) and retrying counts. Cancelled rows (escalation steps
// stopped by an ack or resolve) say nothing about the channel and are
// skipped; the counts only see failed and pending rows. Every part is an index probe
// (outbox_channel_id, outbox_failed_created, outbox_due), so it stays cheap
// as the outbox grows: chans walks the distinct channel names through the
// index instead of sorting the table.
const channelHealthSQL = `
		WITH RECURSIVE chans AS (
			(SELECT channel FROM outbox ORDER BY channel LIMIT 1)
			UNION ALL
			SELECT (SELECT o.channel FROM outbox o WHERE o.channel > c.channel ORDER BY o.channel LIMIT 1)
			FROM chans c WHERE c.channel IS NOT NULL),
		latest AS (
			SELECT c.channel, l.created_at, l.status, l.last_error
			FROM chans c CROSS JOIN LATERAL (
				SELECT created_at, status, COALESCE(last_error, '') AS last_error
				FROM outbox o WHERE o.channel = c.channel AND o.status <> 'cancelled' ORDER BY o.id DESC LIMIT 1) l
			WHERE c.channel IS NOT NULL),
		counts AS (
			SELECT channel, sum(failed) AS failed, sum(retrying) AS retrying FROM (
				SELECT channel, 1 AS failed, 0 AS retrying FROM outbox WHERE status = 'failed' AND created_at >= $1
				UNION ALL
				SELECT channel, 0, 1 FROM outbox WHERE status = 'pending' AND attempts > 0) x
			GROUP BY channel)
		SELECT l.channel, l.created_at, l.status, l.last_error, COALESCE(c.failed, 0)::int, COALESCE(c.retrying, 0)::int
		FROM latest l LEFT JOIN counts c ON c.channel = l.channel`

// ChannelHealth returns the delivery health of every channel that has outbox
// rows, keyed by channel name.
func (s *Store) ChannelHealth(ctx context.Context, now time.Time) (map[string]ChannelHealth, error) {
	rows, err := s.pool.Query(ctx, channelHealthSQL, now.Add(-24*time.Hour))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]ChannelHealth{}
	for rows.Next() {
		var name string
		var h ChannelHealth
		if err := rows.Scan(&name, &h.LastAt, &h.LastStatus, &h.LastError, &h.Failed24h, &h.Retrying); err != nil {
			return nil, err
		}
		out[name] = h
	}
	return out, rows.Err()
}

// HeldIncidents returns the open incidents whose notification a mute held
// back, in id order. Members of an unresolved alert group are left out: the
// group speaks for them.
func (s *Store) HeldIncidents(ctx context.Context) ([]Incident, error) {
	rows, err := s.pool.Query(ctx, `SELECT `+incidentCols+` FROM incidents i
		WHERE resolved_at IS NULL AND held_event IS NOT NULL AND `+notInActiveGroup+` ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Incident{}
	for rows.Next() {
		inc, err := scanIncident(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, inc)
	}
	return out, rows.Err()
}

// ReleaseIncident sends an open incident's held event once, at its current
// level and message, to its channels, and clears the hold. It returns false
// when nothing was held (or the incident is a member of an unresolved alert
// group), and ErrNotLeader when f (non-nil) is stale.
//
// A released "opened" counts as an open for storm grouping: it joins or
// forms a storm (noise.StormThreshold incidents of its type announced within
// noise.StormWindow sharing a tag value), whose grouped alert, linking to
// groupLink, then speaks for it instead of its own "opened". So the opens a
// maintenance window held back over a whole dc do not page one by one when it
// ends.
func (s *Store) ReleaseIncident(ctx context.Context, id int64, at time.Time, link, groupLink string, f *Fence) (bool, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return false, err
	}
	defer tx.Rollback(ctx) //nolint:errcheck
	if err := checkFence(ctx, tx, f); err != nil {
		return false, err
	}

	inc, err := scanIncident(tx.QueryRow(ctx, `SELECT `+incidentCols+` FROM incidents i
		WHERE id = $1 AND resolved_at IS NULL AND held_event IS NOT NULL AND `+notInActiveGroup+` FOR UPDATE OF i`, id))
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	ev := Evaluation{Subject: alert.Subject{Check: inc.Check}, At: at, Link: link, GroupLink: groupLink}
	held := inc.HeldEvent
	if inc, err = scanIncident(tx.QueryRow(ctx, `UPDATE incidents SET held_event = NULL, last_notified_at = $2,
		announced_at = CASE WHEN held_event = 'opened' THEN $2 ELSE announced_at END
		WHERE id = $1 RETURNING `+incidentCols, id, at)); err != nil {
		return false, err
	}
	grouped := false
	if held == string(alert.EventOpened) && inc.GroupID == 0 && inc.Type != "" && len(inc.Tags) > 0 {
		if err := tx.QueryRow(ctx, `SELECT type, env, severity FROM checks WHERE name = $1`, inc.Check).
			Scan(&ev.Subject.Type, &ev.Subject.Env, &ev.Subject.Severity); err != nil {
			return false, fmt.Errorf("load check %q: %w", inc.Check, err)
		}
		ev.Subject.Type, ev.Subject.Tags = inc.Type, inc.Tags
		if grouped, err = stormOpen(ctx, tx, &inc, ev); err != nil {
			return false, err
		}
	}
	if !grouped {
		if err := enqueue(ctx, tx, inc, ev, alert.Event(held), inc.Channels, inc.Message, nil); err != nil {
			return false, err
		}
		if err := insertEvent(ctx, tx, id, at, "released", inc.Level, inc.Message, ""); err != nil {
			return false, err
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return false, err
	}
	return true, nil
}
