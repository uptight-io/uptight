package store

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"uptight.io/uptight/internal/alert"
	"uptight.io/uptight/internal/check"
)

// The IncidentFilter sorts. "" is IncidentSortNewest, the default.
const (
	// IncidentSortNewest orders by id descending: newest opened first.
	IncidentSortNewest = "newest"
	// IncidentSortOldest orders by id ascending: oldest opened first.
	IncidentSortOldest = "oldest"
	// IncidentSortLevel puts down (critical) before warning before any
	// other level, each level newest first.
	IncidentSortLevel = "level"
	// IncidentSortDuration puts the longest first: an open incident lasts
	// until IncidentFilter.Now, a resolved one until it resolved. Ties are
	// newest first.
	IncidentSortDuration = "duration"
)

// IncidentFilter selects incidents. State is "open", "recent" (open, or
// opened at or after Since) or "all" ("" is all). Empty Check, Env,
// Severity, Types and HostPrefix match everything.
//
// Types lists check types (the check's current type, as IncidentSummary.Type
// reports it); an incident matches any of them. HostPrefix matches the
// start of IncidentSummary.Host, ignoring case. ExcludeIDs leaves those
// incidents out.
//
// Sort is one of the IncidentSort constants ("" is IncidentSortNewest). Now
// is where an open incident's duration ends for IncidentSortDuration (zero:
// time.Now()). BeforeID is a cursor of IncidentSortNewest only (another
// sort with a BeforeID is an error). Offset skips that many matching rows
// in any sort, and Limit <= 0 means no limit.
type IncidentFilter struct {
	State                string
	Check, Env, Severity string
	Types                []string
	HostPrefix           string
	Since                time.Time
	Sort                 string
	Now                  time.Time
	ExcludeIDs           []int64
	BeforeID             int64
	Offset               int
	Limit                int
}

// IncidentSummary is an incident with its check's labels, for an agent
// check its agent, the incident's host, and the kind, key and value of its
// alert group ("" when none).
type IncidentSummary struct {
	Incident
	Type, Env, Severity, AgentID, DisplayHost        string
	GroupKind, GroupKey, GroupValue                  string
	GroupService, GroupDisplay                       string
	// Host is the server the incident is on (incidentHost): the agent's
	// display host for an agent check, else the host tag the check had when
	// the incident opened (a data source check's host); "" for neither.
	Host string
}

// incidentHost is the SQL of IncidentSummary.Host. An agent check is on its
// agent's current display host. The agent also sets that as the check's
// host tag, but the tag an incident keeps can be stale after a display host
// collision is resolved, so the agent wins. A data source check, or any
// other check with a host tag, is on the host its tag named when the
// incident opened.
const incidentHost = `COALESCE(NULLIF(a.display_host, ''), NULLIF(i.tags->>'host', ''), '')`

const summarySelect = `
	SELECT i.*, c.type, c.env, c.severity, COALESCE(c.agent_id, ''), COALESCE(a.display_host, ''),
		COALESCE(g.kind, ''), COALESCE(g.tag_key, ''), COALESCE(g.tag_value, ''),
		COALESCE(g.service_name, ''), COALESCE(g.service_display, ''), ` + incidentHost + `
	FROM (SELECT ` + incidentCols + ` FROM incidents) i
	JOIN checks c ON c.name = i.check_name
	LEFT JOIN agents a ON a.id = c.agent_id
	LEFT JOIN alert_groups g ON g.id = i.group_id`

func scanSummary(row pgx.Row) (IncidentSummary, error) {
	var sum IncidentSummary
	inc, err := scanIncident(row, &sum.Type, &sum.Env, &sum.Severity, &sum.AgentID, &sum.DisplayHost,
		&sum.GroupKind, &sum.GroupKey, &sum.GroupValue, &sum.GroupService, &sum.GroupDisplay, &sum.Host)
	sum.Incident = inc
	return sum, err
}

// incidentOrder is the ORDER BY of sort; arg binds the duration's now.
// Every order ends on the id, so it is total.
func incidentOrder(sort string, now time.Time, arg func(any) string) (string, error) {
	switch sort {
	case IncidentSortNewest, "":
		return "i.id DESC", nil
	case IncidentSortOldest:
		return "i.id ASC", nil
	case IncidentSortLevel:
		return fmt.Sprintf("CASE i.level WHEN %d THEN 0 WHEN %d THEN 1 ELSE 2 END, i.id DESC",
			check.StatusDown, check.StatusWarning), nil
	case IncidentSortDuration:
		if now.IsZero() {
			now = time.Now()
		}
		return "COALESCE(i.resolved_at, " + arg(now) + "::timestamptz) - i.opened_at DESC, i.id DESC", nil
	}
	return "", fmt.Errorf("invalid incident sort %q", sort)
}

// ListIncidents returns the incidents matching f in f.Sort order. Newest
// is strictly by id descending for every state, so a before_id cursor never
// repeats or skips a row. Offset pages of any sort repeat or skip a row
// only when incidents open, resolve or change level between the pages.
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
	if len(f.Types) > 0 {
		where = append(where, "c.type = ANY("+arg(f.Types)+"::text[])")
	}
	if f.HostPrefix != "" {
		where = append(where, "starts_with(lower("+incidentHost+"), lower("+arg(f.HostPrefix)+"))")
	}
	if len(f.ExcludeIDs) > 0 {
		where = append(where, "NOT (i.id = ANY("+arg(f.ExcludeIDs)+"::bigint[]))")
	}
	if f.BeforeID > 0 {
		if f.Sort != "" && f.Sort != IncidentSortNewest {
			return nil, fmt.Errorf("incident cursor with sort %q", f.Sort)
		}
		where = append(where, "i.id < "+arg(f.BeforeID))
	}
	order, err := incidentOrder(f.Sort, f.Now, arg)
	if err != nil {
		return nil, err
	}
	q := summarySelect
	if len(where) > 0 {
		q += " WHERE " + strings.Join(where, " AND ")
	}
	q += " ORDER BY " + order
	if f.Limit > 0 {
		q += " LIMIT " + arg(f.Limit)
	}
	if f.Offset > 0 {
		q += " OFFSET " + arg(f.Offset)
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
			OR (quiet_resolve_id IS NOT NULL AND quiet_resolve_id = (SELECT quiet_resolve_id FROM incidents WHERE id = $1))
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
	return s.ReleaseIncidentServiceRouted(ctx, id, at, link, groupLink, nil, nil, f)
}

// ReleaseIncidentRouted is ReleaseIncident using route (when non-nil) as the
// live alert route instead of the channels stored when the incident opened.
func (s *Store) ReleaseIncidentRouted(ctx context.Context, id int64, at time.Time, link, groupLink string, route *alert.Route, f *Fence) (bool, error) {
	return s.ReleaseIncidentServiceRouted(ctx, id, at, link, groupLink, route, nil, f)
}

// ReleaseIncidentServiceRouted is ReleaseIncidentRouted that also attaches
// an unmuted incident to svcGroup when its service has group_alerts enabled.
func (s *Store) ReleaseIncidentServiceRouted(ctx context.Context, id int64, at time.Time, link, groupLink string, route *alert.Route, svcGroup *ServiceGroupSpec, f *Fence) (bool, error) {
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
	ev := Evaluation{Subject: alert.Subject{Check: inc.Check}, At: at, Link: link, GroupLink: groupLink, ServiceGroup: svcGroup}
	held := inc.HeldEvent
	if route != nil {
		chans := nonNilStrings(route.Channels)
		escs := nonNilStrings(route.Escalations)
		inc, err = scanIncident(tx.QueryRow(ctx, `UPDATE incidents SET held_event = NULL, last_notified_at = $2,
			announced_at = CASE WHEN held_event = 'opened' THEN $2 ELSE announced_at END,
			channels = $3, remind_every = $4, escalations = $5
			WHERE id = $1 RETURNING `+incidentCols, id, at, chans, intervalOf(route.RemindEvery), escs))
		if err == nil {
			err = stopRemovedChains(ctx, tx, inc.ID, escs, at)
		}
	} else {
		inc, err = scanIncident(tx.QueryRow(ctx, `UPDATE incidents SET held_event = NULL, last_notified_at = $2,
			announced_at = CASE WHEN held_event = 'opened' THEN $2 ELSE announced_at END
			WHERE id = $1 RETURNING `+incidentCols, id, at))
	}
	if err != nil {
		return false, err
	}
	grouped := false
	if held == string(alert.EventOpened) && inc.GroupID == 0 && !inc.Intermittent && svcGroup != nil {
		if grouped, err = serviceOpen(ctx, tx, &inc, ev); err != nil {
			return false, err
		}
	}
	if !grouped && held == string(alert.EventOpened) && inc.GroupID == 0 && inc.Type != "" && len(inc.Tags) > 0 {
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
