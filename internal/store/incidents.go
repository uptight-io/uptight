package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"

	"uptight.io/uptight/internal/alert"
	"uptight.io/uptight/internal/check"
	"uptight.io/uptight/internal/eval"
)

// Incident is a row of the incidents table.
type Incident struct {
	ID             int64
	Check          string
	Level          check.Status
	OpenedAt       time.Time
	ResolvedAt     *time.Time
	AckedAt        *time.Time
	AckedBy        string
	Message        string
	Channels       []string
	RemindEvery    time.Duration
	LastNotifiedAt time.Time
	// HeldEvent is the notification held back by a mute (or a group): "",
	// "opened" or "escalated".
	HeldEvent string
	// Type and Tags are the check's at open time.
	Type string
	Tags map[string]string
	// GroupID is the alert group (storm or flapping) the incident belongs to,
	// 0 for none.
	GroupID int64
	// Escalations are the escalation chain names routed at open and unioned
	// at level escalation, sorted; never nil.
	Escalations []string
	// Intermittent marks an intermittent-failure incident: its message
	// starts with eval.IntermittentPrefix (the store writes that prefix only
	// for an Evaluation with Intermittent set).
	Intermittent bool
}

// ErrIncidentNotFound means no incident has the requested id.
var ErrIncidentNotFound = errors.New("incident not found")

// Evaluation is the outcome of feeding one result through the evaluator: the
// new state plus what to do with the check's incident.
type Evaluation struct {
	Subject       alert.Subject
	State         eval.State
	Action        eval.Action
	At            time.Time
	Message       string
	Steps         []check.StepResult
	ResolveReason string
	Route         alert.Route
	Link          string
	// Muted holds the notification of an open or escalation back instead of
	// writing outbox rows.
	Muted bool
	// Fence, when set, makes any incident action fail with ErrNotLeader
	// unless this node still holds the lease. State-only evaluations are not
	// fenced.
	Fence *Fence
	// GroupLink is the Link of every group notification the evaluation
	// enqueues (the incidents page; empty without a public URL).
	GroupLink string
	// Flap is what this result did to the check's flapping (eval.Flap):
	// FlapStart forms and announces a flapping group, FlapEnd ends it (a
	// FlapEnd with no unresolved flapping group does nothing). With a
	// ResolveReason, an announced group's group-owned "stable" carries the
	// reason as its message.
	Flap eval.FlapEdge
	// Intermittent marks an ActOpen or ActResolve of the check's intermittent
	// incident. An open's Message must start with eval.IntermittentPrefix
	// and its level must be warning; a resolve fails when the open incident
	// is a status incident. Without it, a message that starts with the
	// prefix is stored as "result: <message>", so a status incident never
	// reads as intermittent.
	Intermittent bool
	// Supersede, with ActOpen, first resolves the check's open intermittent
	// incident quietly (no incident-level "resolved" notification), in the
	// same transaction. The opened notification carries Supersedes. When
	// that opened is not sent (held, grouped), the announced old incident
	// gets its normal "resolved" instead, and channels the opened does not
	// reach get it too.
	Supersede bool
	// supersedes is the intermittent incident the opened notification
	// names (set by ApplyEvaluation for enqueue).
	supersedes int64
	// HasRoute reports whether Route came from live alert rules (true even
	// when Route.Channels is empty due to a silence rule). When false,
	// escalation, deescalation and resolve preserve the incident's stored
	// channels as store-only unit tests expect.
	HasRoute bool
	// ServiceGroup identifies the group_alerts service this check belongs to
	// when the service groups its notifications; nil when ungrouped by service.
	ServiceGroup *ServiceGroupSpec
	// Quiet, when set on a resolve evaluation, defers emitted resolved and
	// group-stable notifications into the batch instead of inserting outbox
	// rows per check.
	Quiet *QuietResolveBatch
	// quietOut and resolvedID are scoped to a single ApplyEvaluation tx.
	quietOut   *[]quietEntry
	resolvedID int64
}

const incidentCols = `id, check_name, level, opened_at, resolved_at, acked_at, COALESCE(acked_by, '') AS acked_by,
	message, channels, remind_every, last_notified_at, COALESCE(held_event, '') AS held_event,
	type, tags, COALESCE(group_id, 0) AS group_id, escalations`

func scanIncident(row pgx.Row, extra ...any) (Incident, error) {
	var inc Incident
	var level int16
	var remind pgtype.Interval
	dest := append([]any{&inc.ID, &inc.Check, &level, &inc.OpenedAt, &inc.ResolvedAt, &inc.AckedAt, &inc.AckedBy,
		&inc.Message, &inc.Channels, &remind, &inc.LastNotifiedAt, &inc.HeldEvent,
		&inc.Type, &inc.Tags, &inc.GroupID, &inc.Escalations}, extra...)
	if err := row.Scan(dest...); err != nil {
		return inc, err
	}
	inc.Level = check.Status(level)
	if remind.Valid {
		inc.RemindEvery = time.Duration(remind.Microseconds)*time.Microsecond +
			time.Duration(remind.Days)*24*time.Hour
	}
	if inc.Channels == nil {
		inc.Channels = []string{}
	}
	if inc.Tags == nil {
		inc.Tags = map[string]string{}
	}
	if inc.Escalations == nil {
		inc.Escalations = []string{}
	}
	inc.Intermittent = eval.IsIntermittent(inc.Message)
	return inc, nil
}

func timePtr(t time.Time) *time.Time {
	if t.IsZero() {
		return nil
	}
	return &t
}

// LoadStates returns the persisted evaluator state of every check.
func (s *Store) LoadStates(ctx context.Context) (map[string]eval.State, error) {
	return s.loadStates(ctx, "")
}

// LoadState returns the persisted evaluator state of one check and its
// unresolved incident; ok is false when the check has no state row, and inc
// is nil when no incident is open.
func (s *Store) LoadState(ctx context.Context, name string) (st eval.State, inc *Incident, ok bool, err error) {
	states, err := s.loadStates(ctx, ` WHERE check_name = $1`, name)
	if err != nil {
		return st, nil, false, err
	}
	st, ok = states[name]
	got, err := scanIncident(s.pool.QueryRow(ctx,
		`SELECT `+incidentCols+` FROM incidents WHERE check_name = $1 AND resolved_at IS NULL`, name))
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		return st, nil, ok, nil
	case err != nil:
		return st, nil, false, err
	}
	return st, &got, ok, nil
}

func (s *Store) loadStates(ctx context.Context, where string, args ...any) (map[string]eval.State, error) {
	rows, err := s.pool.Query(ctx, `SELECT check_name, status, candidate, streak, since, last_result_at, last_message,
		changes, flapping_since FROM check_state`+where, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]eval.State{}
	for rows.Next() {
		var name string
		var st eval.State
		var status, cand int16
		var since, last, flapping *time.Time
		var changes []time.Time
		if err := rows.Scan(&name, &status, &cand, &st.Streak, &since, &last, &st.LastMessage,
			&changes, &flapping); err != nil {
			return nil, err
		}
		if len(changes) > 0 {
			st.Changes = make([]time.Time, len(changes))
			for i, c := range changes {
				st.Changes[i] = c.UTC()
			}
		}
		if flapping != nil {
			st.FlappingSince = flapping.UTC()
		}
		st.Status, st.Candidate = check.Status(status), check.Status(cand)
		if since != nil {
			st.Since = *since
		}
		if last != nil {
			st.LastResultAt = *last
		}
		out[name] = st
	}
	return out, rows.Err()
}

func intervalOf(d time.Duration) pgtype.Interval {
	return pgtype.Interval{Microseconds: d.Microseconds(), Valid: true}
}

func durationOf(iv pgtype.Interval) time.Duration {
	if !iv.Valid {
		return 0
	}
	return time.Duration(iv.Microseconds)*time.Microsecond + time.Duration(iv.Days)*24*time.Hour
}

func nonNilStrings(in []string) []string {
	if in == nil {
		return []string{}
	}
	return in
}

func stopRemovedChains(ctx context.Context, tx pgx.Tx, incidentID int64, escalations []string, at time.Time) error {
	if _, err := tx.Exec(ctx, `UPDATE escalation_chains SET done_at = $2, stop_reason = $3,
			paused_at = NULL, pause_reason = NULL
		WHERE incident_id = $1 AND done_at IS NULL AND escalation <> ALL($4)`,
		incidentID, at, stopRemoved, nonNilStrings(escalations)); err != nil {
		return fmt.Errorf("stop removed chains for incident %d: %w", incidentID, err)
	}
	return nil
}

// IncidentRouteUpdate updates an open incident's live routing if it is still
// unresolved and at Level.
type IncidentRouteUpdate struct {
	ID          int64
	Level       check.Status
	Channels    []string
	RemindEvery time.Duration
	Escalations []string
}

// FlapGroupTarget is an unresolved flapping alert group whose channels come
// from its check's live alert rules at Level.
type FlapGroupTarget struct {
	ID       int64
	Check    string
	Level    check.Status
	Channels []string
}

// OpenIncidents returns the unresolved incident of each check, keyed by check name.
func (s *Store) OpenIncidents(ctx context.Context) (map[string]Incident, error) {
	rows, err := s.pool.Query(ctx, `SELECT `+incidentCols+` FROM incidents WHERE resolved_at IS NULL`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]Incident{}
	for rows.Next() {
		inc, err := scanIncident(rows)
		if err != nil {
			return nil, err
		}
		out[inc.Check] = inc
	}
	return out, rows.Err()
}

// OpenFlapGroups returns the unresolved flapping alert groups.
func (s *Store) OpenFlapGroups(ctx context.Context) ([]FlapGroupTarget, error) {
	rows, err := s.pool.Query(ctx, `SELECT id, COALESCE(check_name, ''), level, channels
		FROM alert_groups WHERE kind = 'flapping' AND resolved_at IS NULL AND check_name IS NOT NULL`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []FlapGroupTarget
	for rows.Next() {
		var g FlapGroupTarget
		var level int16
		if err := rows.Scan(&g.ID, &g.Check, &level, &g.Channels); err != nil {
			return nil, err
		}
		g.Level = check.Status(level)
		g.Channels = nonNilStrings(g.Channels)
		out = append(out, g)
	}
	return out, rows.Err()
}

// SyncIncidentRoutes updates open incidents and active alert groups to their
// live alert routes under fence f, and stops live escalation chains that the
// updated rules no longer attach to an incident.
func (s *Store) SyncIncidentRoutes(ctx context.Context, updates []IncidentRouteUpdate, flaps []FlapGroupTarget, at time.Time, f *Fence) error {
	if len(updates) == 0 && len(flaps) == 0 {
		return nil
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx) //nolint:errcheck
	if err := checkFence(ctx, tx, f); err != nil {
		return err
	}
	for _, u := range updates {
		chans := nonNilStrings(u.Channels)
		escs := nonNilStrings(u.Escalations)
		var updated int64
		err := tx.QueryRow(ctx, `UPDATE incidents SET channels = $2, remind_every = $3, escalations = $4
			WHERE id = $1 AND resolved_at IS NULL AND level = $5 RETURNING id`,
			u.ID, chans, intervalOf(u.RemindEvery), escs, int16(u.Level)).Scan(&updated)
		if errors.Is(err, pgx.ErrNoRows) {
			continue
		}
		if err != nil {
			return fmt.Errorf("sync incident %d route: %w", u.ID, err)
		}
		if err := stopRemovedChains(ctx, tx, u.ID, escs, at); err != nil {
			return err
		}
	}
	for _, g := range flaps {
		chans := nonNilStrings(g.Channels)
		if len(chans) > 0 {
			used, err := groupChainChannels(ctx, tx, g.ID, false)
			if err != nil {
				return err
			}
			chans = unionChannels(chans, used)
		}
		if _, err := tx.Exec(ctx, `UPDATE alert_groups SET channels = $2
			WHERE id = $1 AND kind = 'flapping' AND resolved_at IS NULL AND level = $3 AND channels IS DISTINCT FROM $2`,
			g.ID, chans, int16(g.Level)); err != nil {
			return fmt.Errorf("sync flapping group %d channels: %w", g.ID, err)
		}
	}
	grows, err := tx.Query(ctx, `SELECT id FROM alert_groups WHERE kind = 'storm' AND resolved_at IS NULL ORDER BY id`)
	if err != nil {
		return fmt.Errorf("list unresolved storms: %w", err)
	}
	gids, err := pgx.CollectRows(grows, pgx.RowTo[int64])
	if err != nil {
		return fmt.Errorf("list unresolved storms: %w", err)
	}
	for _, gid := range gids {
		if err := syncStormGroupChannels(ctx, tx, gid); err != nil {
			return err
		}
	}
	srows, err := tx.Query(ctx, `SELECT id FROM alert_groups WHERE kind = 'service' AND resolved_at IS NULL ORDER BY id`)
	if err != nil {
		return fmt.Errorf("list unresolved service groups: %w", err)
	}
	sids, err := pgx.CollectRows(srows, pgx.RowTo[int64])
	if err != nil {
		return fmt.Errorf("list unresolved service groups: %w", err)
	}
	for _, sid := range sids {
		if err := syncServiceGroupChannels(ctx, tx, sid, nil); err != nil {
			return err
		}
	}
	return tx.Commit(ctx)
}

func syncStormGroupChannels(ctx context.Context, tx pgx.Tx, gid int64) error {
	crows, err := tx.Query(ctx, `SELECT DISTINCT c FROM incidents i, unnest(i.channels) AS c
		WHERE i.group_id = $1 AND i.resolved_at IS NULL ORDER BY c`, gid)
	if err != nil {
		return fmt.Errorf("read storm %d member channels: %w", gid, err)
	}
	chans, err := pgx.CollectRows(crows, pgx.RowTo[string])
	if err != nil {
		return fmt.Errorf("read storm %d member channels: %w", gid, err)
	}
	chans = nonNilStrings(chans)
	if len(chans) > 0 {
		used, err := groupChainChannels(ctx, tx, gid, true)
		if err != nil {
			return err
		}
		chans = unionChannels(chans, used)
	}
	if _, err := tx.Exec(ctx, `UPDATE alert_groups SET channels = $2
		WHERE id = $1 AND kind = 'storm' AND resolved_at IS NULL AND channels IS DISTINCT FROM $2`,
		gid, chans); err != nil {
		return fmt.Errorf("sync storm group %d channels: %w", gid, err)
	}
	return nil
}

// ApplyEvaluation persists the check state and applies the incident action and
// its outbox rows in one transaction. It returns the affected incident, or nil
// for ActNone.
func (s *Store) ApplyEvaluation(ctx context.Context, ev Evaluation) (*Incident, error) {
	if err := checkIntermittent(ev); err != nil {
		return nil, err
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback(ctx) //nolint:errcheck

	st := ev.State
	changes := st.Changes
	if changes == nil {
		changes = []time.Time{} // pgx encodes nil as NULL; the column is NOT NULL
	}
	_, err = tx.Exec(ctx, `
		INSERT INTO check_state (check_name, status, candidate, streak, since, last_result_at, last_message,
			changes, flapping_since)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
		ON CONFLICT (check_name) DO UPDATE SET status = EXCLUDED.status, candidate = EXCLUDED.candidate,
			streak = EXCLUDED.streak, since = EXCLUDED.since, last_result_at = EXCLUDED.last_result_at,
			last_message = EXCLUDED.last_message, changes = EXCLUDED.changes, flapping_since = EXCLUDED.flapping_since`,
		ev.Subject.Check, int16(st.Status), int16(st.Candidate), st.Streak,
		timePtr(st.Since), timePtr(st.LastResultAt), st.LastMessage, changes, timePtr(st.FlappingSince))
	if err != nil {
		return nil, fmt.Errorf("save state of %q: %w", ev.Subject.Check, err)
	}
	if ev.Action.Kind != eval.ActNone || ev.Flap != eval.FlapNone {
		if err := checkFence(ctx, tx, ev.Fence); err != nil {
			return nil, err
		}
	}

	var flapGroup int64
	if ev.Flap == eval.FlapStart {
		if flapGroup, err = flapStart(ctx, tx, ev); err != nil {
			return nil, err
		}
	}

	var pending []quietEntry
	if ev.Quiet != nil {
		ev.quietOut = &pending
	}

	var inc *Incident
	switch ev.Action.Kind {
	case eval.ActNone:
		// state only
	case eval.ActOpen:
		inc, err = openSuperseding(ctx, tx, ev)
	case eval.ActEscalate, eval.ActDeescalate, eval.ActResolve:
		inc, err = changeIncident(ctx, tx, ev)
	default:
		err = fmt.Errorf("unknown action %d", ev.Action.Kind)
	}
	if err != nil {
		return nil, err
	}
	if ev.Action.Kind == eval.ActResolve && inc != nil {
		ev.resolvedID = inc.ID
	}
	switch {
	case ev.Flap == eval.FlapStart && !ev.Muted:
		err = announceFlap(ctx, tx, flapGroup, ev)
	case ev.Flap == eval.FlapEnd:
		err = flapEnd(ctx, tx, ev)
	}
	if err != nil {
		return nil, err
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, err
	}
	if ev.Quiet != nil && len(pending) > 0 {
		ev.Quiet.add(pending...)
	}
	return inc, nil
}

// checkIntermittent rejects an evaluation that would write an intermittent
// incident it may not: an Intermittent open without the prefix or not at
// warning, an Intermittent level change, or a Supersede that is not a
// status open.
func checkIntermittent(ev Evaluation) error {
	kind := ev.Action.Kind
	switch {
	case ev.Supersede && (kind != eval.ActOpen || ev.Intermittent):
		return fmt.Errorf("supersede of %q without a status open", ev.Subject.Check)
	case !ev.Intermittent:
		return nil
	case kind == eval.ActOpen && !eval.IsIntermittent(ev.Message):
		return fmt.Errorf("intermittent open of %q without the INTERMITTENT prefix", ev.Subject.Check)
	case kind == eval.ActOpen && ev.Action.Level != check.StatusWarning:
		return fmt.Errorf("intermittent open of %q at level %s, want warning", ev.Subject.Check, ev.Action.Level)
	case kind == eval.ActEscalate || kind == eval.ActDeescalate:
		return fmt.Errorf("intermittent level change of %q", ev.Subject.Check)
	}
	return nil
}

// openSuperseding opens the check's incident. With ev.Supersede it first
// resolves the open intermittent incident A quietly; the new incident's
// "opened" then names A (when receivers had seen A). A then gets its own
// "resolved" on the channels that "opened" does not reach: all of them when
// the open was not announced (muted, storm-grouped, held by a flapping
// group), else those outside the new incident's channels.
func openSuperseding(ctx context.Context, tx pgx.Tx, ev Evaluation) (*Incident, error) {
	if !ev.Supersede {
		inc, _, err := openIncident(ctx, tx, ev)
		return inc, err
	}
	old, skipped, err := supersedeIntermittent(ctx, tx, ev)
	if err != nil {
		return nil, err
	}
	open := ev
	if skipped && old.HeldEvent != string(alert.EventOpened) {
		open.supersedes = old.ID
	}
	inc, announced, err := openIncident(ctx, tx, open)
	if err != nil || !skipped {
		return inc, err
	}
	var covered []string
	if announced {
		covered = inc.Channels
	}
	if err := enqueueResolved(ctx, tx, old, ev, old.Message, covered, false); err != nil {
		return nil, err
	}
	return inc, nil
}

// supersedeIntermittent resolves the check's open intermittent incident with
// the superseded message, without its incident-level "resolved". It returns
// the resolved incident and whether that "resolved" was skipped (false for a
// group member, whose group speaks for it).
func supersedeIntermittent(ctx context.Context, tx pgx.Tx, ev Evaluation) (Incident, bool, error) {
	inc, groupKind, inGroup, err := lockOpen(ctx, tx, ev.Subject.Check, true)
	if err != nil {
		return Incident{}, false, err
	}
	if !inc.Intermittent {
		return Incident{}, false, fmt.Errorf("open incident of %q is not intermittent", ev.Subject.Check)
	}
	ev.ResolveReason = eval.IntermittentSupersededMessage(ev.Subject.Check, ev.Subject.Env, ev.Action.Level)
	return resolveIncident(ctx, tx, inc, groupKind, inGroup, ev, true)
}

// lockOpen locks the check's open incident and reports its alert group's
// kind and whether that group is unresolved. With resolve it also locks the
// group first, so the group's member resolves are serialised and the last
// one is seen exactly once.
func lockOpen(ctx context.Context, tx pgx.Tx, name string, resolve bool) (Incident, string, bool, error) {
	inc, err := scanIncident(tx.QueryRow(ctx, `SELECT `+incidentCols+` FROM incidents
		WHERE check_name = $1 AND resolved_at IS NULL FOR UPDATE`, name))
	if errors.Is(err, pgx.ErrNoRows) {
		return inc, "", false, fmt.Errorf("no open incident for %q", name)
	}
	if err != nil {
		return inc, "", false, err
	}
	// A member of an unresolved group stays quiet: the group speaks for it.
	var groupKind string
	inGroup := false
	if inc.GroupID != 0 {
		if _, err := tx.Exec(ctx, `SELECT 1 FROM alert_groups WHERE id = $1 FOR UPDATE`, inc.GroupID); err != nil {
			return inc, "", false, fmt.Errorf("lock alert group %d: %w", inc.GroupID, err)
		}
		if groupKind, inGroup, err = groupActive(ctx, tx, inc.GroupID); err != nil {
			return inc, "", false, err
		}
	}
	return inc, groupKind, inGroup, nil
}

// openIncident inserts the check's new incident and enqueues its "opened".
// announced reports whether it did: false when the open is muted, joins the
// check's flapping group or a storm.
func openIncident(ctx context.Context, tx pgx.Tx, ev Evaluation) (*Incident, bool, error) {
	msg := ev.Message
	if !ev.Intermittent {
		msg = eval.StatusMessage(msg)
	}
	channels := ev.Route.Channels
	if channels == nil {
		channels = []string{}
	}
	remind := pgtype.Interval{Microseconds: ev.Route.RemindEvery.Microseconds(), Valid: true}
	held := ""
	if ev.Muted {
		held = string(alert.EventOpened)
	}
	tags := ev.Subject.Tags
	if tags == nil {
		tags = map[string]string{}
	}
	escalations := ev.Route.Escalations
	if escalations == nil {
		escalations = []string{}
	}
	// announced_at is NULL while the open is held; stormOpen and flapJoin
	// clear it again when they hold the open.
	inc, err := scanIncident(tx.QueryRow(ctx, `
		INSERT INTO incidents (check_name, level, opened_at, message, channels, remind_every, last_notified_at, held_event,
			type, tags, announced_at, escalations)
		VALUES ($1, $2, $3, $4, $5, $6, $3, NULLIF($7, ''), $8, $9, CASE WHEN $10 THEN NULL ELSE $3::timestamptz END, $11)
		RETURNING `+incidentCols,
		ev.Subject.Check, int16(ev.Action.Level), ev.At, msg, channels, remind, held, ev.Subject.Type, tags, ev.Muted,
		escalations))
	if err != nil {
		return nil, false, fmt.Errorf("open incident for %q: %w", ev.Subject.Check, err)
	}
	if err := insertEvent(ctx, tx, inc.ID, ev.At, "opened", inc.Level, inc.Message, ""); err != nil {
		return nil, false, err
	}
	if ev.Muted {
		if err := insertEvent(ctx, tx, inc.ID, ev.At, "held", inc.Level, inc.Message, ""); err != nil {
			return nil, false, err
		}
	}
	if !ev.State.FlappingSince.IsZero() {
		// A flapping check's opens are held by its flapping group and never
		// take part in a storm.
		joined, err := flapJoin(ctx, tx, &inc, ev)
		if err != nil {
			return nil, false, err
		}
		if joined {
			return &inc, false, nil
		}
	}
	if ev.Muted {
		return &inc, false, nil
	}
	if !ev.Intermittent && ev.ServiceGroup != nil {
		grouped, err := serviceOpen(ctx, tx, &inc, ev)
		if err != nil {
			return nil, false, err
		}
		if grouped {
			return &inc, false, nil
		}
	}
	grouped, err := stormOpen(ctx, tx, &inc, ev)
	if err != nil {
		return nil, false, err
	}
	if grouped {
		return &inc, false, nil
	}
	if err := enqueue(ctx, tx, inc, ev, alert.EventOpened, inc.Channels, inc.Message, ev.Steps); err != nil {
		return nil, false, err
	}
	return &inc, true, nil
}

func changeIncident(ctx context.Context, tx pgx.Tx, ev Evaluation) (*Incident, error) {
	inc, groupKind, inGroup, err := lockOpen(ctx, tx, ev.Subject.Check, ev.Action.Kind == eval.ActResolve)
	if err != nil {
		return nil, err
	}
	switch ev.Action.Kind {
	case eval.ActEscalate:
		inc, err = escalateIncident(ctx, tx, inc, ev, ev.Muted || inGroup)
	case eval.ActDeescalate:
		// An unannounced escalation is moot once the level drops again:
		// receivers last saw the current level. A held "opened" stays held.
		if ev.HasRoute {
			chans := nonNilStrings(ev.Route.Channels)
			escs := nonNilStrings(ev.Route.Escalations)
			inc, err = scanIncident(tx.QueryRow(ctx, `
				UPDATE incidents SET level = $2, message = $3, channels = $4, remind_every = $5, escalations = $6,
					held_event = CASE WHEN held_event = 'escalated' THEN NULL ELSE held_event END
				WHERE id = $1 RETURNING `+incidentCols,
				inc.ID, int16(ev.Action.Level), eval.StatusMessage(ev.Message), chans, intervalOf(ev.Route.RemindEvery), escs))
			if err == nil {
				err = stopRemovedChains(ctx, tx, inc.ID, escs, ev.At)
			}
		} else {
			inc, err = scanIncident(tx.QueryRow(ctx, `
				UPDATE incidents SET level = $2, message = $3,
					held_event = CASE WHEN held_event = 'escalated' THEN NULL ELSE held_event END
				WHERE id = $1 RETURNING `+incidentCols,
				inc.ID, int16(ev.Action.Level), eval.StatusMessage(ev.Message)))
		}
		if err == nil {
			err = insertEvent(ctx, tx, inc.ID, ev.At, "deescalated", inc.Level, inc.Message, "")
		}
	case eval.ActResolve:
		// A stale engine must never close a status incident with an
		// intermittent reason.
		if ev.Intermittent && !inc.Intermittent {
			return nil, fmt.Errorf("open incident of %q is not intermittent", ev.Subject.Check)
		}
		inc, _, err = resolveIncident(ctx, tx, inc, groupKind, inGroup, ev, false)
	}
	if err != nil {
		return nil, err
	}
	// An unmuted level change of a member of a flapping group whose start
	// was muted announces the group: the check is still failing after the
	// mute, so receivers hear "flapping" once.
	if inGroup && groupKind == groupFlapping && !ev.Muted && ev.Action.Kind != eval.ActResolve {
		if _, err := announcePendingFlap(ctx, tx, inc.GroupID, inc, ev); err != nil {
			return nil, err
		}
	}
	if inGroup && groupKind == groupService && !ev.Muted && (ev.Action.Kind == eval.ActEscalate || ev.Action.Kind == eval.ActDeescalate) {
		if err := serviceUpdate(ctx, tx, inc.GroupID, ev); err != nil {
			return nil, err
		}
	}
	return &inc, nil
}

// resolveIncident resolves inc (locked, with its group's kind and whether
// that group is unresolved) at ev.At with ev.ResolveReason, or its own
// message. An intermittent incident keeps the INTERMITTENT prefix on its
// resolve message; a status incident never gains it. With quiet the
// incident-level "resolved" is not enqueued, and skipped reports that; a
// storm member still resolves its storm when it is the last.
func resolveIncident(ctx context.Context, tx pgx.Tx, inc Incident, groupKind string, inGroup bool, ev Evaluation,
	quiet bool) (Incident, bool, error) {
	msg := inc.Message
	if ev.ResolveReason != "" {
		msg = ev.ResolveReason
	}
	if inc.Intermittent {
		msg = eval.IntermittentResolveReason(msg)
	} else {
		msg = eval.StatusMessage(msg)
	}
	inc, err := scanIncident(tx.QueryRow(ctx, `
		UPDATE incidents SET resolved_at = $2, message = $3 WHERE id = $1 RETURNING `+incidentCols,
		inc.ID, ev.At, msg))
	if err != nil {
		return inc, false, err
	}
	if err = insertEvent(ctx, tx, inc.ID, ev.At, "resolved", inc.Level, msg, ""); err != nil {
		return inc, false, err
	}
	// Resolve stops the incident's chains (cancelling their unsent
	// steps) before reading the channels they actually reached.
	if err = stopChains(ctx, tx, inc.ID, 0, stopResolved, "", ev.At); err != nil {
		return inc, false, err
	}
	// An open that was never announced resolves silently; anything
	// receivers saw (even before or during a mute) hears that it closed.
	// A member of an unresolved group resolves silently too (the last
	// storm member resolves the storm), unless the group is a flapping
	// group that was never announced (its start was muted): nothing
	// speaks for the member then, so the usual rule applies.
	silent := inGroup
	if inGroup && groupKind == groupFlapping {
		var announced bool
		if err = tx.QueryRow(ctx, `SELECT announced FROM alert_groups WHERE id = $1`, inc.GroupID).
			Scan(&announced); err != nil {
			return inc, false, fmt.Errorf("read alert group %d: %w", inc.GroupID, err)
		}
		silent = announced
	}
	switch {
	case inGroup && groupKind == groupStorm:
		err = resolveStormMember(ctx, tx, inc.GroupID, ev)
	case inGroup && groupKind == groupService:
		err = resolveServiceMember(ctx, tx, inc.GroupID, ev)
	case silent:
	case quiet:
		return inc, true, nil
	default:
		err = enqueueResolved(ctx, tx, inc, ev, msg, nil, ev.HasRoute && ev.Action.Kind == eval.ActResolve)
	}
	return inc, false, err
}

// enqueueResolved enqueues inc's "resolved" with msg on its channels and
// every channel an escalation step reached, except those in skip. When
// useLive is true, live rule channels in ev.Route replace the incident's stored
// channels (and an empty live channel list means a silence rule suppresses the
// resolve). Callers stop inc's chains first.
func enqueueResolved(ctx context.Context, tx pgx.Tx, inc Incident, ev Evaluation, msg string, skip []string, useLive bool) error {
	used, err := chainChannels(ctx, tx, inc.ID, 0)
	if err != nil {
		return err
	}
	channels := used
	if useLive {
		if len(ev.Route.Channels) == 0 {
			channels = nil
		} else if inc.HeldEvent != string(alert.EventOpened) {
			channels = unionChannels(ev.Route.Channels, used)
		}
	} else if inc.HeldEvent != string(alert.EventOpened) {
		channels = unionChannels(inc.Channels, used)
	}
	channels = slices.DeleteFunc(channels, func(ch string) bool { return slices.Contains(skip, ch) })
	if len(channels) == 0 {
		return nil
	}
	n, subj, err := incidentNotification(ctx, tx, inc, ev, alert.EventResolved, msg, nil)
	if err != nil {
		return err
	}
	if ev.quietOut != nil {
		*ev.quietOut = append(*ev.quietOut, quietEntry{
			incidentID:        inc.ID,
			memberIncidentIDs: []int64{inc.ID},
			items: []alert.QuietResolveItem{{
				IncidentID: inc.ID, Check: inc.Check, Type: subj.Type,
				Env: subj.Env, Severity: subj.Severity, Reason: msg,
			}},
			channels: channels,
			single:   n,
		})
		return nil
	}
	return insertOutbox(ctx, tx, inc, alert.EventResolved, channels, n)
}

// escalateIncident raises the level of inc. With hold (muted, or a member of
// an unresolved group) it holds the notification (keeping a held "opened");
// otherwise it sends the held event, or "escalated", at the new level and
// clears the hold.
func escalateIncident(ctx context.Context, tx pgx.Tx, inc Incident, ev Evaluation, hold bool) (Incident, error) {
	// Non-nil even when both are empty: Concat returns nil then, and a nil
	// slice is NULL, which incidents.channels (NOT NULL) refuses.
	channels := unionChannels(inc.Channels, ev.Route.Channels)
	escalations := unionChannels(inc.Escalations, ev.Route.Escalations)
	remind := intervalOf(inc.RemindEvery)
	if ev.HasRoute {
		channels = nonNilStrings(ev.Route.Channels)
		escalations = nonNilStrings(ev.Route.Escalations)
		remind = intervalOf(ev.Route.RemindEvery)
	}
	event := alert.EventEscalated
	if inc.HeldEvent != "" {
		event = alert.Event(inc.HeldEvent)
	}
	msg := eval.StatusMessage(ev.Message)
	var err error
	if hold {
		inc, err = scanIncident(tx.QueryRow(ctx, `
			UPDATE incidents SET level = $2, message = $3, channels = $4, held_event = $5, escalations = $6, remind_every = $7
			WHERE id = $1 RETURNING `+incidentCols, inc.ID, int16(ev.Action.Level), msg, channels, string(event),
			escalations, remind))
	} else {
		inc, err = scanIncident(tx.QueryRow(ctx, `
			UPDATE incidents SET level = $2, message = $3, last_notified_at = $4, channels = $5, held_event = NULL,
				announced_at = CASE WHEN held_event = 'opened' THEN $4 ELSE announced_at END, escalations = $6, remind_every = $7
			WHERE id = $1 RETURNING `+incidentCols, inc.ID, int16(ev.Action.Level), msg, ev.At, channels,
			escalations, remind))
	}
	if err != nil {
		return inc, err
	}
	if ev.HasRoute {
		if err := stopRemovedChains(ctx, tx, inc.ID, escalations, ev.At); err != nil {
			return inc, err
		}
	}
	if err := insertEvent(ctx, tx, inc.ID, ev.At, "escalated", inc.Level, inc.Message, ""); err != nil {
		return inc, err
	}
	if hold {
		return inc, insertEvent(ctx, tx, inc.ID, ev.At, "held", inc.Level, inc.Message, "")
	}
	return inc, enqueue(ctx, tx, inc, ev, event, inc.Channels, inc.Message, ev.Steps)
}

// insertEvent appends one row to an incident's timeline.
func insertEvent(ctx context.Context, tx pgx.Tx, id int64, at time.Time, kind string, level check.Status, msg, actor string) error {
	if _, err := tx.Exec(ctx, `
		INSERT INTO incident_events (incident_id, at, kind, level, message, actor) VALUES ($1, $2, $3, $4, $5, $6)`,
		id, at, kind, int16(level), msg, actor); err != nil {
		return fmt.Errorf("record %s event for incident %d: %w", kind, id, err)
	}
	return nil
}

// AckIncident acknowledges an open, un-acked incident. The first acker is
// kept: when the incident is already acked or resolved it returns the current
// row and false.
func (s *Store) AckIncident(ctx context.Context, id int64, by string, at time.Time) (Incident, bool, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return Incident{}, false, err
	}
	defer tx.Rollback(ctx) //nolint:errcheck

	inc, err := scanIncident(tx.QueryRow(ctx, `
		UPDATE incidents SET acked_at = $2, acked_by = $3
		WHERE id = $1 AND resolved_at IS NULL AND acked_at IS NULL RETURNING `+incidentCols, id, at, by))
	if errors.Is(err, pgx.ErrNoRows) {
		inc, err = scanIncident(tx.QueryRow(ctx, `SELECT `+incidentCols+` FROM incidents WHERE id = $1`, id))
		if errors.Is(err, pgx.ErrNoRows) {
			return Incident{}, false, ErrIncidentNotFound
		}
		return inc, false, err
	}
	if err != nil {
		return Incident{}, false, err
	}
	if err := insertEvent(ctx, tx, inc.ID, at, "acked", inc.Level, "", by); err != nil {
		return Incident{}, false, err
	}
	if err := insertAudit(ctx, tx, AuditEntry{At: at, Actor: by, Action: "incident.ack",
		TargetKind: "incident", Target: strconv.FormatInt(id, 10)}); err != nil {
		return Incident{}, false, err
	}
	// Ack stops the incident's escalation for good and, for a member of an
	// active storm, the storm's: a human is on it.
	if err := stopChains(ctx, tx, inc.ID, 0, stopAcked, by, at); err != nil {
		return Incident{}, false, err
	}
	if inc.GroupID != 0 {
		kind, active, err := groupActive(ctx, tx, inc.GroupID)
		if err != nil {
			return Incident{}, false, err
		}
		if active && (kind == groupStorm || kind == groupService) {
			if err := stopChains(ctx, tx, 0, inc.GroupID, stopAcked, by, at); err != nil {
				return Incident{}, false, err
			}
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return Incident{}, false, err
	}
	return inc, true, nil
}

func incidentNotification(ctx context.Context, tx pgx.Tx, inc Incident, ev Evaluation, event alert.Event, msg string, steps []check.StepResult) (alert.Notification, alert.Subject, error) {
	subj := ev.Subject
	if subj.Type == "" {
		if err := tx.QueryRow(ctx, `SELECT type, env, severity FROM checks WHERE name = $1`, inc.Check).
			Scan(&subj.Type, &subj.Env, &subj.Severity); err != nil {
			return alert.Notification{}, subj, fmt.Errorf("load check %q: %w", inc.Check, err)
		}
	}
	var supersedes int64
	if event == alert.EventOpened {
		supersedes = ev.supersedes
	}
	return alert.Notification{
		Event: event, IncidentID: inc.ID, Check: inc.Check, Type: subj.Type, Env: subj.Env,
		Severity: subj.Severity, Level: inc.Level, Message: msg, Steps: steps,
		OpenedAt: inc.OpenedAt, At: ev.At, Link: ev.Link, Intermittent: inc.Intermittent,
		Supersedes: supersedes,
	}, subj, nil
}

// enqueue inserts one outbox row per channel for the event.
func enqueue(ctx context.Context, tx pgx.Tx, inc Incident, ev Evaluation, event alert.Event, channels []string, msg string, steps []check.StepResult) error {
	if len(channels) == 0 {
		return nil
	}
	n, _, err := incidentNotification(ctx, tx, inc, ev, event, msg, steps)
	if err != nil {
		return err
	}
	return insertOutbox(ctx, tx, inc, event, channels, n)
}

func insertOutbox(ctx context.Context, tx pgx.Tx, inc Incident, event alert.Event, channels []string, n alert.Notification) error {
	payload, err := json.Marshal(n)
	if err != nil {
		return err
	}
	for _, ch := range channels {
		if _, err := tx.Exec(ctx, `
			INSERT INTO outbox (incident_id, channel, event, payload, next_attempt_at, created_at)
			VALUES ($1, $2, $3, $4, $5, $5)`, inc.ID, ch, string(event), payload, n.At); err != nil {
			return fmt.Errorf("enqueue %s for %q: %w", event, ch, err)
		}
	}
	return nil
}

// Stop reasons of escalation_chains.
const (
	stopAcked    = "acked"
	stopResolved = "resolved"
)

// stopChains stops the live escalation chains of an owner (incident
// incidentID or alert group groupID; pass 0 for the other) at at, for reason
// ("acked" by by, or "resolved"), and cancels the owner's escalation outbox
// rows that are still pending, so a retrying channel cannot keep paging. A
// row already claimed by a sender is still sent; its MarkSent then reports
// ErrStaleClaim.
func stopChains(ctx context.Context, tx pgx.Tx, incidentID, groupID int64, reason, by string, at time.Time) error {
	if _, err := tx.Exec(ctx, `UPDATE escalation_chains SET done_at = $3, stop_reason = $4, stopped_by = $5,
			paused_at = NULL, pause_reason = NULL
		WHERE (incident_id = $1 OR group_id = $2) AND done_at IS NULL`, incidentID, groupID, at, reason, by); err != nil {
		return fmt.Errorf("stop escalation chains: %w", err)
	}
	why := "resolved"
	if reason == stopAcked {
		why = "acknowledged by " + by
	}
	// A row the dispatcher has claimed (claim_epoch set; MarkRetry clears it)
	// may be mid-send and still go out: it is cancelled like the others, but
	// marked as possibly sent, and chainChannels counts its channel.
	if _, err := tx.Exec(ctx, `UPDATE outbox SET status = 'cancelled',
			last_error = CASE WHEN claim_epoch IS NOT NULL THEN $3 || '; may have been sent' ELSE $3 END
		WHERE (incident_id = $1 OR group_id = $2) AND event = 'escalation' AND status = 'pending'`,
		incidentID, groupID, why); err != nil {
		return fmt.Errorf("cancel escalation notifications: %w", err)
	}
	return nil
}

// chainChannels returns the channels an escalation of the owner (incident
// incidentID or alert group groupID; pass 0 for the other) actually used:
// its escalation outbox rows that were not cancelled, plus cancelled rows
// that had been claimed by the dispatcher (they may have been sent), sorted.
// Callers that stop the chains call it after stopChains.
func chainChannels(ctx context.Context, q dbtx, incidentID, groupID int64) ([]string, error) {
	rows, err := q.Query(ctx, `SELECT DISTINCT channel FROM outbox
		WHERE event = 'escalation' AND (status <> 'cancelled' OR claim_epoch IS NOT NULL)
			AND (incident_id = $1 OR group_id = $2) ORDER BY channel`,
		incidentID, groupID)
	if err != nil {
		return nil, fmt.Errorf("read escalation channels: %w", err)
	}
	out, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return nil, fmt.Errorf("read escalation channels: %w", err)
	}
	return out, nil
}

// groupChainChannels returns the sorted escalation-reached channels across
// every incident in group gid, and optionally the group's own chains.
func groupChainChannels(ctx context.Context, q dbtx, gid int64, includeGroup bool) ([]string, error) {
	var channels []string
	if includeGroup {
		used, err := chainChannels(ctx, q, 0, gid)
		if err != nil {
			return nil, err
		}
		channels = used
	}
	members, err := q.Query(ctx, `SELECT id FROM incidents WHERE group_id = $1 ORDER BY id`, gid)
	if err != nil {
		return nil, err
	}
	ids, err := pgx.CollectRows(members, pgx.RowTo[int64])
	if err != nil {
		return nil, fmt.Errorf("read members of group %d: %w", gid, err)
	}
	for _, id := range ids {
		used, err := chainChannels(ctx, q, id, 0)
		if err != nil {
			return nil, err
		}
		channels = unionChannels(channels, used)
	}
	return channels, nil
}

// unionChannels returns the sorted, deduplicated union of a and b, never nil
// (incidents.channels and alert_groups.channels are NOT NULL).
func unionChannels(a, b []string) []string {
	out := append(append([]string{}, a...), b...)
	slices.Sort(out)
	return slices.Compact(out)
}
