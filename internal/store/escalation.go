package store

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"uptight.io/uptight/internal/alert"
	"uptight.io/uptight/internal/check"
	"uptight.io/uptight/internal/config"
	"uptight.io/uptight/internal/eval"
	"uptight.io/uptight/internal/noise"
)

// EscalationPlan is what the sweep needs from the live config.
type EscalationPlan struct {
	Escalations map[string]config.Escalation
	OnCall      map[string]config.OnCall
	Channels    map[string]bool               // configured channels
	Link        func(incidentID int64) string // incident page; nil → ""
	GroupLink   string                        // incidents page
}

func (p EscalationPlan) link(id int64) string {
	if p.Link == nil {
		return ""
	}
	return p.Link(id)
}

// EscalationSend is one sent step of a chain.
type EscalationSend struct {
	Step   int // 1-based
	Repeat bool
	At     time.Time
	// Channels are the step's resolved channels, including those covered by
	// the open or by another chain in the same sweep.
	Channels []string
}

// EscalationChain is the progress of one escalation of one incident or
// storm group.
type EscalationChain struct {
	ID, IncidentID, GroupID int64
	Escalation              string
	StartedAt               time.Time
	NextStep                int // 0-based
	NextDueAt               time.Time
	PausedAt                *time.Time
	PauseReason             string
	DoneAt                  *time.Time
	StopReason, StoppedBy   string
	// Channels are every channel the chain enqueued a step for.
	Channels []string
	Sends    []EscalationSend
}

// Pause and stop reasons of escalation_chains (stopAcked and stopResolved
// are in incidents.go).
const (
	pauseLevel   = "level"
	pauseHold    = "hold"
	pauseGroup   = "group"
	stopFinished = "finished"
	stopRemoved  = "removed"
)

// chain is an escalation_chains row the sweep reads and advances.
type chain struct {
	id                    int64
	incidentID, groupID   int64
	name                  string
	startedAt             time.Time
	nextStep              int
	nextDue               time.Time
	pausedAt              *time.Time
	pauseReason           string
	doneAt                *time.Time
	stopReason, stoppedBy string
	channels              []string
}

const chainCols = `id, COALESCE(incident_id, 0), COALESCE(group_id, 0), escalation, started_at, next_step, next_due_at,
	paused_at, COALESCE(pause_reason, ''), done_at, COALESCE(stop_reason, ''), stopped_by, channels`

func scanChain(row pgx.Row) (*chain, error) {
	c := &chain{}
	if err := row.Scan(&c.id, &c.incidentID, &c.groupID, &c.name, &c.startedAt, &c.nextStep, &c.nextDue, &c.pausedAt,
		&c.pauseReason, &c.doneAt, &c.stopReason, &c.stoppedBy, &c.channels); err != nil {
		return nil, err
	}
	if c.channels == nil {
		c.channels = []string{}
	}
	return c, nil
}

// readChains returns the chains of the owners in ids (column incident_id or
// group_id), keyed by owner and name, locked FOR UPDATE in (owner, name)
// order when lock is set.
func readChains(ctx context.Context, q dbtx, column string, ids []int64, lock bool) (map[int64]map[string]*chain, error) {
	sql := `SELECT ` + chainCols + ` FROM escalation_chains WHERE ` + column + ` = ANY($1) ORDER BY ` + column + `, escalation`
	if lock {
		sql += ` FOR UPDATE`
	}
	rows, err := q.Query(ctx, sql, ids)
	if err != nil {
		return nil, fmt.Errorf("read escalation chains: %w", err)
	}
	defer rows.Close()
	out := map[int64]map[string]*chain{}
	for rows.Next() {
		c, err := scanChain(rows)
		if err != nil {
			return nil, err
		}
		owner := c.incidentID
		if column == "group_id" {
			owner = c.groupID
		}
		if out[owner] == nil {
			out[owner] = map[string]*chain{}
		}
		out[owner][c.name] = c
	}
	return out, rows.Err()
}

// saveChain inserts c (id 0) for its owner or updates it.
func saveChain(ctx context.Context, tx pgx.Tx, c *chain) error {
	if c.channels == nil {
		c.channels = []string{}
	}
	if c.id == 0 {
		if err := tx.QueryRow(ctx, `INSERT INTO escalation_chains (incident_id, group_id, escalation, started_at,
			next_step, next_due_at, paused_at, pause_reason, done_at, stop_reason, stopped_by, channels)
			VALUES (NULLIF($1, 0), NULLIF($2, 0), $3, $4, $5, $6, $7, NULLIF($8, ''), $9, NULLIF($10, ''), $11, $12)
			RETURNING id`, c.incidentID, c.groupID, c.name, c.startedAt, c.nextStep, c.nextDue, c.pausedAt, c.pauseReason,
			c.doneAt, c.stopReason, c.stoppedBy, c.channels).Scan(&c.id); err != nil {
			return fmt.Errorf("create escalation chain %q: %w", c.name, err)
		}
		return nil
	}
	if _, err := tx.Exec(ctx, `UPDATE escalation_chains SET started_at = $2, next_step = $3, next_due_at = $4,
		paused_at = $5, pause_reason = NULLIF($6, ''), done_at = $7, stop_reason = NULLIF($8, ''), stopped_by = $9,
		channels = $10 WHERE id = $1`, c.id, c.startedAt, c.nextStep, c.nextDue, c.pausedAt, c.pauseReason, c.doneAt,
		c.stopReason, c.stoppedBy, c.channels); err != nil {
		return fmt.Errorf("update escalation chain %d: %w", c.id, err)
	}
	return nil
}

func (c *chain) stop(reason, by string, now time.Time) {
	c.doneAt, c.stopReason, c.stoppedBy = &now, reason, by
	c.pausedAt, c.pauseReason = nil, ""
}

// advance applies a pause reason ("" for none) to the live chain c at now:
// it pauses, resumes (a level pause keeps the remaining time; a hold or
// group release restarts the clock from the next step, Judgment call e) or
// finishes a chain whose steps were shortened past next_step. It reports
// whether c changed and whether a step is due.
func advance(c *chain, esc config.Escalation, reason string, now time.Time) (changed, due bool) {
	if reason != "" {
		if c.pausedAt == nil {
			c.pausedAt, changed = &now, true
		}
		if c.pauseReason != reason {
			c.pauseReason, changed = reason, true
		}
		return changed, false
	}
	if c.pausedAt != nil {
		if c.pauseReason == pauseLevel {
			c.nextDue = c.nextDue.Add(now.Sub(*c.pausedAt))
		} else {
			c.nextDue = now.Add(esc.Gap(c.nextStep))
		}
		c.pausedAt, c.pauseReason, changed = nil, "", true
	}
	if c.nextStep >= len(esc.Steps) && esc.RepeatLastEvery.Duration == 0 {
		c.stop(stopFinished, "", now)
		return true, false
	}
	return changed, !c.nextDue.After(now)
}

// lowestLevel is the lowest level of esc's levels (warning < down); levels
// are a threshold (Judgment call g).
func lowestLevel(esc config.Escalation) check.Status {
	if esc.LowestLevel() == "warning" {
		return check.StatusWarning
	}
	return check.StatusDown
}

func laterOf(a, b time.Time) time.Time {
	if b.After(a) {
		return b
	}
	return a
}

// escIncident is an incident as the sweep sees it.
type escIncident struct {
	id                int64
	check, message    string
	level             check.Status
	openedAt          time.Time
	announcedAt       *time.Time
	held              string
	channels          []string
	escalations       []string
	typ               string
	tags              map[string]string
	groupID           int64
	groupActive       bool
	acked, resolved   bool
	ackedBy           string
	stormEligibleOpen bool
}

const escIncidentSelect = `SELECT i.id, i.check_name, i.message, i.level, i.opened_at, i.announced_at,
	COALESCE(i.held_event, ''), i.channels, i.escalations, i.type, i.tags, COALESCE(i.group_id, 0),
	(g.id IS NOT NULL AND g.resolved_at IS NULL), i.acked_at IS NOT NULL, i.resolved_at IS NOT NULL,
	COALESCE(i.acked_by, '')
	FROM incidents i LEFT JOIN alert_groups g ON g.id = i.group_id`

func readEscIncidents(ctx context.Context, q dbtx, where string, args ...any) ([]escIncident, error) {
	rows, err := q.Query(ctx, escIncidentSelect+` WHERE `+where+` ORDER BY i.id`, args...)
	if err != nil {
		return nil, fmt.Errorf("read escalating incidents: %w", err)
	}
	defer rows.Close()
	var out []escIncident
	for rows.Next() {
		var inc escIncident
		var level int16
		if err := rows.Scan(&inc.id, &inc.check, &inc.message, &level, &inc.openedAt, &inc.announcedAt, &inc.held,
			&inc.channels, &inc.escalations, &inc.typ, &inc.tags, &inc.groupID, &inc.groupActive, &inc.acked,
			&inc.resolved, &inc.ackedBy); err != nil {
			return nil, err
		}
		inc.level = check.Status(level)
		// stormOpen needs a type and tags; such an incident may still join a
		// storm until the storm settle (Judgment call b2).
		inc.stormEligibleOpen = inc.typ != "" && len(inc.tags) > 0
		out = append(out, inc)
	}
	return out, rows.Err()
}

// escMember is an open member of a storm group.
type escMember struct {
	id          int64
	check       string
	level       check.Status
	escalations []string
	ackedAt     *time.Time
	ackedBy     string
}

// escGroup is an unresolved storm or service alert group as the sweep sees it.
type escGroup struct {
	id       int64
	kind     string
	openedAt time.Time
	channels []string
	members  []escMember
	// progress is the members' chains per name: the earliest start, the
	// furthest step actually sent (1-based, 0 for none) and when that step
	// was last sent (a repeat when it is the last step).
	firstStart map[string]time.Time
	sentStep   map[string]int
	sentAt     map[string]time.Time
}

func readEscGroup(ctx context.Context, q dbtx, gid int64) (*escGroup, bool, error) {
	g := &escGroup{id: gid, firstStart: map[string]time.Time{}, sentStep: map[string]int{}, sentAt: map[string]time.Time{}}
	var resolved bool
	err := q.QueryRow(ctx, `SELECT kind, resolved_at IS NOT NULL, opened_at, channels FROM alert_groups WHERE id = $1`, gid).
		Scan(&g.kind, &resolved, &g.openedAt, &g.channels)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, fmt.Errorf("read alert group %d: %w", gid, err)
	}
	if (g.kind != groupStorm && g.kind != groupService) || resolved {
		return nil, false, nil
	}
	rows, err := q.Query(ctx, `SELECT id, check_name, level, escalations, acked_at, COALESCE(acked_by, '')
		FROM incidents WHERE group_id = $1 AND resolved_at IS NULL ORDER BY id`, gid)
	if err != nil {
		return nil, false, fmt.Errorf("read members of storm %d: %w", gid, err)
	}
	for rows.Next() {
		var m escMember
		var level int16
		if err := rows.Scan(&m.id, &m.check, &level, &m.escalations, &m.ackedAt, &m.ackedBy); err != nil {
			rows.Close()
			return nil, false, err
		}
		m.level = check.Status(level)
		g.members = append(g.members, m)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, false, err
	}
	// Progress counts the steps members actually sent: a finished chain
	// keeps next_step at its last step, so next_step alone would make the
	// group re-send it.
	prow, err := q.Query(ctx, `WITH m AS (SELECT c.id, c.escalation, c.started_at FROM escalation_chains c
			JOIN incidents i ON i.id = c.incident_id WHERE i.group_id = $1),
		last AS (SELECT DISTINCT ON (m.escalation) m.escalation, s.step, s.at FROM m
			JOIN escalation_sends s ON s.chain_id = m.id ORDER BY m.escalation, s.step DESC, s.at DESC)
		SELECT m.escalation, min(m.started_at), COALESCE(last.step, 0), last.at
		FROM m LEFT JOIN last USING (escalation) GROUP BY m.escalation, last.step, last.at`, gid)
	if err != nil {
		return nil, false, fmt.Errorf("read member chains of storm %d: %w", gid, err)
	}
	defer prow.Close()
	for prow.Next() {
		var name string
		var start time.Time
		var step int
		var at *time.Time
		if err := prow.Scan(&name, &start, &step, &at); err != nil {
			return nil, false, err
		}
		g.firstStart[name], g.sentStep[name] = start, step
		if at != nil {
			g.sentAt[name] = *at
		}
	}
	return g, true, prow.Err()
}

// escalationSweep is one run of EnqueueEscalations.
type escalationSweep struct {
	now       time.Time
	plan      EscalationPlan
	skip      func(check string) bool
	overrides map[string][]config.OnCallOverride
	locked    map[int64]bool // incidents this sweep locked FOR UPDATE
}

// escalationBeforeLock, when set (tests only), runs after the sweep's
// unlocked decisions and before it takes its locks.
var escalationBeforeLock func()

func (sw *escalationSweep) skipped(name string) bool { return sw.skip != nil && sw.skip(name) }

// chainDecision is what the sweep does with one chain of an owner.
type chainDecision struct {
	c     *chain // the chain after the decision; nil when there is nothing to do
	write bool   // c must be saved
	due   bool   // a step is due
	esc   config.Escalation
}

// decideIncident decides every chain of inc. startedAt returns the start of
// a new chain at the given lowest level.
func (sw *escalationSweep) decideIncident(inc escIncident, chains map[string]*chain,
	startedAt func(lowest check.Status) (time.Time, error)) ([]chainDecision, error) {
	var out []chainDecision
	for _, name := range inc.escalations {
		existing := chains[name]
		if existing != nil && existing.doneAt != nil {
			continue
		}
		esc, ok := sw.plan.Escalations[name]
		if !ok || len(esc.Steps) == 0 {
			if existing != nil {
				c := *existing
				c.stop(stopRemoved, "", sw.now)
				out = append(out, chainDecision{c: &c, write: true})
			}
			continue
		}
		lowest := lowestLevel(esc)
		inLevel := inc.level >= lowest
		d := chainDecision{esc: esc}
		if existing == nil {
			if !inLevel {
				continue
			}
			start, err := startedAt(lowest)
			if err != nil {
				return nil, err
			}
			due := start.Add(esc.Steps[0].After.Duration)
			if inc.stormEligibleOpen {
				due = laterOf(due, inc.openedAt.Add(noise.StormSettle))
			}
			d.c = &chain{incidentID: inc.id, name: name, startedAt: start, nextDue: due, channels: []string{}}
			d.write = true
		} else {
			c := *existing
			d.c = &c
		}
		reason := ""
		switch {
		case inc.groupID != 0 && inc.groupActive:
			reason = pauseGroup
		case inc.held != "" || sw.skipped(inc.check):
			reason = pauseHold
		case !inLevel:
			reason = pauseLevel
		}
		changed, due := advance(d.c, esc, reason, sw.now)
		d.write = d.write || changed
		d.due = due
		if d.write || d.due {
			out = append(out, d)
		}
	}
	for name, existing := range chains {
		if existing.doneAt != nil || slices.Contains(inc.escalations, name) {
			continue
		}
		c := *existing
		c.stop(stopRemoved, "", sw.now)
		out = append(out, chainDecision{c: &c, write: true})
	}
	return out, nil
}

// countingAck is the earliest ack of an open member made after the storm
// formed (an older ack does not stop the storm's escalation), or nil.
func (g *escGroup) countingAck() *escMember {
	var best *escMember
	for i := range g.members {
		m := &g.members[i]
		if m.ackedAt == nil || m.ackedAt.Before(g.openedAt) {
			continue
		}
		if best == nil || m.ackedAt.Before(*best.ackedAt) {
			best = m
		}
	}
	return best
}

// decideGroup decides every chain of storm g.
func (sw *escalationSweep) decideGroup(g *escGroup, chains map[string]*chain) []chainDecision {
	var names []string
	var level check.Status
	held := len(g.members) > 0
	carried := map[string]bool{}
	for _, m := range g.members {
		names = append(names, m.escalations...)
		for _, name := range m.escalations {
			carried[name] = true
		}
		level = max(level, m.level)
		if !sw.skipped(m.check) {
			held = false
		}
	}
	for name := range chains {
		names = append(names, name)
	}
	slices.Sort(names)
	names = slices.Compact(names)
	ack := g.countingAck()
	var out []chainDecision
	for _, name := range names {
		existing := chains[name]
		if existing != nil && existing.doneAt != nil {
			continue
		}
		esc, ok := sw.plan.Escalations[name]
		if !ok || len(esc.Steps) == 0 {
			if existing != nil {
				c := *existing
				c.stop(stopRemoved, "", sw.now)
				out = append(out, chainDecision{c: &c, write: true})
			}
			continue
		}
		if ack != nil {
			// A human is on the storm: stop it, or record why it never ran.
			c := chain{groupID: g.id, name: name, startedAt: sw.now, nextDue: sw.now, channels: []string{}}
			if existing != nil {
				c = *existing
			}
			c.stop(stopAcked, ack.ackedBy, sw.now)
			out = append(out, chainDecision{c: &c, write: true})
			continue
		}
		inLevel := level >= lowestLevel(esc)
		d := chainDecision{esc: esc}
		if existing == nil {
			if !inLevel {
				continue
			}
			start, ok := g.firstStart[name]
			if !ok {
				start = g.openedAt
			}
			// Resume after the furthest step a member sent: never re-send it.
			step := min(g.sentStep[name], len(esc.Steps))
			var due time.Time
			switch {
			case step < len(esc.Steps):
				due = start.Add(esc.Steps[step].After.Duration)
			case esc.RepeatLastEvery.Duration == 0:
				continue // members sent every step: nothing left for the storm
			default:
				due = g.sentAt[name].Add(esc.RepeatLastEvery.Duration) // the members' repeat schedule
			}
			if g.kind == groupStorm {
				due = laterOf(due, g.openedAt.Add(noise.StormSettle))
			}
			d.c = &chain{groupID: g.id, name: name, startedAt: start, nextStep: step, nextDue: due, channels: []string{}}
			d.write = true
		} else {
			c := *existing
			d.c = &c
		}
		reason := ""
		switch {
		case held:
			reason = pauseHold
		case !inLevel || !carried[name]:
			// No open member routes to it any more (its carriers resolved):
			// pause like a level dip until one joins again.
			reason = pauseLevel
		}
		changed, due := advance(d.c, esc, reason, sw.now)
		d.write = d.write || changed
		d.due = due
		if d.write || d.due {
			out = append(out, d)
		}
	}
	return out
}

// resolveNotify resolves a step's notify entries at now: channels as is,
// oncall:<rotation> to whoever is on call (after overrides). Unresolvable
// entries are logged and dropped; the result is deduplicated in order.
func (sw *escalationSweep) resolveNotify(entries []string) []string {
	var out []string
	for _, entry := range entries {
		t := config.ParseNotify(entry)
		ch := t.Channel
		if t.Rotation != "" {
			oc, ok := sw.plan.OnCall[t.Rotation]
			if !ok {
				slog.Warn("escalation notify unresolved", "entry", entry, "error", "unknown on-call rotation")
				continue
			}
			shift, err := oc.Effective(sw.overrides[t.Rotation], sw.plan.Channels, sw.now)
			if err != nil {
				slog.Warn("escalation notify unresolved", "entry", entry, "error", err)
				continue
			}
			ch = shift.Channel
		}
		if ch != "" && !slices.Contains(out, ch) {
			out = append(out, ch)
		}
	}
	return out
}

// owner is the incident or storm group whose due chains a send serves.
type owner struct {
	inc      *escIncident
	group    *escGroup
	notified []string        // incidents.channels or alert_groups.channels
	sent     map[string]bool // channels enqueued this sweep
}

// send enqueues the due step of d.c for o, records it and advances the chain.
func (sw *escalationSweep) send(ctx context.Context, tx pgx.Tx, o *owner, d chainDecision) error {
	c, esc := d.c, d.esc
	k := min(c.nextStep, len(esc.Steps)-1)
	repeat := c.nextStep >= len(esc.Steps)
	record := []string{}
	var enqueue []string
	for _, ch := range sw.resolveNotify(esc.Steps[k].Notify) {
		if !sw.plan.Channels[ch] {
			continue
		}
		record = append(record, ch)
		if o.sent[ch] || (esc.Steps[k].After.Duration == 0 && !repeat && slices.Contains(o.notified, ch)) {
			continue // covered (Judgment calls d and m)
		}
		enqueue = append(enqueue, ch)
	}
	for _, ch := range enqueue {
		o.sent[ch] = true
	}
	info := &alert.EscalationInfo{Name: c.name, Step: k + 1, Steps: len(esc.Steps), Repeat: repeat}
	msg := fmt.Sprintf("step %d of %s: %s", k+1, c.name, strings.Join(record, ", "))
	if repeat {
		msg += " (repeat)"
	}
	if o.inc != nil {
		inc := o.inc
		since := c.startedAt
		if inc.announcedAt != nil {
			since = laterOf(since, *inc.announcedAt)
		}
		info.UnackedMS = sw.now.Sub(since).Milliseconds()
		if len(enqueue) > 0 {
			var typ, env, severity string
			if err := tx.QueryRow(ctx, `SELECT type, env, severity FROM checks WHERE name = $1`, inc.check).
				Scan(&typ, &env, &severity); err != nil {
				return fmt.Errorf("load check %q: %w", inc.check, err)
			}
			n := alert.Notification{Event: alert.EventEscalation, IncidentID: inc.id, Check: inc.check, Type: typ,
				Env: env, Severity: severity, Level: inc.level, Message: inc.message, OpenedAt: inc.openedAt,
				At: sw.now, Link: sw.plan.link(inc.id), Escalation: info,
				Intermittent: eval.IsIntermittent(inc.message)}
			if err := insertOutbox(ctx, tx, Incident{ID: inc.id}, alert.EventEscalation, enqueue, n); err != nil {
				return err
			}
		}
		if err := insertEvent(ctx, tx, inc.id, sw.now, string(alert.EventEscalation), inc.level, msg, ""); err != nil {
			return err
		}
	} else {
		g := o.group
		info.UnackedMS = sw.now.Sub(laterOf(c.startedAt, g.openedAt)).Milliseconds()
		if len(enqueue) > 0 {
			n, err := groupNotification(ctx, tx, g.id, alert.EventEscalation, sw.now, sw.plan.GroupLink)
			if err != nil {
				return err
			}
			n.Escalation = info
			if err := insertGroupOutbox(ctx, tx, g.id, alert.EventEscalation, enqueue, n, sw.now); err != nil {
				return err
			}
		}
		for _, m := range g.members {
			if err := insertEvent(ctx, tx, m.id, sw.now, string(alert.EventEscalation), m.level, msg, ""); err != nil {
				return err
			}
		}
	}
	if _, err := tx.Exec(ctx, `INSERT INTO escalation_sends (chain_id, step, repeat, at, channels)
		VALUES ($1, $2, $3, $4, $5)`, c.id, k+1, repeat, sw.now, record); err != nil {
		return fmt.Errorf("record escalation send: %w", err)
	}
	c.channels = unionChannels(c.channels, enqueue)
	switch {
	case !repeat && k+1 < len(esc.Steps):
		c.nextStep = k + 1
		c.nextDue = laterOf(c.nextDue.Add(esc.Gap(k+1)), sw.now)
	case esc.RepeatLastEvery.Duration > 0:
		c.nextStep = len(esc.Steps)
		c.nextDue = sw.now.Add(esc.RepeatLastEvery.Duration)
	default:
		c.stop(stopFinished, "", sw.now)
	}
	return saveChain(ctx, tx, c)
}

// apply saves and sends the decisions of one owner, in escalation-name
// order, and returns how many steps it sent.
func (sw *escalationSweep) apply(ctx context.Context, tx pgx.Tx, o *owner, ds []chainDecision) (int, error) {
	slices.SortFunc(ds, func(a, b chainDecision) int { return cmp.Compare(a.c.name, b.c.name) })
	sent := 0
	for _, d := range ds {
		if d.write || d.c.id == 0 {
			if err := saveChain(ctx, tx, d.c); err != nil {
				return 0, err
			}
		}
		if !d.due {
			continue
		}
		if err := sw.send(ctx, tx, o, d); err != nil {
			return 0, err
		}
		sent++
	}
	return sent, nil
}

// incidentStart returns the start of incident id's new chain at level
// lowest: its first opened or escalated event at or above lowest, else now.
func incidentStart(ctx context.Context, q dbtx, id int64, lowest check.Status, now time.Time) (time.Time, error) {
	var at time.Time
	if err := q.QueryRow(ctx, `SELECT COALESCE((SELECT min(at) FROM incident_events WHERE incident_id = $1
		AND kind IN ('opened', 'escalated') AND level >= $2::smallint), $3::timestamptz)`,
		id, int16(lowest), now).Scan(&at); err != nil {
		return at, fmt.Errorf("read escalation start of incident %d: %w", id, err)
	}
	return at, nil
}

// incidentOwner advances incident id's chains under its lock (taken by the
// caller); it re-reads the incident and locks its chains first.
func (sw *escalationSweep) incidentOwner(ctx context.Context, tx pgx.Tx, id int64) (int, error) {
	incs, err := readEscIncidents(ctx, tx, `i.id = $1`, id)
	if err != nil || len(incs) == 0 {
		return 0, err
	}
	inc := incs[0]
	if inc.acked || inc.resolved {
		return 0, nil // stopped by its own path, or by reconcile
	}
	chains, err := readChains(ctx, tx, "incident_id", []int64{id}, true)
	if err != nil {
		return 0, err
	}
	ds, err := sw.decideIncident(inc, chains[id], func(lowest check.Status) (time.Time, error) {
		return incidentStart(ctx, tx, id, lowest, sw.now)
	})
	if err != nil {
		return 0, err
	}
	return sw.apply(ctx, tx, &owner{inc: &inc, notified: inc.channels, sent: map[string]bool{}}, ds)
}

// groupOwner advances storm gid's chains under its lock (taken by the
// caller); it re-reads the group and locks its chains first.
//
// A member that joined after the unlocked read is not locked by this sweep:
// writing its incident_events row would take a KEY SHARE lock on it while
// this sweep holds the storm, and an ack or resolve of that member holds it
// FOR UPDATE and waits for the storm, a deadlock. The storm is skipped this
// sweep instead; the next sweep reads and locks the new member in order.
func (sw *escalationSweep) groupOwner(ctx context.Context, tx pgx.Tx, gid int64) (int, error) {
	g, ok, err := readEscGroup(ctx, tx, gid)
	if err != nil || !ok {
		return 0, err
	}
	for _, m := range g.members {
		if !sw.locked[m.id] {
			slog.Debug("storm gained a member during the escalation sweep; retrying next sweep", "group", gid, "incident", m.id)
			return 0, nil
		}
	}
	chains, err := readChains(ctx, tx, "group_id", []int64{gid}, true)
	if err != nil {
		return 0, err
	}
	ds := sw.decideGroup(g, chains[gid])
	return sw.apply(ctx, tx, &owner{group: g, notified: g.channels, sent: map[string]bool{}}, ds)
}

// reconcile stops the live chains of acked or resolved incidents and of
// resolved groups that another path left running (Judgment call s), and
// cancels their pending escalation rows.
func (sw *escalationSweep) reconcile(ctx context.Context, tx pgx.Tx) error {
	type orphan struct {
		incident, group int64
		reason, by      string
	}
	rows, err := tx.Query(ctx, `
		SELECT DISTINCT i.id, 0::bigint, CASE WHEN i.acked_at IS NOT NULL THEN 'acked' ELSE 'resolved' END,
			CASE WHEN i.acked_at IS NOT NULL THEN COALESCE(i.acked_by, '') ELSE '' END
		FROM escalation_chains c JOIN incidents i ON i.id = c.incident_id
		WHERE c.done_at IS NULL AND (i.acked_at IS NOT NULL OR i.resolved_at IS NOT NULL)
		UNION
		SELECT DISTINCT 0::bigint, g.id, 'resolved', ''
		FROM escalation_chains c JOIN alert_groups g ON g.id = c.group_id
		WHERE c.done_at IS NULL AND g.resolved_at IS NOT NULL
		ORDER BY 1, 2`)
	if err != nil {
		return fmt.Errorf("read orphan escalation chains: %w", err)
	}
	var orphans []orphan
	for rows.Next() {
		var o orphan
		if err := rows.Scan(&o.incident, &o.group, &o.reason, &o.by); err != nil {
			rows.Close()
			return err
		}
		orphans = append(orphans, o)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	for _, o := range orphans {
		slog.Info("stopping orphan escalation chains", "incident", o.incident, "group", o.group, "reason", o.reason)
		if err := stopChains(ctx, tx, o.incident, o.group, o.reason, o.by, sw.now); err != nil {
			return err
		}
	}
	return nil
}

// warnBadOverrides logs each started override in bad (it names an
// unconfigured channel) once, not on every sweep; an override that is no
// longer bad is forgotten, so it is logged again if it turns bad again.
func (s *Store) warnBadOverrides(bad []config.OnCallOverride) {
	s.warnMu.Lock()
	defer s.warnMu.Unlock()
	warned := make(map[int64]bool, len(bad))
	for _, o := range bad {
		if !s.warnedOverrides[o.ID] {
			slog.Warn("on-call override names an unconfigured channel; paging the scheduled member",
				"rotation", o.Rotation, "override", o.ID, "channel", o.Channel)
		}
		warned[o.ID] = true
	}
	s.warnedOverrides = warned
}

// EnqueueEscalations advances every live chain at now and enqueues the
// due steps, all in one transaction fenced by f (ErrNotLeader when stale,
// writing nothing). skip reports a muted check (nil: none). It returns
// how many steps were sent.
//
// It reads the candidate owners without locks, decides which need a write,
// then locks those incidents (and the open members of those storms) in id
// order, then those storms, and re-reads and re-decides each owner under
// its locks, so concurrent sweeps and acks cannot both act on one step.
// Each owner runs in a savepoint: a failing owner is logged and rolled back
// and the others go on (Judgment call r).
func (s *Store) EnqueueEscalations(ctx context.Context, now time.Time, plan EscalationPlan, skip func(check string) bool, f *Fence) (int, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback(ctx) //nolint:errcheck
	if err := checkFence(ctx, tx, f); err != nil {
		return 0, err
	}
	sw := &escalationSweep{now: now, plan: plan, skip: skip, overrides: map[string][]config.OnCallOverride{}}
	overrides, err := onCallOverridesTx(ctx, tx, now)
	if err != nil {
		return 0, err
	}
	var bad []config.OnCallOverride
	for _, o := range overrides {
		sw.overrides[o.Rotation] = append(sw.overrides[o.Rotation], o)
		if _, ok := plan.OnCall[o.Rotation]; ok && !plan.Channels[o.Channel] && !now.Before(o.StartsAt) {
			bad = append(bad, o)
		}
	}
	s.warnBadOverrides(bad)

	// Decide without locks.
	incs, err := readEscIncidents(ctx, tx, `i.resolved_at IS NULL AND i.acked_at IS NULL AND (i.escalations <> '{}' OR EXISTS (SELECT 1 FROM escalation_chains c WHERE c.incident_id = i.id AND c.done_at IS NULL))`)
	if err != nil {
		return 0, err
	}
	ids := make([]int64, 0, len(incs))
	for _, inc := range incs {
		ids = append(ids, inc.id)
	}
	chains, err := readChains(ctx, tx, "incident_id", ids, false)
	if err != nil {
		return 0, err
	}
	var incOwners []int64
	lock := map[int64]bool{}
	for _, inc := range incs {
		ds, err := sw.decideIncident(inc, chains[inc.id], func(check.Status) (time.Time, error) { return now, nil })
		if err != nil {
			return 0, err
		}
		if len(ds) > 0 {
			incOwners = append(incOwners, inc.id)
			lock[inc.id] = true
		}
	}
	grows, err := tx.Query(ctx, `SELECT g.id FROM alert_groups g WHERE g.kind IN ('storm', 'service') AND g.resolved_at IS NULL
		AND (EXISTS (SELECT 1 FROM incidents i WHERE i.group_id = g.id AND i.resolved_at IS NULL AND i.escalations <> '{}')
			OR EXISTS (SELECT 1 FROM escalation_chains c WHERE c.group_id = g.id AND c.done_at IS NULL))
		ORDER BY g.id`)
	if err != nil {
		return 0, fmt.Errorf("read escalating storms: %w", err)
	}
	gids, err := pgx.CollectRows(grows, pgx.RowTo[int64])
	if err != nil {
		return 0, fmt.Errorf("read escalating storms: %w", err)
	}
	gchains, err := readChains(ctx, tx, "group_id", gids, false)
	if err != nil {
		return 0, err
	}
	var groupOwners []int64
	for _, gid := range gids {
		g, ok, err := readEscGroup(ctx, tx, gid)
		if err != nil {
			return 0, err
		}
		if !ok || len(sw.decideGroup(g, gchains[gid])) == 0 {
			continue
		}
		groupOwners = append(groupOwners, gid)
		for _, m := range g.members {
			lock[m.id] = true // an ack of any member must wait for this sweep
		}
	}

	if escalationBeforeLock != nil {
		escalationBeforeLock()
	}
	// Lock incidents, then storms, in id order, before any chain row (the
	// order of ApplyEvaluation and AckIncident: incident, group, chains).
	sw.locked = lock
	lockIDs := make([]int64, 0, len(lock))
	for id := range lock {
		lockIDs = append(lockIDs, id)
	}
	if len(lockIDs) > 0 {
		if _, err := tx.Exec(ctx, `SELECT 1 FROM (SELECT id FROM incidents WHERE id = ANY($1) ORDER BY id FOR UPDATE) l`,
			lockIDs); err != nil {
			return 0, fmt.Errorf("lock escalating incidents: %w", err)
		}
	}
	if len(groupOwners) > 0 {
		if _, err := tx.Exec(ctx, `SELECT 1 FROM (SELECT id FROM alert_groups WHERE id = ANY($1) ORDER BY id FOR UPDATE) l`,
			groupOwners); err != nil {
			return 0, fmt.Errorf("lock escalating storms: %w", err)
		}
	}

	if err := sw.reconcile(ctx, tx); err != nil {
		return 0, err
	}

	sent := 0
	run := func(incident, group int64, fn func(context.Context, pgx.Tx) (int, error)) error {
		sp, err := tx.Begin(ctx)
		if err != nil {
			return err
		}
		n, err := fn(ctx, sp)
		if err == nil {
			err = sp.Commit(ctx)
		}
		if err != nil {
			if rerr := sp.Rollback(ctx); rerr != nil && !errors.Is(rerr, pgx.ErrTxClosed) {
				return fmt.Errorf("roll back escalation owner: %w", rerr)
			}
			if ctx.Err() != nil {
				return ctx.Err()
			}
			slog.Error("escalation owner failed", "incident", incident, "group", group, "error", err)
			return nil
		}
		sent += n
		return nil
	}
	for _, id := range incOwners {
		if err := run(id, 0, func(ctx context.Context, sp pgx.Tx) (int, error) { return sw.incidentOwner(ctx, sp, id) }); err != nil {
			return 0, err
		}
	}
	for _, gid := range groupOwners {
		if err := run(0, gid, func(ctx context.Context, sp pgx.Tx) (int, error) { return sw.groupOwner(ctx, sp, gid) }); err != nil {
			return 0, err
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return 0, err
	}
	return sent, nil
}

// IncidentEscalations returns the incident's chains, then the chains of
// its storm group (if any), each with its sends in order; [] when none.
func (s *Store) IncidentEscalations(ctx context.Context, incidentID int64) ([]EscalationChain, error) {
	var gid int64
	err := s.pool.QueryRow(ctx, `SELECT COALESCE(group_id, 0) FROM incidents WHERE id = $1`, incidentID).Scan(&gid)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return nil, fmt.Errorf("read incident %d: %w", incidentID, err)
	}
	rows, err := s.pool.Query(ctx, `SELECT `+chainCols+` FROM escalation_chains
		WHERE incident_id = $1 OR group_id = $2 ORDER BY group_id NULLS FIRST, escalation`, incidentID, gid)
	if err != nil {
		return nil, fmt.Errorf("read escalation chains: %w", err)
	}
	out := []EscalationChain{}
	var ids []int64
	for rows.Next() {
		c, err := scanChain(rows)
		if err != nil {
			rows.Close()
			return nil, err
		}
		out = append(out, EscalationChain{ID: c.id, IncidentID: c.incidentID, GroupID: c.groupID, Escalation: c.name,
			StartedAt: c.startedAt, NextStep: c.nextStep, NextDueAt: c.nextDue, PausedAt: c.pausedAt,
			PauseReason: c.pauseReason, DoneAt: c.doneAt, StopReason: c.stopReason, StoppedBy: c.stoppedBy,
			Channels: c.channels, Sends: []EscalationSend{}})
		ids = append(ids, c.id)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if len(ids) == 0 {
		return out, nil
	}
	srows, err := s.pool.Query(ctx, `SELECT chain_id, step, repeat, at, channels FROM escalation_sends
		WHERE chain_id = ANY($1) ORDER BY chain_id, id`, ids)
	if err != nil {
		return nil, fmt.Errorf("read escalation sends: %w", err)
	}
	defer srows.Close()
	byID := map[int64]int{}
	for i, c := range out {
		byID[c.ID] = i
	}
	for srows.Next() {
		var id int64
		var send EscalationSend
		if err := srows.Scan(&id, &send.Step, &send.Repeat, &send.At, &send.Channels); err != nil {
			return nil, err
		}
		if send.Channels == nil {
			send.Channels = []string{}
		}
		i := byID[id]
		out[i].Sends = append(out[i].Sends, send)
	}
	return out, srows.Err()
}

// ActiveEscalationCounts counts live (not done) chains per escalation.
func (s *Store) ActiveEscalationCounts(ctx context.Context) (map[string]int, error) {
	rows, err := s.pool.Query(ctx, `SELECT escalation, count(*) FROM escalation_chains WHERE done_at IS NULL
		GROUP BY escalation`)
	if err != nil {
		return nil, fmt.Errorf("count escalation chains: %w", err)
	}
	defer rows.Close()
	out := map[string]int{}
	for rows.Next() {
		var name string
		var n int
		if err := rows.Scan(&name, &n); err != nil {
			return nil, err
		}
		out[name] = n
	}
	return out, rows.Err()
}
