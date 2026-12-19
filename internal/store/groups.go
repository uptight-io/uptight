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

	"uptight.io/uptight/internal/alert"
	"uptight.io/uptight/internal/check"
	"uptight.io/uptight/internal/eval"
	"uptight.io/uptight/internal/noise"
)

// Kinds of alert_groups rows.
const (
	groupStorm    = "storm"
	groupFlapping = "flapping"
	groupService  = "service"
)

// notInActiveGroup is true for an incident (alias i) that is in no unresolved
// group: a member of an unresolved group gets no reminders and no release.
const notInActiveGroup = `NOT EXISTS (SELECT 1 FROM alert_groups g WHERE g.id = i.group_id AND g.resolved_at IS NULL)`

// groupActive returns the kind of group id and whether it is unresolved.
// Only joining a storm looks at last_member_at; a group stays active, and its
// members stay suppressed, until it resolves.
func groupActive(ctx context.Context, tx pgx.Tx, id int64) (kind string, active bool, err error) {
	err = tx.QueryRow(ctx, `SELECT kind, resolved_at IS NULL FROM alert_groups WHERE id = $1`, id).Scan(&kind, &active)
	if err != nil {
		return "", false, fmt.Errorf("read alert group %d: %w", id, err)
	}
	return kind, active, nil
}

// severityRank orders severities for a group's worst member.
var severityRank = map[string]int{"info": 1, "warning": 2, "critical": 3}

// groupNotification builds the notification of group id for event at at:
// its kind, key and value, level and opened_at, and its member incidents
// (oldest first, at most alert.MaxGroupMembers; Count is the full count).
// Severity is the worst member's.
func groupNotification(ctx context.Context, q dbtx, id int64, event alert.Event, at time.Time, link string) (alert.Notification, error) {
	g := alert.GroupInfo{ID: id, Members: []alert.GroupMember{}}
	n := alert.Notification{Event: event, At: at, Link: link, Group: &g}
	var level int16
	if err := q.QueryRow(ctx, `SELECT kind, check_type, tag_key, tag_value, COALESCE(check_name, ''),
		service_name, service_display, service_status, service_total, level, opened_at
		FROM alert_groups WHERE id = $1`, id).Scan(&g.Kind, &n.Type, &g.Key, &g.Value, &n.Check,
		&g.Service, &g.Display, &g.Status, &g.Total, &level, &n.OpenedAt); err != nil {
		return n, fmt.Errorf("read alert group %d: %w", id, err)
	}
	n.Level = check.Status(level)
	where := `WHERE i.group_id = $1`
	if g.Kind == groupService {
		where = `WHERE i.group_id = $1 AND i.resolved_at IS NULL`
	}
	rows, err := q.Query(ctx, `
		SELECT i.id, i.check_name, i.type, c.env, c.severity, i.level, i.opened_at
		FROM incidents i JOIN checks c ON c.name = i.check_name
		`+where+` ORDER BY i.opened_at, i.id`, id)
	if err != nil {
		return n, err
	}
	defer rows.Close()
	envs := map[string]bool{}
	for rows.Next() {
		var m alert.GroupMember
		var lvl int16
		var mType string
		if err := rows.Scan(&m.IncidentID, &m.Check, &mType, &m.Env, &m.Severity, &lvl, &m.OpenedAt); err != nil {
			return n, err
		}
		if g.Kind == groupService {
			m.Type = mType
		}
		m.Level = check.Status(lvl)
		g.Count++
		envs[m.Env] = true
		if severityRank[m.Severity] > severityRank[n.Severity] {
			n.Severity = m.Severity
		}
		if len(g.Members) < alert.MaxGroupMembers {
			g.Members = append(g.Members, m)
		}
	}
	if err := rows.Err(); err != nil {
		return n, err
	}
	if len(envs) == 1 {
		n.Env = g.Members[0].Env
	}
	return n, nil
}

// insertGroupOutbox enqueues n for group groupID on each channel, due at due.
func insertGroupOutbox(ctx context.Context, tx pgx.Tx, groupID int64, event alert.Event, channels []string, n alert.Notification, due time.Time) error {
	payload, err := json.Marshal(n)
	if err != nil {
		return err
	}
	for _, ch := range channels {
		if _, err := tx.Exec(ctx, `
			INSERT INTO outbox (group_id, channel, event, payload, next_attempt_at, created_at)
			VALUES ($1, $2, $3, $4, $5, $6)`, groupID, ch, string(event), payload, due, n.At); err != nil {
			return fmt.Errorf("enqueue %s of group %d for %q: %w", event, groupID, ch, err)
		}
	}
	return nil
}

// stormOpen runs the storm rules for inc, a new unmuted incident, inside its
// open transaction: inc joins a joinable storm of its type that shares a tag
// value, or forms one with the recent open incidents of its type
// (noise.PickStorm). It reports whether inc is now a storm member, in which
// case its own "opened" must not be enqueued. Opens of one type are
// serialised by an advisory lock, so a burst forms exactly one storm.
func stormOpen(ctx context.Context, tx pgx.Tx, inc *Incident, ev Evaluation) (bool, error) {
	subj := ev.Subject
	if subj.Type == "" || len(subj.Tags) == 0 {
		return false, nil // nothing to share
	}
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtext('uptight-storm:' || $1))`, subj.Type); err != nil {
		return false, fmt.Errorf("lock storms of %q: %w", subj.Type, err)
	}
	joined, err := stormJoin(ctx, tx, inc, ev)
	if err != nil || joined {
		return joined, err
	}
	return stormForm(ctx, tx, inc, ev)
}

// stormJoin adds inc to the oldest joinable storm (unresolved, last member
// within noise.StormWindow) whose tag inc shares. A channel the storm gains
// gets its own "grouped" row; a channel that has one gets nothing.
func stormJoin(ctx context.Context, tx pgx.Tx, inc *Incident, ev Evaluation) (bool, error) {
	rows, err := tx.Query(ctx, `SELECT id, tag_key, tag_value FROM alert_groups
		WHERE kind = 'storm' AND check_type = $1 AND resolved_at IS NULL AND last_member_at > $2 ORDER BY id`,
		ev.Subject.Type, ev.At.Add(-noise.StormWindow))
	if err != nil {
		return false, err
	}
	var gid int64
	for rows.Next() {
		var id int64
		var key, value string
		if err := rows.Scan(&id, &key, &value); err != nil {
			rows.Close()
			return false, err
		}
		if v, ok := ev.Subject.Tags[key]; ok && v == value && gid == 0 {
			gid = id
		}
	}
	rows.Close()
	if err := rows.Err(); err != nil || gid == 0 {
		return false, err
	}

	var openedAt time.Time
	var channels []string
	err = tx.QueryRow(ctx, `UPDATE alert_groups SET last_member_at = GREATEST(last_member_at, $2), level = GREATEST(level, $3),
		channels = ARRAY(SELECT DISTINCT c FROM unnest(channels || $4::text[]) AS c ORDER BY c)
		WHERE id = $1 AND resolved_at IS NULL RETURNING opened_at, channels`,
		gid, ev.At, int16(inc.Level), inc.Channels).Scan(&openedAt, &channels)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil // resolved meanwhile: try to form a new one
	}
	if err != nil {
		return false, fmt.Errorf("join storm %d: %w", gid, err)
	}
	if *inc, err = scanIncident(tx.QueryRow(ctx, `UPDATE incidents SET group_id = $2, held_event = 'opened',
		announced_at = NULL WHERE id = $1 RETURNING `+incidentCols, inc.ID, gid)); err != nil {
		return false, err
	}
	if err := insertEvent(ctx, tx, inc.ID, ev.At, "grouped", inc.Level, inc.Message, ""); err != nil {
		return false, err
	}

	var have []string
	crows, err := tx.Query(ctx, `SELECT DISTINCT channel FROM outbox WHERE group_id = $1 AND event = 'grouped'`, gid)
	if err != nil {
		return false, err
	}
	for crows.Next() {
		var ch string
		if err := crows.Scan(&ch); err != nil {
			crows.Close()
			return false, err
		}
		have = append(have, ch)
	}
	crows.Close()
	if err := crows.Err(); err != nil {
		return false, err
	}
	var missing []string
	for _, ch := range channels {
		if !slices.Contains(have, ch) {
			missing = append(missing, ch)
		}
	}
	if len(missing) == 0 {
		return true, nil
	}
	n, err := groupNotification(ctx, tx, gid, alert.EventGrouped, ev.At, ev.GroupLink)
	if err != nil {
		return false, err
	}
	due := openedAt.Add(noise.StormSettle)
	if ev.At.After(due) {
		due = ev.At
	}
	return true, insertGroupOutbox(ctx, tx, gid, alert.EventGrouped, missing, n, due)
}

// stormForm forms a storm when the open, ungrouped incidents of inc's type
// announced within noise.StormWindow (inc included: a live open, or a held
// open being released) reach noise.StormThreshold on one of
// inc's tags. The members join it, inc's own "opened" is held, and the
// grouped alert is due noise.StormSettle later.
func stormForm(ctx context.Context, tx pgx.Tx, inc *Incident, ev Evaluation) (bool, error) {
	rows, err := tx.Query(ctx, `SELECT id, tags, level, channels FROM incidents
		WHERE type = $1 AND resolved_at IS NULL AND group_id IS NULL AND held_event IS NULL AND announced_at > $2`,
		ev.Subject.Type, ev.At.Add(-noise.StormWindow))
	if err != nil {
		return false, err
	}
	type cand struct {
		level    int16
		channels []string
	}
	var members []noise.Member
	byID := map[int64]cand{}
	for rows.Next() {
		var m noise.Member
		var c cand
		if err := rows.Scan(&m.ID, &m.Tags, &c.level, &c.channels); err != nil {
			rows.Close()
			return false, err
		}
		members = append(members, m)
		byID[m.ID] = c
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return false, err
	}
	key, value, ids, ok := noise.PickStorm(ev.Subject.Tags, members, noise.StormThreshold)
	if !ok {
		return false, nil
	}
	var level int16
	var channels []string
	for _, id := range ids {
		level = max(level, byID[id].level)
		channels = append(channels, byID[id].channels...)
	}
	slices.Sort(channels)
	channels = slices.Compact(channels)
	if channels == nil {
		channels = []string{}
	}

	var gid int64
	if err := tx.QueryRow(ctx, `INSERT INTO alert_groups (kind, check_type, tag_key, tag_value, level, channels,
		opened_at, last_member_at) VALUES ('storm', $1, $2, $3, $4, $5, $6, $6) RETURNING id`,
		ev.Subject.Type, key, value, level, channels, ev.At).Scan(&gid); err != nil {
		return false, fmt.Errorf("form storm: %w", err)
	}
	// Re-checked: a member may have resolved since it was read.
	mrows, err := tx.Query(ctx, `UPDATE incidents SET group_id = $1
		WHERE id = ANY($2) AND resolved_at IS NULL AND group_id IS NULL RETURNING id, level, message`, gid, ids)
	if err != nil {
		return false, err
	}
	type joined struct {
		id    int64
		level int16
		msg   string
	}
	var got []joined
	for mrows.Next() {
		var j joined
		if err := mrows.Scan(&j.id, &j.level, &j.msg); err != nil {
			mrows.Close()
			return false, err
		}
		got = append(got, j)
	}
	mrows.Close()
	if err := mrows.Err(); err != nil {
		return false, err
	}
	slices.SortFunc(got, func(a, b joined) int { return cmp.Compare(a.id, b.id) })
	for _, j := range got {
		if err := insertEvent(ctx, tx, j.id, ev.At, "grouped", check.Status(j.level), j.msg, ""); err != nil {
			return false, err
		}
	}
	if *inc, err = scanIncident(tx.QueryRow(ctx, `UPDATE incidents SET held_event = 'opened', announced_at = NULL
		WHERE id = $1 RETURNING `+incidentCols, inc.ID)); err != nil {
		return false, err
	}
	n, err := groupNotification(ctx, tx, gid, alert.EventGrouped, ev.At, ev.GroupLink)
	if err != nil {
		return false, err
	}
	return true, insertGroupOutbox(ctx, tx, gid, alert.EventGrouped, channels, n, ev.At.Add(noise.StormSettle))
}

// resolveStormMember runs after a member of unresolved storm gid resolved
// (under the group's row lock): when no member is left open it resolves the
// storm, stops the storm's escalation chains and enqueues its "resolved" on
// every group channel and every channel an escalation of the storm or of a
// member actually reached.
func resolveStormMember(ctx context.Context, tx pgx.Tx, gid int64, ev Evaluation) error {
	var left int
	if err := tx.QueryRow(ctx, `SELECT count(*) FROM incidents WHERE group_id = $1 AND resolved_at IS NULL`, gid).Scan(&left); err != nil {
		return err
	}
	if left > 0 {
		return nil
	}
	var channels []string
	if err := tx.QueryRow(ctx, `UPDATE alert_groups SET resolved_at = $2 WHERE id = $1 RETURNING channels`, gid, ev.At).
		Scan(&channels); err != nil {
		return fmt.Errorf("resolve storm %d: %w", gid, err)
	}
	if err := stopChains(ctx, tx, 0, gid, stopResolved, "", ev.At); err != nil {
		return err
	}
	if len(channels) > 0 {
		used, err := groupChainChannels(ctx, tx, gid, true)
		if err != nil {
			return err
		}
		channels = unionChannels(channels, used)
	}
	n, err := groupNotification(ctx, tx, gid, alert.EventResolved, ev.At, ev.GroupLink)
	if err != nil {
		return err
	}
	if ev.quietOut != nil {
		if len(channels) == 0 {
			return nil
		}
		ids, items, err := groupQuietItems(ctx, tx, gid)
		if err != nil {
			return err
		}
		*ev.quietOut = append(*ev.quietOut, quietEntry{
			groupID: gid, memberIncidentIDs: ids, items: items, channels: channels, single: n,
		})
		return nil
	}
	return insertGroupOutbox(ctx, tx, gid, alert.EventResolved, channels, n, ev.At)
}

// Flapping notification texts.
var (
	flappingMessage = fmt.Sprintf("%d changes in %s; notifications paused until stable for %s",
		eval.FlapChanges+1, alert.FormatDuration(eval.FlapWindow), alert.FormatDuration(eval.FlapQuiet))
	stableMessage = fmt.Sprintf("No state change for %s; notifications resumed", alert.FormatDuration(eval.FlapQuiet))
)

// activeFlapGroup is the check's unresolved flapping group, locked when lock
// is true; ok is false when there is none.
func activeFlapGroup(ctx context.Context, tx pgx.Tx, name string, lock bool) (id int64, announced bool, channels []string, ok bool, err error) {
	q := `SELECT id, announced, channels FROM alert_groups
		WHERE kind = 'flapping' AND check_name = $1 AND resolved_at IS NULL ORDER BY id DESC LIMIT 1`
	if lock {
		q += ` FOR UPDATE`
	}
	err = tx.QueryRow(ctx, q, name).Scan(&id, &announced, &channels)
	if errors.Is(err, pgx.ErrNoRows) {
		return 0, false, nil, false, nil
	}
	if err != nil {
		return 0, false, nil, false, fmt.Errorf("read flapping group of %q: %w", name, err)
	}
	return id, announced, channels, true, nil
}

// openIncidentFor locks and returns name's open incident; ok is false when it
// has none.
func openIncidentFor(ctx context.Context, tx pgx.Tx, name string) (Incident, bool, error) {
	inc, err := scanIncident(tx.QueryRow(ctx, `SELECT `+incidentCols+` FROM incidents
		WHERE check_name = $1 AND resolved_at IS NULL FOR UPDATE`, name))
	if errors.Is(err, pgx.ErrNoRows) {
		return Incident{}, false, nil
	}
	if err != nil {
		return Incident{}, false, err
	}
	return inc, true, nil
}

// flapStart runs before the action of the result that starts ev's check
// flapping: it forms the check's flapping group (level and channels cover the
// open incident too, since a recovery's route can miss the channels that got
// the DOWN) and makes the open incident a member, unless that incident is in
// another unresolved group (a storm keeps its member). A flapping group the
// check left unresolved is resolved first, so a check has at most one.
func flapStart(ctx context.Context, tx pgx.Tx, ev Evaluation) (int64, error) {
	name := ev.Subject.Check
	if _, err := tx.Exec(ctx, `UPDATE alert_groups SET resolved_at = $2
		WHERE kind = 'flapping' AND check_name = $1 AND resolved_at IS NULL`, name, ev.At); err != nil {
		return 0, fmt.Errorf("resolve stale flapping group of %q: %w", name, err)
	}
	inc, open, err := openIncidentFor(ctx, tx, name)
	if err != nil {
		return 0, err
	}
	level := ev.State.Status
	channels := slices.Clone(ev.Route.Channels)
	if open {
		level = check.Worst(level, inc.Level)
		channels = append(channels, inc.Channels...)
	}
	slices.Sort(channels)
	channels = slices.Compact(channels)
	if channels == nil {
		channels = []string{}
	}
	var gid int64
	// announced is set here, before the action, so a member resolved by this
	// same result knows the group speaks for it; announceFlap enqueues the
	// rows after the action.
	if err := tx.QueryRow(ctx, `INSERT INTO alert_groups (kind, check_type, check_name, level, channels,
		opened_at, last_member_at, announced) VALUES ('flapping', $1, $2, $3, $4, $5, $5, $6) RETURNING id`,
		ev.Subject.Type, name, int16(level), channels, ev.At, !ev.Muted).Scan(&gid); err != nil {
		return 0, fmt.Errorf("form flapping group of %q: %w", name, err)
	}
	if !open {
		return gid, nil
	}
	if inc.GroupID != 0 {
		_, active, err := groupActive(ctx, tx, inc.GroupID)
		if err != nil || active {
			return gid, err
		}
	}
	if _, err := tx.Exec(ctx, `UPDATE incidents SET group_id = $2 WHERE id = $1`, inc.ID, gid); err != nil {
		return 0, err
	}
	if err := adoptChainChannels(ctx, tx, gid, inc.ID); err != nil {
		return 0, err
	}
	return gid, insertEvent(ctx, tx, inc.ID, ev.At, "flapping", inc.Level, inc.Message, "")
}

// adoptChainChannels adds the channels member incidentID's escalation
// chains reached to flapping group gid's channels: an announced flapping
// group's member resolves silently and the group's "stable" goes only to
// the group's channels, which must include everyone the escalation paged.
func adoptChainChannels(ctx context.Context, tx pgx.Tx, gid, incidentID int64) error {
	used, err := chainChannels(ctx, tx, incidentID, 0)
	if err != nil || len(used) == 0 {
		return err
	}
	if _, err := tx.Exec(ctx, `UPDATE alert_groups
		SET channels = ARRAY(SELECT DISTINCT c FROM unnest(channels || $2::text[]) AS c ORDER BY c) WHERE id = $1`,
		gid, used); err != nil {
		return fmt.Errorf("add escalation channels to flapping group %d: %w", gid, err)
	}
	return nil
}

// flapJoin makes inc, just opened while its check flaps, a held member of the
// check's flapping group. It reports false when the check has no unresolved
// flapping group (inc then opens as usual).
//
// When ev is unmuted and the group was never announced (its start was muted),
// this open announces it: receivers hear "flapping" once, as after an
// unmuted start, instead of nothing until the flap ends.
func flapJoin(ctx context.Context, tx pgx.Tx, inc *Incident, ev Evaluation) (bool, error) {
	gid, _, _, ok, err := activeFlapGroup(ctx, tx, inc.Check, false)
	if err != nil || !ok {
		return false, err
	}
	if *inc, err = scanIncident(tx.QueryRow(ctx, `UPDATE incidents SET group_id = $2, held_event = 'opened',
		announced_at = NULL WHERE id = $1 RETURNING `+incidentCols, inc.ID, gid)); err != nil {
		return false, err
	}
	if err := adoptChainChannels(ctx, tx, gid, inc.ID); err != nil {
		return false, err
	}
	if err := insertEvent(ctx, tx, inc.ID, ev.At, "flapping", inc.Level, inc.Message, ""); err != nil {
		return false, err
	}
	if !ev.Muted {
		if _, err := announcePendingFlap(ctx, tx, gid, *inc, ev); err != nil {
			return false, err
		}
	}
	return true, nil
}

// announcePendingFlap announces flapping group gid if its start was muted and
// it is still unannounced and unresolved: it marks it announced, widens its
// level and channels to cover member inc, and enqueues its "flapping". It
// reports whether it announced. An announced group is left alone, so the
// group is announced at most once.
func announcePendingFlap(ctx context.Context, tx pgx.Tx, gid int64, inc Incident, ev Evaluation) (bool, error) {
	channels := nonNilStrings(inc.Channels)
	var id int64
	err := tx.QueryRow(ctx, `UPDATE alert_groups SET announced = true, level = GREATEST(level, $2),
		channels = CASE WHEN $4 THEN $3::text[] ELSE ARRAY(SELECT DISTINCT c FROM unnest(channels || $3::text[]) AS c ORDER BY c) END
		WHERE id = $1 AND kind = 'flapping' AND NOT announced AND resolved_at IS NULL RETURNING id`,
		gid, int16(inc.Level), channels, ev.HasRoute).Scan(&id)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("announce flapping group %d: %w", gid, err)
	}
	return true, announceFlap(ctx, tx, gid, ev)
}

// AnnounceFlapping announces the unannounced flapping group of check (one
// whose start was muted) once the check is unmuted while it still has an
// open member incident: the release sweep calls it for every flapping check
// that is no longer muted, so a check that started flapping inside a mute or
// maintenance window and is still down when it ends is alerted then. It
// reports whether it announced, and returns ErrNotLeader when f (non-nil) is
// stale.
func (s *Store) AnnounceFlapping(ctx context.Context, check string, at time.Time, groupLink string, f *Fence) (bool, error) {
	return s.AnnounceFlappingRouted(ctx, check, at, groupLink, nil, f)
}

// AnnounceFlappingRouted is AnnounceFlapping using route (when non-nil) as the
// live alert route instead of the channels stored when the incident opened.
func (s *Store) AnnounceFlappingRouted(ctx context.Context, check string, at time.Time, groupLink string, route *alert.Route, f *Fence) (bool, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return false, err
	}
	defer tx.Rollback(ctx) //nolint:errcheck
	if err := checkFence(ctx, tx, f); err != nil {
		return false, err
	}
	gid, announced, _, ok, err := activeFlapGroup(ctx, tx, check, true)
	if err != nil || !ok || announced {
		return false, err
	}
	inc, open, err := openIncidentFor(ctx, tx, check)
	if err != nil || !open || inc.GroupID != gid {
		return false, err
	}
	ev := Evaluation{Subject: alert.Subject{Check: check}, At: at, GroupLink: groupLink}
	if route != nil {
		chans := nonNilStrings(route.Channels)
		escs := nonNilStrings(route.Escalations)
		if inc, err = scanIncident(tx.QueryRow(ctx, `UPDATE incidents SET channels = $2, remind_every = $3, escalations = $4
			WHERE id = $1 RETURNING `+incidentCols, inc.ID, chans, intervalOf(route.RemindEvery), escs)); err != nil {
			return false, err
		}
		if err := stopRemovedChains(ctx, tx, inc.ID, escs, at); err != nil {
			return false, err
		}
		ev.HasRoute = true
	}
	done, err := announcePendingFlap(ctx, tx, gid, inc, ev)
	if err != nil || !done {
		return false, err
	}
	if err := tx.Commit(ctx); err != nil {
		return false, err
	}
	return true, nil
}

// flapNotification is group gid's event notification about ev's check, at
// level, with the check's type, env and severity.
func flapNotification(ctx context.Context, tx pgx.Tx, gid int64, event alert.Event, ev Evaluation, level check.Status, msg string) (alert.Notification, error) {
	n, err := groupNotification(ctx, tx, gid, event, ev.At, ev.GroupLink)
	if err != nil {
		return n, err
	}
	subj := ev.Subject
	if subj.Type == "" {
		if err := tx.QueryRow(ctx, `SELECT type, env, severity FROM checks WHERE name = $1`, subj.Check).
			Scan(&subj.Type, &subj.Env, &subj.Severity); err != nil {
			return n, fmt.Errorf("load check %q: %w", subj.Check, err)
		}
	}
	n.Check, n.Type, n.Env, n.Severity = subj.Check, subj.Type, subj.Env, subj.Severity
	n.Level, n.Message = level, msg
	return n, nil
}

// announceFlap enqueues flapping group gid's "flapping" on every group
// channel at the group's level (flapStart already marked it announced).
func announceFlap(ctx context.Context, tx pgx.Tx, gid int64, ev Evaluation) error {
	var channels []string
	var level int16
	if err := tx.QueryRow(ctx, `SELECT channels, level FROM alert_groups WHERE id = $1`, gid).
		Scan(&channels, &level); err != nil {
		return fmt.Errorf("announce flapping group %d: %w", gid, err)
	}
	n, err := flapNotification(ctx, tx, gid, alert.EventFlapping, ev, check.Status(level), flappingMessage)
	if err != nil {
		return err
	}
	return insertGroupOutbox(ctx, tx, gid, alert.EventFlapping, channels, n, ev.At)
}

// flapEnd runs after the result that ends ev's check flapping: it resolves
// the check's flapping group and tells receivers what is true now. After an
// announced start the check gets "stable": on the open member at its level
// when unmuted (a muted member's hold is left to the release sweep), else on
// the group at UP, or at the level of an open incident another group speaks
// for, even while muted, as resolves are. A never-announced group (its start
// was muted and nothing announced it since) never sends "stable": an unmuted
// member's held event is released, as ReleaseIncident does.
func flapEnd(ctx context.Context, tx pgx.Tx, ev Evaluation) error {
	name := ev.Subject.Check
	gid, announced, channels, ok, err := activeFlapGroup(ctx, tx, name, true)
	if err != nil || !ok {
		return err
	}
	if _, err := tx.Exec(ctx, `UPDATE alert_groups SET resolved_at = $2 WHERE id = $1`, gid, ev.At); err != nil {
		return fmt.Errorf("resolve flapping group %d: %w", gid, err)
	}
	inc, open, err := openIncidentFor(ctx, tx, name)
	if err != nil {
		return err
	}
	member := open && inc.GroupID == gid
	switch {
	case announced && !member:
		// Good news receivers heard "flapping" about: sent even while muted,
		// as resolves are, unless live alert rules silenced the check.
		if ev.HasRoute && len(ev.Route.Channels) == 0 {
			channels = nil
		}
		level := check.StatusUp
		if open {
			level = inc.Level
		}
		msg := stableMessage
		if ev.ResolveReason != "" {
			msg = ev.ResolveReason // the check was retired or orphaned, not quiet
		}
		n, err := flapNotification(ctx, tx, gid, alert.EventStable, ev, level, msg)
		if err != nil {
			return err
		}
		if ev.quietOut != nil {
			if len(channels) == 0 {
				return nil
			}
			var ids []int64
			if ev.resolvedID > 0 {
				ids = []int64{ev.resolvedID}
			}
			*ev.quietOut = append(*ev.quietOut, quietEntry{
				groupID:           gid,
				memberIncidentIDs: ids,
				items: []alert.QuietResolveItem{{
					IncidentID: ev.resolvedID, Check: n.Check, Type: n.Type,
					Env: n.Env, Severity: n.Severity, Reason: msg,
				}},
				channels: channels,
				single:   n,
			})
			return nil
		}
		return insertGroupOutbox(ctx, tx, gid, alert.EventStable, channels, n, ev.At)
	case ev.Muted:
		return nil // a held member is released once the mute ends
	case announced && member:
		if inc, err = scanIncident(tx.QueryRow(ctx, `UPDATE incidents SET held_event = NULL, last_notified_at = $2
			WHERE id = $1 RETURNING `+incidentCols, inc.ID, ev.At)); err != nil {
			return err
		}
		if err := insertEvent(ctx, tx, inc.ID, ev.At, "stable", inc.Level, inc.Message, ""); err != nil {
			return err
		}
		live := inc.Channels
		if ev.HasRoute && ev.Action.Kind == eval.ActNone {
			live = ev.Route.Channels
		}
		// Everyone the incident's escalation reached heard "flapping" (the
		// group adopted those channels), so they hear "stable" too (unless
		// live rules silenced the check).
		var stableChans []string
		if !ev.HasRoute || len(live) > 0 {
			used, err := chainChannels(ctx, tx, inc.ID, 0)
			if err != nil {
				return err
			}
			stableChans = unionChannels(live, used)
		}
		return enqueue(ctx, tx, inc, ev, alert.EventStable, stableChans, inc.Message, nil)
	case member && inc.HeldEvent != "":
		live := inc.Channels
		if ev.HasRoute && ev.Action.Kind == eval.ActNone {
			live = ev.Route.Channels
		}
		if err := enqueue(ctx, tx, inc, ev, alert.Event(inc.HeldEvent), live, inc.Message, nil); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `UPDATE incidents SET held_event = NULL, last_notified_at = $2,
			announced_at = CASE WHEN held_event = 'opened' THEN $2 ELSE announced_at END WHERE id = $1`,
			inc.ID, ev.At); err != nil {
			return err
		}
		return insertEvent(ctx, tx, inc.ID, ev.At, "released", inc.Level, inc.Message, "")
	}
	return nil
}
