package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"

	"github.com/jackc/pgx/v5"

	"uptight.io/uptight/internal/alert"
	"uptight.io/uptight/internal/check"
	"uptight.io/uptight/internal/noise"
)

// ServiceGroupSpec describes a group_alerts: true service evaluated alongside
// an incident transition.
type ServiceGroupSpec struct {
	Name            string
	Display         string
	Total           int
	MinUp           int
	CriticalMembers []string
}

type serviceOpenMember struct {
	id       int64
	check    string
	level    check.Status
	channels []string
}

func readServiceOpenMembers(ctx context.Context, tx pgx.Tx, gid int64) ([]serviceOpenMember, error) {
	rows, err := tx.Query(ctx, `SELECT id, check_name, level, channels
		FROM incidents WHERE group_id = $1 AND resolved_at IS NULL ORDER BY id`, gid)
	if err != nil {
		return nil, fmt.Errorf("read members of service group %d: %w", gid, err)
	}
	defer rows.Close()
	var out []serviceOpenMember
	for rows.Next() {
		var m serviceOpenMember
		var level int16
		if err := rows.Scan(&m.id, &m.check, &level, &m.channels); err != nil {
			return nil, err
		}
		m.level = check.Status(level)
		out = append(out, m)
	}
	return out, rows.Err()
}

// serviceOpen attaches an unmuted non-intermittent incident to the active
// service alert group of ev.ServiceGroup (creating one if none is open).
// All service alert transitions serialize on alert_groups(gid) after the
// caller's incident lock (preserving the incidents -> alert_groups lock order).
func serviceOpen(ctx context.Context, tx pgx.Tx, inc *Incident, ev Evaluation) (bool, error) {
	spec := ev.ServiceGroup
	if spec == nil || spec.Name == "" || ev.Intermittent {
		return false, nil
	}
	display := spec.Display
	if display == "" {
		display = spec.Name
	}
	var gid int64
	var err error
	for attempt := 0; attempt < 2; attempt++ {
		err = tx.QueryRow(ctx, `SELECT id FROM alert_groups
			WHERE kind = 'service' AND service_name = $1 AND resolved_at IS NULL
			ORDER BY id DESC LIMIT 1 FOR UPDATE`, spec.Name).Scan(&gid)
		if err == nil {
			break
		}
		if !errors.Is(err, pgx.ErrNoRows) {
			return false, fmt.Errorf("lock service group %q: %w", spec.Name, err)
		}
		err = tx.QueryRow(ctx, `
			INSERT INTO alert_groups (kind, check_type, service_name, service_display, service_status, service_total,
				level, channels, opened_at, last_member_at, announced)
			VALUES ('service', '', $1, $2, 'degraded', $3, $4, $5, $6, $6, true)
			ON CONFLICT (service_name) WHERE kind = 'service' AND resolved_at IS NULL DO NOTHING
			RETURNING id`,
			spec.Name, display, max(spec.Total, 1), int16(inc.Level), nonNilStrings(inc.Channels), ev.At).Scan(&gid)
		if err == nil {
			break
		}
		if !errors.Is(err, pgx.ErrNoRows) {
			return false, fmt.Errorf("create service group %q: %w", spec.Name, err)
		}
	}
	if gid == 0 {
		return false, fmt.Errorf("acquire service group %q", spec.Name)
	}
	if *inc, err = scanIncident(tx.QueryRow(ctx, `UPDATE incidents SET group_id = $2, held_event = 'opened',
		announced_at = NULL WHERE id = $1 RETURNING `+incidentCols, inc.ID, gid)); err != nil {
		return false, err
	}
	if err := insertEvent(ctx, tx, inc.ID, ev.At, "grouped", inc.Level, inc.Message, ""); err != nil {
		return false, err
	}
	return true, serviceSyncAndNotify(ctx, tx, gid, ev)
}

// serviceUpdate refreshes an open service group and enqueues or coalesces
// group update notifications when a member's level changes.
func serviceUpdate(ctx context.Context, tx pgx.Tx, gid int64, ev Evaluation) error {
	return serviceSyncAndNotify(ctx, tx, gid, ev)
}

// resolveServiceMember runs under the lock of member inc's service group after
// inc has been marked resolved: it closes the group and notifies RESOLVED when
// no open members remain, otherwise sends/coalesces an update.
func resolveServiceMember(ctx context.Context, tx pgx.Tx, gid int64, ev Evaluation) error {
	return serviceSyncAndNotify(ctx, tx, gid, ev)
}

func serviceSyncAndNotify(ctx context.Context, tx pgx.Tx, gid int64, ev Evaluation) error {
	var svcName, display string
	var storedTotal int
	var channels []string
	if err := tx.QueryRow(ctx, `SELECT service_name, service_display, service_total, channels
		FROM alert_groups WHERE id = $1`, gid).Scan(&svcName, &display, &storedTotal, &channels); err != nil {
		return fmt.Errorf("read service group %d: %w", gid, err)
	}
	members, err := readServiceOpenMembers(ctx, tx, gid)
	if err != nil {
		return err
	}
	if len(members) == 0 {
		if ev.ServiceGroup != nil && ev.ServiceGroup.Name == svcName {
			if ev.ServiceGroup.Display != "" {
				display = ev.ServiceGroup.Display
			}
			if ev.ServiceGroup.Total > 0 {
				storedTotal = ev.ServiceGroup.Total
			}
		}
		if _, err := tx.Exec(ctx, `UPDATE alert_groups
			SET resolved_at = $2, service_status = 'up', service_display = $3, service_total = $4
			WHERE id = $1`, gid, ev.At, display, storedTotal); err != nil {
			return fmt.Errorf("resolve service group %d: %w", gid, err)
		}
		if err := stopChains(ctx, tx, 0, gid, stopResolved, "", ev.At); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `UPDATE outbox SET status = 'cancelled', last_error = 'resolved before send'
			WHERE group_id = $1 AND event = 'updated' AND status = 'pending' AND claim_epoch IS NULL`, gid); err != nil {
			return fmt.Errorf("cancel pending service updates for %d: %w", gid, err)
		}
		if len(channels) > 0 {
			used, err := groupChainChannels(ctx, tx, gid, true)
			if err != nil {
				return err
			}
			channels = unionChannels(channels, used)
		}
		if len(channels) == 0 {
			return nil
		}
		n, err := groupNotification(ctx, tx, gid, alert.EventResolved, ev.At, ev.GroupLink)
		if err != nil {
			return err
		}
		n.Level = check.StatusUp
		if ev.quietOut != nil {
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

	minUp := 0
	var crit []string
	total := max(storedTotal, len(members))
	if ev.ServiceGroup != nil && ev.ServiceGroup.Name == svcName {
		if ev.ServiceGroup.Display != "" {
			display = ev.ServiceGroup.Display
		}
		if ev.ServiceGroup.Total > 0 {
			total = max(ev.ServiceGroup.Total, len(members))
		}
		minUp = ev.ServiceGroup.MinUp
		crit = ev.ServiceGroup.CriticalMembers
	}

	var worst check.Status
	// Retain channels already notified for this open group so recovering or
	// de-escalating members do not strand them without update or resolve
	// alerts; SyncIncidentRoutes resets channels on config reload.
	chUnion := slices.Clone(channels)
	rollupMembers := make([]noise.ServiceMemberStatus, 0, total)
	for _, m := range members {
		worst = max(worst, m.level)
		chUnion = append(chUnion, m.channels...)
		rollupMembers = append(rollupMembers, noise.ServiceMemberStatus{Check: m.check, Status: m.level})
	}
	for len(rollupMembers) < total {
		rollupMembers = append(rollupMembers, noise.ServiceMemberStatus{Status: check.StatusUp})
	}
	rollup := noise.RollupService(minUp, crit, rollupMembers)

	slices.Sort(chUnion)
	chUnion = slices.Compact(chUnion)
	chUnion = nonNilStrings(chUnion)
	if len(chUnion) > 0 {
		used, err := groupChainChannels(ctx, tx, gid, true)
		if err != nil {
			return err
		}
		chUnion = unionChannels(chUnion, used)
	}

	if _, err := tx.Exec(ctx, `UPDATE alert_groups
		SET level = $2, channels = $3, last_member_at = GREATEST(last_member_at, $4),
			service_display = $5, service_status = $6, service_total = $7
		WHERE id = $1`, gid, int16(worst), chUnion, ev.At, display, rollup.Status, total); err != nil {
		return fmt.Errorf("update service group %d: %w", gid, err)
	}

	for _, ch := range chUnion {
		if err := upsertServiceGroupOutbox(ctx, tx, gid, ch, ev); err != nil {
			return err
		}
	}
	return nil
}

// upsertServiceGroupOutbox delivers or coalesces the per-channel service alert:
// channels that have never queued "grouped" receive EventGrouped; channels
// with an unclaimed pending "grouped" or "updated" row have its payload
// refreshed in place; channels whose prior alert was claimed or sent receive
// a new EventUpdated row.
func upsertServiceGroupOutbox(ctx context.Context, tx pgx.Tx, gid int64, channel string, ev Evaluation) error {
	var rowID int64
	var event string
	var coalescable bool
	err := tx.QueryRow(ctx, `SELECT id, event, (status = 'pending' AND claim_epoch IS NULL)
		FROM outbox
		WHERE group_id = $1 AND channel = $2 AND event IN ('grouped', 'updated') AND status <> 'cancelled'
		ORDER BY id DESC LIMIT 1`, gid, channel).Scan(&rowID, &event, &coalescable)
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		n, err := groupNotification(ctx, tx, gid, alert.EventGrouped, ev.At, ev.GroupLink)
		if err != nil {
			return err
		}
		return insertGroupOutbox(ctx, tx, gid, alert.EventGrouped, []string{channel}, n, ev.At)
	case err != nil:
		return fmt.Errorf("check outbox of service group %d for %q: %w", gid, channel, err)
	case coalescable:
		n, err := groupNotification(ctx, tx, gid, alert.Event(event), ev.At, ev.GroupLink)
		if err != nil {
			return err
		}
		payload, err := json.Marshal(n)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `UPDATE outbox SET payload = $2 WHERE id = $1 AND status = 'pending' AND claim_epoch IS NULL`,
			rowID, payload); err != nil {
			return fmt.Errorf("coalesce outbox %d of service group %d: %w", rowID, gid, err)
		}
		return nil
	default:
		n, err := groupNotification(ctx, tx, gid, alert.EventUpdated, ev.At, ev.GroupLink)
		if err != nil {
			return err
		}
		return insertGroupOutbox(ctx, tx, gid, alert.EventUpdated, []string{channel}, n, ev.At)
	}
}

func syncServiceGroupChannels(ctx context.Context, tx pgx.Tx, gid int64, svc *ServiceGroupSpec) error {
	members, err := readServiceOpenMembers(ctx, tx, gid)
	if err != nil {
		return err
	}
	var chans []string
	for _, m := range members {
		chans = append(chans, m.channels...)
	}
	slices.Sort(chans)
	chans = slices.Compact(chans)
	chans = nonNilStrings(chans)
	if len(chans) > 0 {
		used, err := groupChainChannels(ctx, tx, gid, true)
		if err != nil {
			return err
		}
		chans = unionChannels(chans, used)
	}
	if svc != nil {
		display := svc.Display
		if display == "" {
			display = svc.Name
		}
		total := max(svc.Total, len(members))
		rollupMembers := make([]noise.ServiceMemberStatus, 0, total)
		for _, m := range members {
			rollupMembers = append(rollupMembers, noise.ServiceMemberStatus{Check: m.check, Status: m.level})
		}
		for len(rollupMembers) < total {
			rollupMembers = append(rollupMembers, noise.ServiceMemberStatus{Status: check.StatusUp})
		}
		rollup := noise.RollupService(svc.MinUp, svc.CriticalMembers, rollupMembers)
		if _, err := tx.Exec(ctx, `UPDATE alert_groups
			SET channels = $2, service_display = $3, service_status = $4, service_total = $5
			WHERE id = $1 AND kind = 'service' AND resolved_at IS NULL`,
			gid, chans, display, rollup.Status, total); err != nil {
			return fmt.Errorf("sync service group %d: %w", gid, err)
		}
		return nil
	}
	if _, err := tx.Exec(ctx, `UPDATE alert_groups SET channels = $2
		WHERE id = $1 AND kind = 'service' AND resolved_at IS NULL AND channels IS DISTINCT FROM $2`,
		gid, chans); err != nil {
		return fmt.Errorf("sync service group %d channels: %w", gid, err)
	}
	return nil
}

// SyncServiceGroups refreshes active service alert groups' display name,
// member count, and rolled-up status after a config reload under fence f.
func (s *Store) SyncServiceGroups(ctx context.Context, svcs map[string]ServiceGroupSpec, f *Fence) error {
	if len(svcs) == 0 {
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
	rows, err := tx.Query(ctx, `SELECT id, service_name FROM alert_groups
		WHERE kind = 'service' AND resolved_at IS NULL ORDER BY id FOR UPDATE`)
	if err != nil {
		return fmt.Errorf("list unresolved service groups: %w", err)
	}
	type pair struct {
		id  int64
		svc string
	}
	var open []pair
	for rows.Next() {
		var p pair
		if err := rows.Scan(&p.id, &p.svc); err != nil {
			rows.Close()
			return err
		}
		open = append(open, p)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	for _, p := range open {
		spec, ok := svcs[p.svc]
		if !ok {
			if err := syncServiceGroupChannels(ctx, tx, p.id, nil); err != nil {
				return err
			}
			continue
		}
		if err := syncServiceGroupChannels(ctx, tx, p.id, &spec); err != nil {
			return err
		}
	}
	return tx.Commit(ctx)
}
