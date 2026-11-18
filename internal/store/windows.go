package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/brandonmc21/uptight/internal/alert"
	"github.com/brandonmc21/uptight/internal/config"
)

// MaintenanceWindow is an ad-hoc maintenance window: it holds the alerts
// of the checks its Targets select from StartsAt until it ends (EndedAt,
// early or by expiry) or EndsAt.
type MaintenanceWindow struct {
	ID               int64
	Targets          []config.MaintenanceTarget
	Reason           string
	StartsAt, EndsAt time.Time
	CreatedBy        string
	Source           string   // api|ui
	Announce         []string // channel names; empty: no announcements
	CreatedAt        time.Time
	EndedAt          *time.Time
	EndedBy          string // "" while live and after expiry
	Expired          bool
}

// End is EndedAt when set, else EndsAt.
func (w MaintenanceWindow) End() time.Time {
	if w.EndedAt != nil {
		return *w.EndedAt
	}
	return w.EndsAt
}

// ActiveAt reports StartsAt <= at < End() and EndedAt == nil || at < *EndedAt.
func (w MaintenanceWindow) ActiveAt(at time.Time) bool {
	return !at.Before(w.StartsAt) && at.Before(w.End())
}

var (
	// ErrWindowNotFound means no maintenance window has the requested id.
	ErrWindowNotFound = errors.New("maintenance window not found")
	// ErrWindowEnded means the window ended early or reached its end.
	ErrWindowEnded = errors.New("maintenance window has ended")
	// ErrTooManyWindows means the cap of active windows is reached.
	ErrTooManyWindows = errors.New("too many active maintenance windows")
)

// WindowAnnouncement is what one window event queues: Notification to
// each distinct name of Channels (none: nothing is queued).
type WindowAnnouncement struct {
	Channels     []string
	Notification alert.Notification
}

// WindowIncident is an incident of a covered check opened during a window.
type WindowIncident struct {
	ID       int64
	Check    string
	OpenedAt time.Time
	Open     bool // unresolved when the window ended
}

// WindowEndHooks are the server's part of ending a window, run inside the
// ending transaction.
type WindowEndHooks struct {
	// Covered is the names of the checks w's targets cover now.
	Covered func(w MaintenanceWindow) []string
	// Announce builds the end announcement of w (already ended) from the
	// incidents of its covered checks opened in [StartsAt, End()).
	Announce func(w MaintenanceWindow, incs []WindowIncident) WindowAnnouncement
}

// windowLockKey serialises window creates on the active-window cap.
const windowLockKey = `SELECT pg_advisory_xact_lock(hashtext('uptight.maintenance_windows'))`

const windowCols = `id, targets, reason, starts_at, ends_at, created_by, source, announce, created_at,
	ended_at, COALESCE(ended_by, ''), expired`

func scanWindow(row pgx.Row) (MaintenanceWindow, error) {
	var w MaintenanceWindow
	var targets []byte
	if err := row.Scan(&w.ID, &targets, &w.Reason, &w.StartsAt, &w.EndsAt, &w.CreatedBy, &w.Source, &w.Announce,
		&w.CreatedAt, &w.EndedAt, &w.EndedBy, &w.Expired); err != nil {
		return w, err
	}
	if err := json.Unmarshal(targets, &w.Targets); err != nil {
		return w, fmt.Errorf("decode targets of maintenance window %d: %w", w.ID, err)
	}
	if w.Announce == nil {
		w.Announce = []string{}
	}
	w.StartsAt, w.EndsAt, w.CreatedAt = w.StartsAt.UTC(), w.EndsAt.UTC(), w.CreatedAt.UTC()
	if w.EndedAt != nil {
		w.EndedAt = new(w.EndedAt.UTC())
	}
	return w, nil
}

func windowTarget(id int64) string { return strconv.FormatInt(id, 10) }

// CreateMaintenanceWindow stores w (created at w.CreatedAt), queues
// announce(stored row) and writes its maintenance.window.create audit row
// in one transaction fenced by f (nil: unfenced). When maxActive windows
// are already active at w.CreatedAt it returns ErrTooManyWindows; creates
// serialise on an advisory lock, so concurrent ones cannot pass the cap.
func (s *Store) CreateMaintenanceWindow(ctx context.Context, w MaintenanceWindow, maxActive int,
	announce func(MaintenanceWindow) WindowAnnouncement, f *Fence) (MaintenanceWindow, error) {
	if w.Announce == nil {
		w.Announce = []string{}
	}
	targets, err := json.Marshal(w.Targets)
	if err != nil {
		return MaintenanceWindow{}, err
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return MaintenanceWindow{}, err
	}
	defer tx.Rollback(ctx) //nolint:errcheck
	if err := checkFence(ctx, tx, f); err != nil {
		return MaintenanceWindow{}, err
	}
	if _, err := tx.Exec(ctx, windowLockKey); err != nil {
		return MaintenanceWindow{}, fmt.Errorf("lock maintenance windows: %w", err)
	}
	var active int
	if err := tx.QueryRow(ctx, `SELECT count(*) FROM maintenance_windows WHERE ended_at IS NULL AND ends_at > $1`,
		w.CreatedAt).Scan(&active); err != nil {
		return MaintenanceWindow{}, err
	}
	if active >= maxActive {
		return MaintenanceWindow{}, ErrTooManyWindows
	}
	out, err := scanWindow(tx.QueryRow(ctx, `
		INSERT INTO maintenance_windows (targets, reason, starts_at, ends_at, created_by, source, announce, created_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8) RETURNING `+windowCols,
		targets, w.Reason, w.StartsAt, w.EndsAt, w.CreatedBy, w.Source, w.Announce, w.CreatedAt))
	if err != nil {
		return MaintenanceWindow{}, fmt.Errorf("create maintenance window: %w", err)
	}
	if announce != nil {
		if err := insertWindowOutbox(ctx, tx, out.ID, announce(out), w.CreatedAt); err != nil {
			return MaintenanceWindow{}, err
		}
	}
	detail, err := json.Marshal(map[string]any{"targets": out.Targets, "ends_at": out.EndsAt, "reason": out.Reason,
		"announce": out.Announce, "source": out.Source})
	if err != nil {
		return MaintenanceWindow{}, err
	}
	if err := insertAudit(ctx, tx, AuditEntry{At: w.CreatedAt, Actor: out.CreatedBy, Action: "maintenance.window.create",
		TargetKind: "maintenance_window", Target: windowTarget(out.ID), Detail: detail}); err != nil {
		return MaintenanceWindow{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return MaintenanceWindow{}, err
	}
	return out, nil
}

// MaintenanceWindowByID returns window id, or ErrWindowNotFound.
func (s *Store) MaintenanceWindowByID(ctx context.Context, id int64) (MaintenanceWindow, error) {
	w, err := scanWindow(s.pool.QueryRow(ctx, `SELECT `+windowCols+` FROM maintenance_windows WHERE id = $1`, id))
	if errors.Is(err, pgx.ErrNoRows) {
		return MaintenanceWindow{}, ErrWindowNotFound
	}
	return w, err
}

// ActiveMaintenanceWindows returns the windows in force at now, in id order.
func (s *Store) ActiveMaintenanceWindows(ctx context.Context, now time.Time) ([]MaintenanceWindow, error) {
	return s.queryWindows(ctx, `SELECT `+windowCols+` FROM maintenance_windows
		WHERE ended_at IS NULL AND starts_at <= $1 AND ends_at > $1 ORDER BY id`, now)
}

// ListMaintenanceWindows returns, at most limit, the windows that are live
// or ended (early or by expiry) at or after since: the windows active at
// now first, then the rest, each newest first. Listing active windows first
// keeps a long window listed (and endable from the UI) however many short
// windows open and close after it.
func (s *Store) ListMaintenanceWindows(ctx context.Context, since, now time.Time, limit int) ([]MaintenanceWindow, error) {
	return s.queryWindows(ctx, `SELECT `+windowCols+` FROM maintenance_windows
		WHERE COALESCE(ended_at, ends_at) >= $1
		ORDER BY (ended_at IS NULL AND starts_at <= $3 AND ends_at > $3) DESC, id DESC LIMIT $2`, since, limit, now)
}

func (s *Store) queryWindows(ctx context.Context, q string, args ...any) ([]MaintenanceWindow, error) {
	rows, err := s.pool.Query(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []MaintenanceWindow{}
	for rows.Next() {
		w, err := scanWindow(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, w)
	}
	return out, rows.Err()
}

// lockWindow reads window id FOR UPDATE inside tx (ErrWindowNotFound when
// absent).
func lockWindow(ctx context.Context, tx pgx.Tx, id int64) (MaintenanceWindow, error) {
	w, err := scanWindow(tx.QueryRow(ctx, `SELECT `+windowCols+` FROM maintenance_windows WHERE id = $1 FOR UPDATE`, id))
	if errors.Is(err, pgx.ErrNoRows) {
		return MaintenanceWindow{}, ErrWindowNotFound
	}
	return w, err
}

// ChangeMaintenanceWindowEnd moves the end of live window id to end (the
// caller enforces the bounds), queues announce(old, cur) and writes the
// maintenance.window.extend audit row (actor by, at at) in one transaction
// fenced by f. A window that ended, or whose end is at or before at, is
// ErrWindowEnded.
func (s *Store) ChangeMaintenanceWindowEnd(ctx context.Context, id int64, end time.Time, by string, at time.Time,
	announce func(old, cur MaintenanceWindow) WindowAnnouncement, f *Fence) (MaintenanceWindow, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return MaintenanceWindow{}, err
	}
	defer tx.Rollback(ctx) //nolint:errcheck
	if err := checkFence(ctx, tx, f); err != nil {
		return MaintenanceWindow{}, err
	}
	old, err := lockWindow(ctx, tx, id)
	if err != nil {
		return MaintenanceWindow{}, err
	}
	if old.EndedAt != nil || !old.EndsAt.After(at) {
		return MaintenanceWindow{}, ErrWindowEnded
	}
	cur, err := scanWindow(tx.QueryRow(ctx, `UPDATE maintenance_windows SET ends_at = $2 WHERE id = $1
		RETURNING `+windowCols, id, end))
	if err != nil {
		return MaintenanceWindow{}, fmt.Errorf("change maintenance window %d: %w", id, err)
	}
	if announce != nil {
		if err := insertWindowOutbox(ctx, tx, id, announce(old, cur), at); err != nil {
			return MaintenanceWindow{}, err
		}
	}
	detail, err := json.Marshal(map[string]any{"from": old.EndsAt, "to": cur.EndsAt})
	if err != nil {
		return MaintenanceWindow{}, err
	}
	if err := insertAudit(ctx, tx, AuditEntry{At: at, Actor: by, Action: "maintenance.window.extend",
		TargetKind: "maintenance_window", Target: windowTarget(id), Detail: detail}); err != nil {
		return MaintenanceWindow{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return MaintenanceWindow{}, err
	}
	return cur, nil
}

// EndMaintenanceWindow ends live window id at at (ended_by by), queues its
// end announcement (hooks) and writes the maintenance.window.end audit row
// in one transaction fenced by f. A window that already ended, or whose end
// is at or before at (left to the expiry sweep), is returned unchanged with
// ended false, and nothing is written.
func (s *Store) EndMaintenanceWindow(ctx context.Context, id int64, by string, at time.Time, hooks WindowEndHooks,
	f *Fence) (w MaintenanceWindow, ended bool, err error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return MaintenanceWindow{}, false, err
	}
	defer tx.Rollback(ctx) //nolint:errcheck
	if err := checkFence(ctx, tx, f); err != nil {
		return MaintenanceWindow{}, false, err
	}
	w, err = lockWindow(ctx, tx, id)
	if err != nil {
		return MaintenanceWindow{}, false, err
	}
	if w.EndedAt != nil || !w.EndsAt.After(at) {
		return w, false, nil
	}
	w, err = scanWindow(tx.QueryRow(ctx, `UPDATE maintenance_windows SET ended_at = $2, ended_by = $3 WHERE id = $1
		RETURNING `+windowCols, id, at, by))
	if err != nil {
		return MaintenanceWindow{}, false, fmt.Errorf("end maintenance window %d: %w", id, err)
	}
	if err := finishWindow(ctx, tx, w, by, hooks, at); err != nil {
		return MaintenanceWindow{}, false, err
	}
	if err := tx.Commit(ctx); err != nil {
		return MaintenanceWindow{}, false, err
	}
	return w, true, nil
}

// maxExpirePerSweep caps the windows one ExpireMaintenanceWindows ends.
const maxExpirePerSweep = 100

// ExpireMaintenanceWindows ends, in one transaction fenced by f, the live
// windows whose end is at or before now (at most 100, skipping rows another
// transaction holds): ended_at = ends_at, expired, its end announcement
// (hooks) and a maintenance.window.end audit row by "expiry". It returns
// the windows it ended, in id order.
func (s *Store) ExpireMaintenanceWindows(ctx context.Context, now time.Time, hooks WindowEndHooks,
	f *Fence) ([]MaintenanceWindow, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback(ctx) //nolint:errcheck
	if err := checkFence(ctx, tx, f); err != nil {
		return nil, err
	}
	rows, err := tx.Query(ctx, `SELECT id FROM maintenance_windows WHERE ended_at IS NULL AND ends_at <= $1
		ORDER BY id LIMIT $2 FOR UPDATE SKIP LOCKED`, now, maxExpirePerSweep)
	if err != nil {
		return nil, err
	}
	ids, err := pgx.CollectRows(rows, pgx.RowTo[int64])
	if err != nil {
		return nil, err
	}
	out := []MaintenanceWindow{}
	for _, id := range ids {
		w, err := scanWindow(tx.QueryRow(ctx, `UPDATE maintenance_windows SET ended_at = ends_at, expired = true
			WHERE id = $1 RETURNING `+windowCols, id))
		if err != nil {
			return nil, fmt.Errorf("expire maintenance window %d: %w", id, err)
		}
		if err := finishWindow(ctx, tx, w, "expiry", hooks, now); err != nil {
			return nil, err
		}
		out = append(out, w)
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, err
	}
	return out, nil
}

// finishWindow queues the end announcement of w (just ended) and writes its
// maintenance.window.end audit row (actor) inside tx, at now.
func finishWindow(ctx context.Context, tx pgx.Tx, w MaintenanceWindow, actor string, hooks WindowEndHooks, now time.Time) error {
	if hooks.Announce != nil {
		var incs []WindowIncident
		if hooks.Covered != nil {
			var err error
			if incs, err = windowIncidents(ctx, tx, w, hooks.Covered(w)); err != nil {
				return err
			}
		}
		if incs == nil {
			incs = []WindowIncident{}
		}
		if err := insertWindowOutbox(ctx, tx, w.ID, hooks.Announce(w, incs), now); err != nil {
			return err
		}
	}
	detail, err := json.Marshal(map[string]any{"expired": w.Expired})
	if err != nil {
		return err
	}
	return insertAudit(ctx, tx, AuditEntry{At: now, Actor: actor, Action: "maintenance.window.end",
		TargetKind: "maintenance_window", Target: windowTarget(w.ID), Detail: detail})
}

// windowIncidents returns, in id order, the incidents of checks opened in
// [w.StartsAt, w.End()); Open is "unresolved now".
func windowIncidents(ctx context.Context, tx pgx.Tx, w MaintenanceWindow, checks []string) ([]WindowIncident, error) {
	if len(checks) == 0 {
		return []WindowIncident{}, nil
	}
	rows, err := tx.Query(ctx, `SELECT id, check_name, opened_at, resolved_at IS NULL FROM incidents
		WHERE check_name = ANY($1) AND opened_at >= $2 AND opened_at < $3 ORDER BY id`, checks, w.StartsAt, w.End())
	if err != nil {
		return nil, fmt.Errorf("incidents of maintenance window %d: %w", w.ID, err)
	}
	defer rows.Close()
	out := []WindowIncident{}
	for rows.Next() {
		var in WindowIncident
		if err := rows.Scan(&in.ID, &in.Check, &in.OpenedAt, &in.Open); err != nil {
			return nil, err
		}
		in.OpenedAt = in.OpenedAt.UTC()
		out = append(out, in)
	}
	return out, rows.Err()
}

// insertWindowOutbox queues a's notification once to each distinct channel
// of a, owned by window windowID, due at now.
func insertWindowOutbox(ctx context.Context, tx pgx.Tx, windowID int64, a WindowAnnouncement, now time.Time) error {
	if len(a.Channels) == 0 {
		return nil
	}
	payload, err := json.Marshal(a.Notification)
	if err != nil {
		return err
	}
	seen := map[string]bool{}
	for _, ch := range a.Channels {
		if seen[ch] {
			continue
		}
		seen[ch] = true
		if _, err := tx.Exec(ctx, `
			INSERT INTO outbox (maintenance_window_id, channel, event, payload, next_attempt_at, created_at)
			VALUES ($1, $2, $3, $4, $5, $5)`, windowID, ch, string(alert.EventMaintenance), payload, now); err != nil {
			return fmt.Errorf("enqueue maintenance for %q: %w", ch, err)
		}
	}
	return nil
}
