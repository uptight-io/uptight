package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// UIObject is a config object created through the web UI. Secrets is
// write-only: it is not a column and only feeds the audit detail.
type UIObject struct {
	ID                                                      int64
	Kind, Name, Spec                                        string
	Version                                                 int
	CreatedBy, UpdatedBy                                    string
	CreatedAt, UpdatedAt                                    time.Time
	RetiredAt                                               *time.Time
	RetiredBy, RetiredReason, SupersededFile, SupersededRev string
	NoticeDismissedAt                                       *time.Time
	Secrets                                                 []string
}

var (
	ErrUIObjectNotFound = errors.New("config object not found")
	ErrUIObjectExists   = errors.New("config object already exists")
	ErrVersionConflict  = errors.New("object changed since you opened it")
)

const uiCols = `id, kind, name, spec, version, created_by, created_at, updated_by, updated_at,
	retired_at, COALESCE(retired_by, ''), COALESCE(retired_reason, ''),
	COALESCE(superseded_file, ''), COALESCE(superseded_rev, ''), notice_dismissed_at`

func scanUI(row pgx.Row) (UIObject, error) {
	var o UIObject
	err := row.Scan(&o.ID, &o.Kind, &o.Name, &o.Spec, &o.Version, &o.CreatedBy, &o.CreatedAt, &o.UpdatedBy, &o.UpdatedAt,
		&o.RetiredAt, &o.RetiredBy, &o.RetiredReason, &o.SupersededFile, &o.SupersededRev, &o.NoticeDismissedAt)
	return o, err
}

func collectUI(rs pgx.Rows) ([]UIObject, error) {
	defer rs.Close()
	out := []UIObject{}
	for rs.Next() {
		o, err := scanUI(rs)
		if err != nil {
			return nil, err
		}
		out = append(out, o)
	}
	return out, rs.Err()
}

func versionDetail(version int, secrets []string) json.RawMessage {
	d := map[string]any{"version": version}
	if len(secrets) > 0 {
		d["secrets"] = secrets
	}
	b, _ := json.Marshal(d)
	return b
}

// CreateUIObject inserts a live object at version 1 and audits config.create.
// A non-nil f fences the write (ErrNotLeader when stale).
func (s *Store) CreateUIObject(ctx context.Context, o UIObject, f *Fence) (UIObject, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return UIObject{}, err
	}
	defer tx.Rollback(ctx) //nolint:errcheck
	if err := checkFence(ctx, tx, f); err != nil {
		return UIObject{}, err
	}
	out, err := scanUI(tx.QueryRow(ctx, `
		INSERT INTO ui_objects (kind, name, spec, version, created_by, created_at, updated_by, updated_at)
		VALUES ($1, $2, $3, 1, $4, $5, $4, $5) RETURNING `+uiCols, o.Kind, o.Name, o.Spec, o.CreatedBy, o.CreatedAt))
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) && pgErr.Code == "23505" {
		return UIObject{}, ErrUIObjectExists
	}
	if err != nil {
		return UIObject{}, fmt.Errorf("create ui object: %w", err)
	}
	if err := insertAudit(ctx, tx, AuditEntry{At: o.CreatedAt, Actor: o.CreatedBy, Action: "config.create",
		TargetKind: o.Kind, Target: o.Name, Detail: versionDetail(1, o.Secrets)}); err != nil {
		return UIObject{}, err
	}
	return out, tx.Commit(ctx)
}

// UpdateUIObject replaces the spec of the live object when o.Version is still
// current, and audits config.update. A non-nil f fences the write.
func (s *Store) UpdateUIObject(ctx context.Context, o UIObject, f *Fence) (UIObject, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return UIObject{}, err
	}
	defer tx.Rollback(ctx) //nolint:errcheck
	if err := checkFence(ctx, tx, f); err != nil {
		return UIObject{}, err
	}
	out, err := scanUI(tx.QueryRow(ctx, `
		UPDATE ui_objects SET spec = $4, version = version + 1, updated_by = $5, updated_at = $6
		WHERE kind = $1 AND name = $2 AND version = $3 AND retired_at IS NULL
		RETURNING `+uiCols, o.Kind, o.Name, o.Version, o.Spec, o.UpdatedBy, o.UpdatedAt))
	if errors.Is(err, pgx.ErrNoRows) {
		var live bool
		if qerr := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM ui_objects WHERE kind = $1 AND name = $2 AND retired_at IS NULL)`,
			o.Kind, o.Name).Scan(&live); qerr != nil {
			return UIObject{}, qerr
		}
		if live {
			return UIObject{}, ErrVersionConflict
		}
		return UIObject{}, ErrUIObjectNotFound
	}
	if err != nil {
		return UIObject{}, fmt.Errorf("update ui object: %w", err)
	}
	if err := insertAudit(ctx, tx, AuditEntry{At: o.UpdatedAt, Actor: o.UpdatedBy, Action: "config.update",
		TargetKind: o.Kind, Target: o.Name, Detail: versionDetail(o.Version, o.Secrets)}); err != nil {
		return UIObject{}, err
	}
	return out, tx.Commit(ctx)
}

// DeleteUIObject soft-deletes the live object and audits config.delete. A
// non-nil f fences the write.
func (s *Store) DeleteUIObject(ctx context.Context, kind, name, by string, at time.Time, f *Fence) error {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx) //nolint:errcheck
	if err := checkFence(ctx, tx, f); err != nil {
		return err
	}
	tag, err := tx.Exec(ctx, `
		UPDATE ui_objects SET retired_at = $3, retired_by = $4, retired_reason = 'deleted'
		WHERE kind = $1 AND name = $2 AND retired_at IS NULL`, kind, name, at, by)
	if err != nil {
		return fmt.Errorf("delete ui object: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return ErrUIObjectNotFound
	}
	if err := insertAudit(ctx, tx, AuditEntry{At: at, Actor: by, Action: "config.delete", TargetKind: kind, Target: name}); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

// UIRevert describes one UI write to undo after its applyUI failed.
type UIRevert struct {
	Action    string
	Cur, Prev UIObject
	By        string
	At        time.Time
	Cause     string
}

// RevertUIObject undoes one UI write in a single transaction and audits it
// with detail {"error": Cause, "reverted": true}. It returns
// ErrUIObjectNotFound, changing nothing, when no row matches.
func (s *Store) RevertUIObject(ctx context.Context, r UIRevert) error {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx) //nolint:errcheck
	var tag pgconn.CommandTag
	kind, name := r.Cur.Kind, r.Cur.Name
	switch r.Action {
	case "config.create":
		tag, err = tx.Exec(ctx, `DELETE FROM ui_objects WHERE id = $1 AND version = 1 AND retired_at IS NULL`, r.Cur.ID)
	case "config.update":
		tag, err = tx.Exec(ctx, `
			UPDATE ui_objects SET spec = $2, version = $3, updated_by = $4, updated_at = $5
			WHERE id = $1 AND version = $6 AND retired_at IS NULL`,
			r.Cur.ID, r.Prev.Spec, r.Prev.Version, r.Prev.UpdatedBy, r.Prev.UpdatedAt, r.Cur.Version)
	case "config.delete":
		kind, name = r.Prev.Kind, r.Prev.Name
		tag, err = tx.Exec(ctx, `
			UPDATE ui_objects SET retired_at = NULL, retired_by = NULL, retired_reason = NULL
			WHERE id = $1 AND retired_reason = 'deleted'`, r.Prev.ID)
	default:
		return fmt.Errorf("revert ui object: unknown action %q", r.Action)
	}
	if err != nil {
		return fmt.Errorf("revert ui object: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return ErrUIObjectNotFound
	}
	detail, _ := json.Marshal(map[string]any{"error": r.Cause, "reverted": true})
	if err := insertAudit(ctx, tx, AuditEntry{At: r.At, Actor: r.By, Action: r.Action, TargetKind: kind, Target: name, Detail: detail}); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

// UIObject returns the live object of a kind and name.
func (s *Store) UIObject(ctx context.Context, kind, name string) (UIObject, error) {
	o, err := scanUI(s.pool.QueryRow(ctx, `SELECT `+uiCols+` FROM ui_objects WHERE kind = $1 AND name = $2 AND retired_at IS NULL`, kind, name))
	if errors.Is(err, pgx.ErrNoRows) {
		return UIObject{}, ErrUIObjectNotFound
	}
	return o, err
}

// ListUIObjects returns live objects in creation order; kind "" means all.
func (s *Store) ListUIObjects(ctx context.Context, kind string) ([]UIObject, error) {
	rs, err := s.pool.Query(ctx, `SELECT `+uiCols+` FROM ui_objects WHERE retired_at IS NULL AND ($1 = '' OR kind = $1) ORDER BY id`, kind)
	if err != nil {
		return nil, err
	}
	return collectUI(rs)
}

// Supersede names a UI object that a git file now defines.
type Supersede struct{ Kind, Name, File string }

// RetireUIObjectsForGit retires the live UI objects that git now owns, with a
// notice and one audit row each. It returns only the rows it changed. A
// non-nil f fences the write.
func (s *Store) RetireUIObjectsForGit(ctx context.Context, sup []Supersede, revision string, at time.Time, f *Fence) ([]UIObject, error) {
	out := []UIObject{}
	if len(sup) == 0 {
		return out, nil
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback(ctx) //nolint:errcheck
	if err := checkFence(ctx, tx, f); err != nil {
		return nil, err
	}
	for _, x := range sup {
		o, err := scanUI(tx.QueryRow(ctx, `
			UPDATE ui_objects SET retired_at = $3, retired_by = 'git', retired_reason = 'git',
				superseded_file = $4, superseded_rev = $5
			WHERE kind = $1 AND name = $2 AND retired_at IS NULL
			RETURNING `+uiCols, x.Kind, x.Name, at, x.File, revision))
		if errors.Is(err, pgx.ErrNoRows) {
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("retire ui object: %w", err)
		}
		detail, _ := json.Marshal(map[string]string{"file": x.File, "revision": revision})
		if err := insertAudit(ctx, tx, AuditEntry{At: at, Actor: "git", Action: "config.retired_by_git",
			TargetKind: x.Kind, Target: x.Name, Detail: detail}); err != nil {
			return nil, err
		}
		out = append(out, o)
	}
	return out, tx.Commit(ctx)
}

// PendingNotices returns objects retired by git whose notice is not dismissed,
// newest first.
func (s *Store) PendingNotices(ctx context.Context) ([]UIObject, error) {
	rs, err := s.pool.Query(ctx, `SELECT `+uiCols+` FROM ui_objects
		WHERE retired_reason = 'git' AND notice_dismissed_at IS NULL ORDER BY retired_at DESC, id DESC`)
	if err != nil {
		return nil, err
	}
	return collectUI(rs)
}

// DismissNotice dismisses a pending notice and audits notice.dismiss.
func (s *Store) DismissNotice(ctx context.Context, id int64, by string, at time.Time) error {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx) //nolint:errcheck
	var kind, name string
	err = tx.QueryRow(ctx, `
		UPDATE ui_objects SET notice_dismissed_at = $2
		WHERE id = $1 AND retired_reason = 'git' AND notice_dismissed_at IS NULL
		RETURNING kind, name`, id, at).Scan(&kind, &name)
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrUIObjectNotFound
	}
	if err != nil {
		return err
	}
	if err := insertAudit(ctx, tx, AuditEntry{At: at, Actor: by, Action: "notice.dismiss", TargetKind: "notice", Target: kind + "/" + name}); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

// UIObjectCounts returns the number of live objects per kind.
func (s *Store) UIObjectCounts(ctx context.Context) (map[string]int, error) {
	rs, err := s.pool.Query(ctx, `SELECT kind, count(*) FROM ui_objects WHERE retired_at IS NULL GROUP BY kind`)
	if err != nil {
		return nil, err
	}
	defer rs.Close()
	out := map[string]int{}
	for rs.Next() {
		var k string
		var n int
		if err := rs.Scan(&k, &n); err != nil {
			return nil, err
		}
		out[k] = n
	}
	return out, rs.Err()
}
