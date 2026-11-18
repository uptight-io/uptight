package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/brandonmc21/uptight/internal/config"
)

// ErrOverrideNotFound means no live (undeleted) override of the rotation has
// the requested id.
var ErrOverrideNotFound = errors.New("override not found")

// overrideDetail is the audit detail of an override create or delete.
func overrideDetail(o config.OnCallOverride) (json.RawMessage, error) {
	return json.Marshal(map[string]any{"id": o.ID, "channel": o.Channel,
		"starts_at": o.StartsAt.UTC(), "ends_at": o.EndsAt.UTC()})
}

// CreateOnCallOverride stores o (created at o.CreatedAt, the caller's time)
// and its oncall.override.create audit row in one transaction, and returns
// it with its id.
func (s *Store) CreateOnCallOverride(ctx context.Context, o config.OnCallOverride) (config.OnCallOverride, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return o, err
	}
	defer tx.Rollback(ctx) //nolint:errcheck
	if err := tx.QueryRow(ctx, `INSERT INTO oncall_overrides (rotation, channel, starts_at, ends_at, reason,
		created_by, created_at) VALUES ($1, $2, $3, $4, $5, $6, $7) RETURNING id`,
		o.Rotation, o.Channel, o.StartsAt, o.EndsAt, o.Reason, o.CreatedBy, o.CreatedAt).Scan(&o.ID); err != nil {
		return o, fmt.Errorf("create on-call override: %w", err)
	}
	detail, err := overrideDetail(o)
	if err != nil {
		return o, err
	}
	if err := insertAudit(ctx, tx, AuditEntry{At: o.CreatedAt, Actor: o.CreatedBy, Action: "oncall.override.create",
		TargetKind: "oncall", Target: o.Rotation, Detail: detail}); err != nil {
		return o, err
	}
	return o, tx.Commit(ctx)
}

// DeleteOnCallOverride soft-deletes override id of rotation (deleted_at,
// deleted_by, so the history stays) and writes its oncall.override.delete
// audit row. It returns ErrOverrideNotFound when no live override of
// rotation has that id.
func (s *Store) DeleteOnCallOverride(ctx context.Context, rotation string, id int64, by string, at time.Time) error {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx) //nolint:errcheck
	o := config.OnCallOverride{ID: id, Rotation: rotation}
	err = tx.QueryRow(ctx, `UPDATE oncall_overrides SET deleted_at = $3, deleted_by = $4
		WHERE id = $1 AND rotation = $2 AND deleted_at IS NULL RETURNING channel, starts_at, ends_at`,
		id, rotation, at, by).Scan(&o.Channel, &o.StartsAt, &o.EndsAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrOverrideNotFound
	}
	if err != nil {
		return fmt.Errorf("delete on-call override %d: %w", id, err)
	}
	detail, err := overrideDetail(o)
	if err != nil {
		return err
	}
	if err := insertAudit(ctx, tx, AuditEntry{At: at, Actor: by, Action: "oncall.override.delete",
		TargetKind: "oncall", Target: rotation, Detail: detail}); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

// OnCallOverrides returns the live (undeleted) overrides of every rotation
// that end after endsAfter, ordered by created_at, id.
func (s *Store) OnCallOverrides(ctx context.Context, endsAfter time.Time) ([]config.OnCallOverride, error) {
	return onCallOverridesTx(ctx, s.pool, endsAfter)
}

// onCallOverridesTx is OnCallOverrides on q (the sweep's transaction).
func onCallOverridesTx(ctx context.Context, q dbtx, endsAfter time.Time) ([]config.OnCallOverride, error) {
	rows, err := q.Query(ctx, `SELECT id, rotation, channel, starts_at, ends_at, reason, created_by, created_at
		FROM oncall_overrides WHERE deleted_at IS NULL AND ends_at > $1 ORDER BY created_at, id`, endsAfter)
	if err != nil {
		return nil, fmt.Errorf("read on-call overrides: %w", err)
	}
	defer rows.Close()
	out := []config.OnCallOverride{}
	for rows.Next() {
		var o config.OnCallOverride
		if err := rows.Scan(&o.ID, &o.Rotation, &o.Channel, &o.StartsAt, &o.EndsAt, &o.Reason, &o.CreatedBy,
			&o.CreatedAt); err != nil {
			return nil, err
		}
		o.StartsAt, o.EndsAt, o.CreatedAt = o.StartsAt.UTC(), o.EndsAt.UTC(), o.CreatedAt.UTC()
		out = append(out, o)
	}
	return out, rows.Err()
}
