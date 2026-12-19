package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"

	"uptight.io/uptight/internal/alert"
)

// DailyDigestRecord is one daily_digests row (at most one per local calendar
// date in Timezone).
type DailyDigestRecord struct {
	ID           int64
	Date         string // YYYY-MM-DD
	Timezone     string
	ScheduledAt  time.Time
	CreatedAt    time.Time
	Incidents    int
	SourceErrors int
	Channels     []string
}

// RecordAndEnqueueDigest records rec for rec.Date under fence f (nil:
// unfenced) and, when rec reports at least one open down incident or open
// source/config error, queues n once on each distinct channel of channels.
// If rec.Date was already recorded, nothing is inserted or queued and
// created is false.
func (s *Store) RecordAndEnqueueDigest(ctx context.Context, rec DailyDigestRecord, n alert.Notification, channels []string, f *Fence) (created bool, id int64, err error) {
	distinct := make([]string, 0, len(channels))
	seen := map[string]bool{}
	for _, ch := range channels {
		if ch == "" || seen[ch] {
			continue
		}
		seen[ch] = true
		distinct = append(distinct, ch)
	}
	sendChans := []string{}
	if rec.Incidents > 0 || rec.SourceErrors > 0 {
		sendChans = distinct
	}

	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return false, 0, err
	}
	defer tx.Rollback(ctx) //nolint:errcheck
	if err := checkFence(ctx, tx, f); err != nil {
		return false, 0, err
	}

	err = tx.QueryRow(ctx, `
		INSERT INTO daily_digests (digest_date, timezone, scheduled_at, created_at, incidents, source_errors, channels)
		VALUES ($1::date, $2, $3, $4, $5, $6, $7)
		ON CONFLICT (digest_date) DO NOTHING
		RETURNING id`,
		rec.Date, rec.Timezone, rec.ScheduledAt, rec.CreatedAt, rec.Incidents, rec.SourceErrors, sendChans).Scan(&id)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, 0, nil
	}
	if err != nil {
		return false, 0, fmt.Errorf("record daily digest %s: %w", rec.Date, err)
	}

	if len(sendChans) > 0 {
		payload, err := json.Marshal(n)
		if err != nil {
			return false, 0, err
		}
		for _, ch := range sendChans {
			if _, err := tx.Exec(ctx, `
				INSERT INTO outbox (digest_id, channel, event, payload, next_attempt_at, created_at)
				VALUES ($1, $2, $3, $4, $5, $5)`,
				id, ch, string(alert.EventDigest), payload, rec.CreatedAt); err != nil {
				return false, 0, fmt.Errorf("enqueue digest %d for %q: %w", id, ch, err)
			}
		}
	}

	if err := tx.Commit(ctx); err != nil {
		return false, 0, err
	}
	return true, id, nil
}

// LatestDailyDigest returns the most recent recorded daily digest, or nil
// when none has run yet.
func (s *Store) LatestDailyDigest(ctx context.Context) (*DailyDigestRecord, error) {
	var rec DailyDigestRecord
	err := s.pool.QueryRow(ctx, `
		SELECT id, to_char(digest_date, 'YYYY-MM-DD'), timezone, scheduled_at, created_at, incidents, source_errors, channels
		FROM daily_digests
		ORDER BY digest_date DESC, id DESC
		LIMIT 1`).Scan(&rec.ID, &rec.Date, &rec.Timezone, &rec.ScheduledAt, &rec.CreatedAt, &rec.Incidents, &rec.SourceErrors, &rec.Channels)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read latest daily digest: %w", err)
	}
	rec.ScheduledAt = rec.ScheduledAt.UTC()
	rec.CreatedAt = rec.CreatedAt.UTC()
	if rec.Channels == nil {
		rec.Channels = []string{}
	}
	return &rec, nil
}
