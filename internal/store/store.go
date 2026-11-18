// Package store persists Uptight state in PostgreSQL.
package store

import (
	"context"
	"embed"
	"errors"
	"fmt"
	"io/fs"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/jackc/pgx/v5/stdlib"
	"github.com/pressly/goose/v3"
	"github.com/pressly/goose/v3/lock"
)

//go:embed migrations/*.sql
var migrations embed.FS

var migrationsFS = mustSub(migrations, "migrations")

func mustSub(f fs.FS, dir string) fs.FS {
	sub, err := fs.Sub(f, dir)
	if err != nil {
		panic(err)
	}
	return sub
}

// dbtx is the pool or a transaction, for helpers that run on either.
type dbtx interface {
	Exec(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error)
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}

// Store is a handle on the Uptight database.
type Store struct {
	pool *pgxpool.Pool

	// warnedOverrides are the live on-call overrides already logged as
	// naming an unconfigured channel, so the sweep logs each once.
	warnMu          sync.Mutex
	warnedOverrides map[int64]bool
}

// Open connects to url and pings the server. Sessions always use UTC.
//
// Dead connections are noticed within 10s, and a session idle inside a
// transaction is ended by the server after 5s (below the HA lease TTL), so a
// leader that dies or is partitioned inside a fenced transaction cannot hold
// the lease row's lock and block a takeover.
func Open(ctx context.Context, url string) (*Store, error) {
	cfg, err := pgxpool.ParseConfig(url)
	if err != nil {
		return nil, fmt.Errorf("parse database url: %w", err)
	}
	cfg.HealthCheckPeriod = 10 * time.Second
	cfg.ConnConfig.RuntimeParams["timezone"] = "UTC"
	cfg.ConnConfig.RuntimeParams["idle_in_transaction_session_timeout"] = "5000"
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		return nil, fmt.Errorf("open database: %w", err)
	}
	if err := pool.Ping(ctx); err != nil {
		pool.Close()
		return nil, fmt.Errorf("ping database: %w", err)
	}
	return &Store{pool: pool}, nil
}

// newProvider returns a goose provider for the embedded migrations, holding
// a Postgres session lock while it migrates, and a closer for its *sql.DB.
func (s *Store) newProvider() (*goose.Provider, func(), error) {
	db := stdlib.OpenDBFromPool(s.pool)
	closeDB := func() { _ = db.Close() }
	locker, err := lock.NewPostgresSessionLocker()
	if err != nil {
		closeDB()
		return nil, nil, err
	}
	provider, err := goose.NewProvider(goose.DialectPostgres, db, migrationsFS, goose.WithSessionLocker(locker))
	if err != nil {
		closeDB()
		return nil, nil, err
	}
	return provider, closeDB, nil
}

// migrateErr wraps a migration error. A lock timeout (SQLSTATE 55P03, from a
// migration's SET LOCAL lock_timeout) gets a message that names the cause.
func migrateErr(err error) error {
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) && pgErr.Code == "55P03" {
		return fmt.Errorf("migrate: a migration could not lock its table within 5s; another session holds it (see README Upgrading): %w", err)
	}
	return fmt.Errorf("migrate: %w", err)
}

// Migrate applies all pending schema migrations. A Postgres session lock
// serialises nodes that migrate the same database at once.
func (s *Store) Migrate(ctx context.Context) error {
	provider, closeDB, err := s.newProvider()
	if err != nil {
		return fmt.Errorf("migrate: %w", err)
	}
	defer closeDB()
	if _, err := provider.Up(ctx); err != nil {
		return migrateErr(err)
	}
	return nil
}

// Ping checks that the database answers.
func (s *Store) Ping(ctx context.Context) error { return s.pool.Ping(ctx) }

// Close releases the connection pool.
func (s *Store) Close() { s.pool.Close() }

// Pool exposes the connection pool (for tests).
func (s *Store) Pool() *pgxpool.Pool { return s.pool }
