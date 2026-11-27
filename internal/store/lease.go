package store

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
)

// Fence identifies the lease a node believes it holds. Writes that create or
// change notification state check it against the leader_lease row.
type Fence struct {
	Holder string
	Epoch  int64
}

// ErrNotLeader reports that the caller's fence no longer matches the lease.
var ErrNotLeader = errors.New("not leader")

// checkFence fails with ErrNotLeader unless f still holds a live lease. A nil
// f is unfenced. FOR KEY SHARE does not conflict with RenewLease or
// ReleaseLease (plain UPDATEs of non-key columns), so the leader's renewals
// never queue behind its own fenced transactions; it conflicts only with the
// FOR UPDATE that AcquireLease takes on an expired row, so a takeover waits
// until this transaction ends.
func checkFence(ctx context.Context, tx pgx.Tx, f *Fence) error {
	if f == nil {
		return nil
	}
	var one int
	err := tx.QueryRow(ctx, `
		SELECT 1 FROM leader_lease
		WHERE name = 'leader' AND holder = $1 AND epoch = $2 AND expires_at > now()
		FOR KEY SHARE`, f.Holder, f.Epoch).Scan(&one)
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrNotLeader
	}
	if err != nil {
		return fmt.Errorf("check fence: %w", err)
	}
	return nil
}

// Lease is the leader_lease row, with the database clock at read time.
type Lease struct {
	Holder, Node, Addr                      string
	Epoch                                   int64
	AcquiredAt, RenewedAt, ExpiresAt, DBNow time.Time
}

// Valid reports whether the lease had not expired when it was read.
func (l Lease) Valid() bool { return l.ExpiresAt.After(l.DBNow) }

// AcquireLease takes the leader lease when there is none or it has expired,
// bumping the epoch. ok is false when another holder's lease is still live.
//
// The expired row is first locked FOR UPDATE, which conflicts with the
// FOR KEY SHARE that fenced transactions hold, so a takeover waits for the
// old leader's in-flight fenced writes. Renewals never take that lock.
func (s *Store) AcquireLease(ctx context.Context, holder, node, addr string, ttl time.Duration) (epoch int64, ok bool, err error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return 0, false, fmt.Errorf("acquire lease: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	if _, err := tx.Exec(ctx, `SELECT 1 FROM leader_lease WHERE name = 'leader' AND expires_at < now() FOR UPDATE`); err != nil {
		return 0, false, fmt.Errorf("acquire lease: %w", err)
	}
	err = tx.QueryRow(ctx, `
		INSERT INTO leader_lease (name, holder, node, addr, epoch, acquired_at, renewed_at, expires_at)
		VALUES ('leader', $1, $2, $3, 1, now(), now(), now() + $4 * interval '1 millisecond')
		ON CONFLICT (name) DO UPDATE SET holder = EXCLUDED.holder, node = EXCLUDED.node, addr = EXCLUDED.addr,
			epoch = leader_lease.epoch + 1, acquired_at = now(), renewed_at = now(), expires_at = EXCLUDED.expires_at
		WHERE leader_lease.expires_at < now()
		RETURNING epoch`, holder, node, addr, ttl.Milliseconds()).Scan(&epoch)
	if errors.Is(err, pgx.ErrNoRows) {
		return 0, false, nil
	}
	if err != nil {
		return 0, false, fmt.Errorf("acquire lease: %w", err)
	}
	if err := tx.Commit(ctx); err != nil {
		return 0, false, fmt.Errorf("acquire lease: %w", err)
	}
	return epoch, true, nil
}

// RenewLease extends the lease held by holder at epoch. It reports false when
// the lease has been released or taken over. An expired lease nobody took is
// still ours: any acquisition changes the epoch.
func (s *Store) RenewLease(ctx context.Context, holder string, epoch int64, ttl time.Duration) (bool, error) {
	tag, err := s.pool.Exec(ctx, `
		UPDATE leader_lease SET renewed_at = now(), expires_at = now() + $3 * interval '1 millisecond'
		WHERE name = 'leader' AND holder = $1 AND epoch = $2`, holder, epoch, ttl.Milliseconds())
	if err != nil {
		return false, fmt.Errorf("renew lease: %w", err)
	}
	return tag.RowsAffected() == 1, nil
}

// ReleaseLease expires the lease held by holder at epoch so another node can
// take it at once. Clearing holder makes a renew that lands later match no row.
func (s *Store) ReleaseLease(ctx context.Context, holder string, epoch int64) error {
	_, err := s.pool.Exec(ctx, `
		UPDATE leader_lease SET expires_at = now(), holder = ''
		WHERE name = 'leader' AND holder = $1 AND epoch = $2`, holder, epoch)
	if err != nil {
		return fmt.Errorf("release lease: %w", err)
	}
	return nil
}

// LeaseInfo returns the lease row and the database clock; false when no node
// has ever held the lease.
func (s *Store) LeaseInfo(ctx context.Context) (Lease, bool, error) {
	var l Lease
	err := s.pool.QueryRow(ctx, `
		SELECT holder, node, addr, epoch, acquired_at, renewed_at, expires_at, now()
		FROM leader_lease WHERE name = 'leader'`).
		Scan(&l.Holder, &l.Node, &l.Addr, &l.Epoch, &l.AcquiredAt, &l.RenewedAt, &l.ExpiresAt, &l.DBNow)
	if errors.Is(err, pgx.ErrNoRows) {
		return Lease{}, false, nil
	}
	if err != nil {
		return Lease{}, false, fmt.Errorf("lease info: %w", err)
	}
	return l, true, nil
}

// ClusterNode is one node's self-reported row in cluster_nodes. AuthHash is
// the node's hash of its auth block (empty from a node older than 0.11, or
// one with no auth block), so a node list can show nodes whose auth
// configuration differs.
type ClusterNode struct {
	Node, Holder, Addr, Version, Role string
	ConfigOK                          bool
	ConfigError                       string
	AuthHash                          string
	LastSeenAt                        time.Time
}

// TouchClusterNode upserts n's row with last_seen_at = now(); n.LastSeenAt is
// ignored.
func (s *Store) TouchClusterNode(ctx context.Context, n ClusterNode) error {
	_, err := s.pool.Exec(ctx, `
		INSERT INTO cluster_nodes (node, holder, addr, version, role, config_ok, config_error, auth_hash, last_seen_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, now())
		ON CONFLICT (node) DO UPDATE SET holder = EXCLUDED.holder, addr = EXCLUDED.addr, version = EXCLUDED.version,
			role = EXCLUDED.role, config_ok = EXCLUDED.config_ok, config_error = EXCLUDED.config_error,
			auth_hash = EXCLUDED.auth_hash, last_seen_at = EXCLUDED.last_seen_at`,
		n.Node, n.Holder, n.Addr, n.Version, n.Role, n.ConfigOK, n.ConfigError, n.AuthHash)
	if err != nil {
		return fmt.Errorf("touch cluster node: %w", err)
	}
	return nil
}

// ClusterNodes returns the nodes seen within the given duration, by name.
func (s *Store) ClusterNodes(ctx context.Context, within time.Duration) ([]ClusterNode, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT node, holder, addr, version, role, config_ok, config_error, auth_hash, last_seen_at
		FROM cluster_nodes WHERE last_seen_at > now() - $1 * interval '1 millisecond'
		ORDER BY node`, within.Milliseconds())
	if err != nil {
		return nil, fmt.Errorf("cluster nodes: %w", err)
	}
	nodes, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (ClusterNode, error) {
		var n ClusterNode
		err := r.Scan(&n.Node, &n.Holder, &n.Addr, &n.Version, &n.Role, &n.ConfigOK, &n.ConfigError, &n.AuthHash, &n.LastSeenAt)
		return n, err
	})
	if err != nil {
		return nil, fmt.Errorf("cluster nodes: %w", err)
	}
	return nodes, nil
}
