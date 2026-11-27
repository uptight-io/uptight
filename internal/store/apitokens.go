package store

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"

	"uptight.io/uptight/internal/auth"
	"uptight.io/uptight/internal/authz"
)

// API token kinds: an api token opens only /api/, an mcp token only /mcp.
// They are internal/auth's kinds, which pick the token's prefix.
const (
	TokenKindAPI = auth.KindAPI
	TokenKindMCP = auth.KindMCP
)

// tokenTouchEvery is how often, at most, a token's last use is written.
const tokenTouchEvery = time.Minute

// Errors of the API tokens API.
var (
	// ErrTokenNotFound: no live token has this hash or id (unknown, of the
	// other kind, revoked or expired).
	ErrTokenNotFound = errors.New("token not found, revoked or expired")
	// ErrTokenNameTaken: the owner has a live token of this name.
	ErrTokenNameTaken = errors.New("a live token of this name exists")
)

// APIToken is one api_tokens row. Only the sha256 of the token is stored,
// with an 8-character display prefix. Owner is the owner's username.
type APIToken struct {
	ID                 int64
	Name, Kind, Prefix string
	OwnerID            int64
	Owner              string
	Role               authz.Role
	CreatedAt          time.Time
	CreatedBy          string
	ExpiresAt          time.Time
	LastUsedAt         *time.Time
	LastUsedIP         string
	RevokedAt          *time.Time
	RevokedBy          string
	Expired            bool // by the database clock when read
}

// Live reports a token that is neither revoked nor expired.
func (t APIToken) Live() bool { return t.RevokedAt == nil && !t.Expired }

const tokenCols = `k.id, k.name, k.kind, k.prefix, k.owner_id, o.username, k.role, k.created_at, k.created_by,
	k.expires_at, k.last_used_at, k.last_used_ip, k.revoked_at, COALESCE(k.revoked_by, ''), k.expires_at <= now()`

func tokenDests(t *APIToken) []any {
	return []any{&t.ID, &t.Name, &t.Kind, &t.Prefix, &t.OwnerID, &t.Owner, &t.Role, &t.CreatedAt, &t.CreatedBy,
		&t.ExpiresAt, &t.LastUsedAt, &t.LastUsedIP, &t.RevokedAt, &t.RevokedBy, &t.Expired}
}

func scanToken(row pgx.Row) (APIToken, error) {
	var t APIToken
	err := row.Scan(tokenDests(&t)...)
	if errors.Is(err, pgx.ErrNoRows) {
		return APIToken{}, ErrTokenNotFound
	}
	return t, err
}

// NewAPIToken is a token to create. Lifetime is required: there is no
// token that never expires. Role must not be none. That Role is no higher
// than the creator's role, and Lifetime within the configured maximum,
// are the caller's checks.
type NewAPIToken struct {
	Name, Kind string
	TokenHash  []byte
	Prefix     string
	OwnerID    int64
	Role       authz.Role
	CreatedBy  string
	Lifetime   time.Duration
}

// CreateAPIToken stores a token for an active owner, expiring Lifetime
// from now, with audit (target the token id when empty), in one
// transaction. An owner that is not active is ErrUserDisabled; a live
// token of the same owner and name, ignoring case, is ErrTokenNameTaken.
func (s *Store) CreateAPIToken(ctx context.Context, n NewAPIToken, audit *AuditEntry) (APIToken, error) {
	if n.Lifetime <= 0 {
		return APIToken{}, fmt.Errorf("create token: a token needs an expiry")
	}
	var out APIToken
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		var status string
		err := tx.QueryRow(ctx, `SELECT status FROM users WHERE id = $1 FOR NO KEY UPDATE`, n.OwnerID).Scan(&status)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrUserNotFound
		}
		if err != nil {
			return err
		}
		if status != StatusActive {
			return ErrUserDisabled
		}
		out, err = scanToken(tx.QueryRow(ctx, `
			WITH k AS (
				INSERT INTO api_tokens (name, kind, token_hash, prefix, owner_id, role, created_at, created_by, expires_at)
				VALUES ($1, $2, $3, $4, $5, $6, now(), $7, now() + $8 * interval '1 millisecond')
				RETURNING *)
			SELECT `+tokenCols+` FROM k JOIN users o ON o.id = k.owner_id`,
			n.Name, n.Kind, n.TokenHash, n.Prefix, n.OwnerID, n.Role, n.CreatedBy, n.Lifetime.Milliseconds()))
		if isUnique(err, "api_tokens_owner_name") {
			return ErrTokenNameTaken
		}
		if err != nil {
			return err
		}
		return auditIn(ctx, tx, audit, "token", idTarget(out.ID), map[string]any{
			"name": out.Name, "kind": out.Kind, "role": out.Role, "owner": out.Owner, "expires_at": out.ExpiresAt})
	})
	if err != nil {
		return APIToken{}, fmt.Errorf("create token: %w", err)
	}
	return out, nil
}

// TokenAuth is a token that authenticated a request: the token, its owner,
// and the effective role min(token role, owner role).
type TokenAuth struct {
	Token APIToken
	Owner User
	Role  authz.Role
}

// APITokenByHash authenticates a request's token of kind: an unknown hash,
// a token of the other kind, a revoked or an expired one (by the database
// clock) is ErrTokenNotFound; a token whose owner is not active is
// ErrUserDisabled, so disabling a user stops their tokens at once. It
// records the use and the client ip at most once a minute.
func (s *Store) APITokenByHash(ctx context.Context, tokenHash []byte, kind, ip string) (TokenAuth, error) {
	var a TokenAuth
	err := s.pool.QueryRow(ctx, `SELECT `+tokenCols+`, `+userCols+`
		FROM api_tokens k JOIN users o ON o.id = k.owner_id JOIN users u ON u.id = k.owner_id
		WHERE k.token_hash = $1 AND k.kind = $2 AND k.revoked_at IS NULL AND k.expires_at > now()`, tokenHash, kind).
		Scan(append(tokenDests(&a.Token), userDests(&a.Owner)...)...)
	if errors.Is(err, pgx.ErrNoRows) {
		return TokenAuth{}, ErrTokenNotFound
	}
	if err != nil {
		return TokenAuth{}, fmt.Errorf("token: %w", err)
	}
	if !a.Owner.Active() {
		return TokenAuth{}, ErrUserDisabled
	}
	a.Role = authz.MinRole(a.Token.Role, a.Owner.Role)
	if a.Token.LastUsedAt == nil || time.Since(*a.Token.LastUsedAt) >= tokenTouchEvery || a.Token.LastUsedIP != ip {
		// The time test is repeated in SQL with the database clock; the Go
		// test only skips the statement on most requests.
		if _, err := s.pool.Exec(ctx, `UPDATE api_tokens SET last_used_at = now(), last_used_ip = $2
			WHERE id = $1 AND (last_used_at IS NULL OR last_used_at <= now() - $3 * interval '1 millisecond'
				OR last_used_ip <> $2)`, a.Token.ID, ip, tokenTouchEvery.Milliseconds()); err != nil {
			return TokenAuth{}, fmt.Errorf("token: %w", err)
		}
	}
	return a, nil
}

// APITokenFilter selects tokens: OwnerID 0 lists every owner's, Kind ""
// both kinds; revoked and expired tokens are left out unless All.
type APITokenFilter struct {
	OwnerID int64
	Kind    string
	All     bool
}

// ListAPITokens lists tokens, newest first.
func (s *Store) ListAPITokens(ctx context.Context, f APITokenFilter) ([]APIToken, error) {
	rows, err := s.pool.Query(ctx, `SELECT `+tokenCols+` FROM api_tokens k JOIN users o ON o.id = k.owner_id
		WHERE ($1 = 0 OR k.owner_id = $1) AND ($2 = '' OR k.kind = $2)
			AND ($3 OR (k.revoked_at IS NULL AND k.expires_at > now()))
		ORDER BY k.created_at DESC, k.id DESC`, f.OwnerID, f.Kind, f.All)
	if err != nil {
		return nil, fmt.Errorf("list tokens: %w", err)
	}
	out, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (APIToken, error) {
		var t APIToken
		err := r.Scan(tokenDests(&t)...)
		return t, err
	})
	if err != nil {
		return nil, fmt.Errorf("list tokens: %w", err)
	}
	return out, nil
}

// APITokenByID returns token id, revoked or not; ErrTokenNotFound when
// there is none.
func (s *Store) APITokenByID(ctx context.Context, id int64) (APIToken, error) {
	t, err := scanToken(s.pool.QueryRow(ctx, `SELECT `+tokenCols+` FROM api_tokens k JOIN users o ON o.id = k.owner_id
		WHERE k.id = $1`, id))
	if err != nil && !errors.Is(err, ErrTokenNotFound) {
		return APIToken{}, fmt.Errorf("token: %w", err)
	}
	return t, err
}

// RevokeAPIToken revokes token id, with audit, in one transaction. With
// ownerID not 0 only that owner's token matches (a user revoking their
// own). A token already revoked, or not matching, is ErrTokenNotFound.
func (s *Store) RevokeAPIToken(ctx context.Context, id, ownerID int64, by string, audit *AuditEntry) (APIToken, error) {
	var out APIToken
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		var err error
		out, err = scanToken(tx.QueryRow(ctx, `
			WITH k AS (
				UPDATE api_tokens SET revoked_at = now(), revoked_by = $3
				WHERE id = $1 AND ($2 = 0 OR owner_id = $2) AND revoked_at IS NULL
				RETURNING *)
			SELECT `+tokenCols+` FROM k JOIN users o ON o.id = k.owner_id`, id, ownerID, by))
		if err != nil {
			return err
		}
		return auditIn(ctx, tx, audit, "token", idTarget(out.ID),
			map[string]any{"name": out.Name, "kind": out.Kind, "owner": out.Owner})
	})
	if err != nil {
		if errors.Is(err, ErrTokenNotFound) {
			return APIToken{}, err
		}
		return APIToken{}, fmt.Errorf("revoke token: %w", err)
	}
	return out, nil
}
