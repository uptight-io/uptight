package store

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
)

// Purposes of one-time links.
const (
	LinkSetup      = "setup"       // a new user sets a password (24h; the first admin's 1h)
	LinkReset      = "reset"       // an admin-issued password reset
	LinkBreakGlass = "break_glass" // a one-time login from the central host's CLI (15 min)
)

// ErrLinkNotFound: no unused, unexpired link has this code.
var ErrLinkNotFound = errors.New("link not found, used or expired")

// AuthLink is a one-time link. Only the sha256 of its code is stored.
type AuthLink struct {
	TokenHash []byte
	UserID    int64
	Purpose   string
	CreatedBy string
	CreatedAt time.Time
	ExpiresAt time.Time
	UsedAt    *time.Time
}

const linkCols = `l.token_hash, l.user_id, l.purpose, l.created_by, l.created_at, l.expires_at, l.used_at`

func linkDests(l *AuthLink) []any {
	return []any{&l.TokenHash, &l.UserID, &l.Purpose, &l.CreatedBy, &l.CreatedAt, &l.ExpiresAt, &l.UsedAt}
}

// CreateAuthLink stores a link for l.UserID expiring ttl from now, with
// audit, in one transaction. The user's earlier unused links of the same
// purpose are deleted, so only the newest link works. A disabled user
// gets no link (ErrUserDisabled).
func (s *Store) CreateAuthLink(ctx context.Context, l AuthLink, ttl time.Duration, audit *AuditEntry) (AuthLink, error) {
	var out AuthLink
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		u, err := lockUser(ctx, tx, l.UserID)
		if err != nil {
			return err
		}
		if u.Status == StatusDisabled {
			return ErrUserDisabled
		}
		if out, err = insertLink(ctx, tx, l, ttl); err != nil {
			return err
		}
		return auditIn(ctx, tx, audit, "user", u.Username, map[string]any{"purpose": l.Purpose})
	})
	if err != nil {
		return AuthLink{}, fmt.Errorf("create link: %w", err)
	}
	return out, nil
}

// insertLink deletes l.UserID's unused links of l.Purpose and stores l,
// expiring ttl from now, inside tx. The caller has locked the user row.
func insertLink(ctx context.Context, tx pgx.Tx, l AuthLink, ttl time.Duration) (AuthLink, error) {
	var out AuthLink
	if _, err := tx.Exec(ctx, `DELETE FROM auth_links WHERE user_id = $1 AND purpose = $2 AND used_at IS NULL`,
		l.UserID, l.Purpose); err != nil {
		return AuthLink{}, err
	}
	if err := tx.QueryRow(ctx, `
		INSERT INTO auth_links AS l (token_hash, user_id, purpose, created_by, created_at, expires_at)
		VALUES ($1, $2, $3, $4, now(), now() + $5 * interval '1 millisecond')
		RETURNING `+linkCols, l.TokenHash, l.UserID, l.Purpose, l.CreatedBy, ttl.Milliseconds()).
		Scan(linkDests(&out)...); err != nil {
		return AuthLink{}, err
	}
	return out, nil
}

// PeekAuthLink returns the unused, unexpired link with this code hash and
// its user, without using it (the page that shows whose link it is).
func (s *Store) PeekAuthLink(ctx context.Context, tokenHash []byte) (AuthLink, User, error) {
	var l AuthLink
	var u User
	err := s.pool.QueryRow(ctx, `SELECT `+linkCols+`, `+userCols+`
		FROM auth_links l JOIN users u ON u.id = l.user_id
		WHERE l.token_hash = $1 AND l.used_at IS NULL AND l.expires_at > now()`, tokenHash).
		Scan(append(linkDests(&l), userDests(&u)...)...)
	if errors.Is(err, pgx.ErrNoRows) {
		return AuthLink{}, User{}, ErrLinkNotFound
	}
	if err != nil {
		return AuthLink{}, User{}, fmt.Errorf("link: %w", err)
	}
	return l, u, nil
}

// UseAuthLink marks the unused, unexpired link with this code hash used and
// returns it with its user. Each link works once, even under concurrent
// use; the others get ErrLinkNotFound. A link of a disabled user is
// ErrUserDisabled and stays unused.
func (s *Store) UseAuthLink(ctx context.Context, tokenHash []byte) (AuthLink, User, error) {
	var l AuthLink
	var u User
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		err := tx.QueryRow(ctx, `
			UPDATE auth_links l SET used_at = now()
			FROM users u
			WHERE l.token_hash = $1 AND l.used_at IS NULL AND l.expires_at > now() AND u.id = l.user_id
			RETURNING `+linkCols+`, `+userCols, tokenHash).
			Scan(append(linkDests(&l), userDests(&u)...)...)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrLinkNotFound
		}
		if err != nil {
			return err
		}
		if u.Status == StatusDisabled {
			return ErrUserDisabled
		}
		return nil
	})
	if err != nil {
		if errors.Is(err, ErrLinkNotFound) || errors.Is(err, ErrUserDisabled) {
			return AuthLink{}, User{}, err
		}
		return AuthLink{}, User{}, fmt.Errorf("use link: %w", err)
	}
	return l, u, nil
}
