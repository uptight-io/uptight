package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
)

// Kinds of pending sign-in rows.
const (
	PendingOIDC   = "oidc"   // an OIDC flow between start and callback
	PendingMFA    = "mfa"    // a correct password waiting for its second factor
	PendingEnroll = "enroll" // an admin who must enrol TOTP before getting a session
	PendingReauth = "reauth" // a step-up re-authentication in progress
	PendingJTI    = "jti"    // a back-channel logout token's jti, kept against replay

	PendingPasskeyLogin    = "passkey_login"    // a passkey sign-in between begin and finish
	PendingPasskeyRegister = "passkey_register" // a passkey being added to a signed-in account
	PendingPasskeyReauth   = "passkey_reauth"   // a step-up with a passkey in progress
)

// MaxPendingRows caps the live pending rows, so a flood of started flows
// cannot fill the table; the leader's sweep removes expired rows.
const MaxPendingRows = 10000

// MaxPasskeyLoginPending caps the live passkey_login rows on their own.
// Passkey begin is the one unauthenticated route that writes pending rows,
// so a flood of begins from many addresses can block passkey starts but
// never fills the table for password, TOTP and enrolment flows.
const MaxPasskeyLoginPending = 2000

// Errors of the pending API.
var (
	// ErrPendingNotFound: no live row of that kind has this key (unknown,
	// expired, already taken, or out of attempts).
	ErrPendingNotFound = errors.New("sign-in step not found or expired")
	// ErrPendingExists: a row with this key exists.
	ErrPendingExists = errors.New("sign-in step exists")
	// ErrTooManyPending: MaxPendingRows live rows exist (or, for a
	// passkey_login row, MaxPasskeyLoginPending of that kind).
	ErrTooManyPending = errors.New("too many sign-in flows in progress")
)

// Pending is one auth_pending row, keyed by the sha256 of its state, cookie
// or jti. UserID is 0 when the row has no user (an OIDC flow, a jti).
type Pending struct {
	TokenHash    []byte
	Kind         string
	Provider     string
	BindingHash  []byte
	Nonce        string
	PKCEVerifier string
	ReturnTo     string
	Device       bool
	UserID       int64
	Attempts     int
	Data         json.RawMessage
	CreatedAt    time.Time
	ExpiresAt    time.Time
}

const pendingCols = `p.token_hash, p.kind, COALESCE(p.provider, ''), p.binding_hash, COALESCE(p.nonce, ''),
	COALESCE(p.pkce_verifier, ''), COALESCE(p.return_to, ''), p.device, COALESCE(p.user_id, 0), p.attempts,
	p.data, p.created_at, p.expires_at`

func scanPending(row pgx.Row) (Pending, error) {
	var p Pending
	err := row.Scan(&p.TokenHash, &p.Kind, &p.Provider, &p.BindingHash, &p.Nonce, &p.PKCEVerifier, &p.ReturnTo,
		&p.Device, &p.UserID, &p.Attempts, &p.Data, &p.CreatedAt, &p.ExpiresAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return Pending{}, ErrPendingNotFound
	}
	return p, err
}

func nullString(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}

// nullJSON is SQL NULL for an empty value, else the JSON text.
func nullJSON(b json.RawMessage) *string {
	if len(b) == 0 {
		return nil
	}
	v := string(b)
	return &v
}

func nullID(id int64) *int64 {
	if id == 0 {
		return nil
	}
	return &id
}

// CreatePending stores p, expiring ttl from now. With MaxPendingRows live
// rows, or a passkey_login row with MaxPasskeyLoginPending live rows of
// that kind, it is ErrTooManyPending; an existing key is ErrPendingExists.
func (s *Store) CreatePending(ctx context.Context, p Pending, ttl time.Duration) (Pending, error) {
	var full bool
	if err := s.pool.QueryRow(ctx, `SELECT count(*) >= $1 FROM (
		SELECT 1 FROM auth_pending WHERE expires_at > now() LIMIT $1) x`, MaxPendingRows).Scan(&full); err != nil {
		return Pending{}, fmt.Errorf("create pending: %w", err)
	}
	if !full && p.Kind == PendingPasskeyLogin {
		if err := s.pool.QueryRow(ctx, `SELECT count(*) >= $1 FROM (
			SELECT 1 FROM auth_pending WHERE kind = $2 AND expires_at > now() LIMIT $1) x`,
			MaxPasskeyLoginPending, PendingPasskeyLogin).Scan(&full); err != nil {
			return Pending{}, fmt.Errorf("create pending: %w", err)
		}
	}
	if full {
		return Pending{}, ErrTooManyPending
	}
	out, err := scanPending(s.pool.QueryRow(ctx, `
		INSERT INTO auth_pending AS p (token_hash, kind, provider, binding_hash, nonce, pkce_verifier, return_to,
			device, user_id, data, created_at, expires_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $11, now(), now() + $10 * interval '1 millisecond')
		ON CONFLICT (token_hash) DO NOTHING
		RETURNING `+pendingCols,
		p.TokenHash, p.Kind, nullString(p.Provider), p.BindingHash, nullString(p.Nonce), nullString(p.PKCEVerifier),
		nullString(p.ReturnTo), p.Device, nullID(p.UserID), ttl.Milliseconds(), nullJSON(p.Data)))
	if errors.Is(err, ErrPendingNotFound) {
		return Pending{}, ErrPendingExists
	}
	if err != nil {
		return Pending{}, fmt.Errorf("create pending: %w", err)
	}
	return out, nil
}

// TakePending deletes and returns the live row of kind with this key. It is
// single use and race-safe across nodes: of concurrent takes exactly one
// gets the row, the others ErrPendingNotFound.
func (s *Store) TakePending(ctx context.Context, tokenHash []byte, kind string) (Pending, error) {
	p, err := scanPending(s.pool.QueryRow(ctx, `
		DELETE FROM auth_pending p WHERE p.token_hash = $1 AND p.kind = $2 AND p.expires_at > now()
		RETURNING `+pendingCols, tokenHash, kind))
	if err != nil && !errors.Is(err, ErrPendingNotFound) {
		return Pending{}, fmt.Errorf("take pending: %w", err)
	}
	return p, err
}

// DeleteUserPending deletes user id's pending rows of kind, so a signed-in
// user holds at most one ceremony of each kind (passkey registration and
// reauthentication) and cannot fill the table by starting many.
func (s *Store) DeleteUserPending(ctx context.Context, userID int64, kind string) error {
	if _, err := s.pool.Exec(ctx, `DELETE FROM auth_pending WHERE user_id = $1 AND kind = $2`, userID, kind); err != nil {
		return fmt.Errorf("delete pending: %w", err)
	}
	return nil
}

// PeekPending returns the live row of kind with this key without using
// it or counting an attempt (an enrolment page that shows the QR code).
func (s *Store) PeekPending(ctx context.Context, tokenHash []byte, kind string) (Pending, error) {
	p, err := scanPending(s.pool.QueryRow(ctx, `SELECT `+pendingCols+` FROM auth_pending p
		WHERE p.token_hash = $1 AND p.kind = $2 AND p.expires_at > now()`, tokenHash, kind))
	if err != nil && !errors.Is(err, ErrPendingNotFound) {
		return Pending{}, fmt.Errorf("peek pending: %w", err)
	}
	return p, err
}

// AttemptPending counts one attempt at the live row of kind with this key
// (a submitted second-factor code) and returns the row with the count. At
// most maxAttempts attempts are counted; after that the row is
// ErrPendingNotFound and the sign-in must start again. A correct code is
// then taken with TakePending, so the row is still used once.
func (s *Store) AttemptPending(ctx context.Context, tokenHash []byte, kind string, maxAttempts int) (Pending, error) {
	p, err := scanPending(s.pool.QueryRow(ctx, `
		UPDATE auth_pending p SET attempts = p.attempts + 1
		WHERE p.token_hash = $1 AND p.kind = $2 AND p.expires_at > now() AND p.attempts < $3
		RETURNING `+pendingCols, tokenHash, kind, maxAttempts))
	if err != nil && !errors.Is(err, ErrPendingNotFound) {
		return Pending{}, fmt.Errorf("attempt pending: %w", err)
	}
	return p, err
}

// RecordJTI keeps a back-channel logout token's jti hash for ttl. It
// reports false when the jti was seen before (a replay).
func (s *Store) RecordJTI(ctx context.Context, jtiHash []byte, ttl time.Duration) (bool, error) {
	tag, err := s.pool.Exec(ctx, `
		INSERT INTO auth_pending (token_hash, kind, created_at, expires_at)
		VALUES ($1, 'jti', now(), now() + $2 * interval '1 millisecond')
		ON CONFLICT (token_hash) DO NOTHING`, jtiHash, ttl.Milliseconds())
	if err != nil {
		return false, fmt.Errorf("record jti: %w", err)
	}
	return tag.RowsAffected() == 1, nil
}
