package store

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
)

// Errors of the sessions API.
var (
	// ErrSessionNotFound: no session has this token or id.
	ErrSessionNotFound = errors.New("session not found")
	// ErrSessionExpired: the session passed its idle or absolute limit. It
	// is deleted when this is reported.
	ErrSessionExpired = errors.New("session expired")
)

// MaxSessionsPerUser is the default cap on a user's live sessions; a new
// session past it evicts the oldest.
const MaxSessionsPerUser = 20

// sessionTouchEvery is how often, at most, a session's last_seen_at is
// written.
const sessionTouchEvery = time.Minute

// Session is one signed-in browser. Only the sha256 of its token is stored.
// A session is live while ExpiresAt (absolute) and LastSeenAt plus
// IdleSeconds (idle) are both after the database clock.
type Session struct {
	ID                           int64
	UserID                       int64
	Method                       string
	Device                       bool
	IdleSeconds                  int
	CreatedAt, AuthAt            time.Time
	LastSeenAt, ExpiresAt        time.Time
	Provider, IdPSID, IdPSubject string
	IDTokenEnc, RefreshTokenEnc  []byte
	RevalidatedAt                *time.Time
	IP, UserAgent                string
}

const sessionCols = `s.id, s.user_id, s.method, s.device, s.idle_seconds, s.created_at, s.auth_at, s.last_seen_at,
	s.expires_at, s.provider, s.idp_sid, s.idp_subject, s.id_token_enc, s.refresh_token_enc, s.revalidated_at,
	s.ip, s.user_agent`

func sessionDests(s *Session) []any {
	return []any{&s.ID, &s.UserID, &s.Method, &s.Device, &s.IdleSeconds, &s.CreatedAt, &s.AuthAt, &s.LastSeenAt,
		&s.ExpiresAt, &s.Provider, &s.IdPSID, &s.IdPSubject, &s.IDTokenEnc, &s.RefreshTokenEnc, &s.RevalidatedAt,
		&s.IP, &s.UserAgent}
}

func scanSession(row pgx.Row) (Session, error) {
	var s Session
	err := row.Scan(sessionDests(&s)...)
	if errors.Is(err, pgx.ErrNoRows) {
		return Session{}, ErrSessionNotFound
	}
	return s, err
}

// sessionLive is true for a live session row aliased s, by the database clock.
const sessionLive = `(s.expires_at > now() AND s.last_seen_at + s.idle_seconds * interval '1 second' > now())`

// NewSession is a session to create. Idle and Absolute are its limits
// (device sessions pass the longer device limits). MaxPerUser caps the
// user's live sessions (0 means MaxSessionsPerUser). PasskeyID is the
// passkey a passkey sign-in used (0 for none): removing that passkey ends
// the session.
type NewSession struct {
	TokenHash                    []byte
	UserID                       int64
	Method                       string
	Device                       bool
	Idle, Absolute               time.Duration
	Provider, IdPSID, IdPSubject string
	IDTokenEnc, RefreshTokenEnc  []byte
	IP, UserAgent                string
	MaxPerUser                   int
	PasskeyID                    int64
}

// CreateSession creates a session for an active user, with created_at,
// auth_at and last_seen_at at the database's now and expires_at Absolute
// later. Past the cap, the user's oldest sessions are deleted. A user that
// is not active is ErrUserDisabled. The user row is locked for the
// insert, so a concurrent DisableUser either runs first (and the login is
// refused) or deletes this session too.
func (s *Store) CreateSession(ctx context.Context, n NewSession) (Session, error) {
	if n.Idle <= 0 || n.Absolute <= 0 {
		return Session{}, fmt.Errorf("create session: idle and absolute limits must be positive")
	}
	limit := n.MaxPerUser
	if limit <= 0 {
		limit = MaxSessionsPerUser
	}
	var out Session
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		var status string
		err := tx.QueryRow(ctx, `SELECT status FROM users WHERE id = $1 FOR NO KEY UPDATE`, n.UserID).Scan(&status)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrUserNotFound
		}
		if err != nil {
			return err
		}
		if status != StatusActive {
			return ErrUserDisabled
		}
		out, err = scanSession(tx.QueryRow(ctx, `
			INSERT INTO sessions AS s (token_hash, user_id, method, device, idle_seconds, created_at, auth_at,
				last_seen_at, expires_at, provider, idp_sid, idp_subject, id_token_enc, refresh_token_enc,
				revalidated_at, ip, user_agent, passkey_id)
			VALUES ($1, $2, $3, $4, $5, now(), now(), now(), now() + $6 * interval '1 millisecond', $7, $8, $9,
				$10, $11, CASE WHEN $11::bytea IS NULL THEN NULL ELSE now() END, $12, $13, $14)
			RETURNING `+sessionCols,
			n.TokenHash, n.UserID, n.Method, n.Device, int(n.Idle/time.Second), n.Absolute.Milliseconds(),
			n.Provider, n.IdPSID, n.IdPSubject, n.IDTokenEnc, n.RefreshTokenEnc, n.IP, n.UserAgent, nullID(n.PasskeyID)))
		if err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `
			DELETE FROM sessions WHERE id IN (
				SELECT id FROM sessions WHERE user_id = $1 ORDER BY created_at DESC, id DESC OFFSET $2)`,
			n.UserID, limit)
		return err
	})
	if err != nil {
		return Session{}, fmt.Errorf("create session: %w", err)
	}
	return out, nil
}

// SessionByToken looks up a session by its token hash, on every request,
// with no cache, and returns it with its user. An unknown token is
// ErrSessionNotFound; an expired one (idle or absolute, by the database
// clock) is deleted and reported as ErrSessionExpired. A session whose user
// is not active is ErrUserDisabled.
//
// The request counts as activity unless background is set (a page's
// background poll), so a forgotten tab still times out: last_seen_at moves
// to now at most once a minute, and the user's last_seen_at with it.
func (s *Store) SessionByToken(ctx context.Context, tokenHash []byte, background bool) (Session, User, error) {
	var sess Session
	var u User
	var live, stale bool
	err := s.pool.QueryRow(ctx, `
		SELECT `+sessionCols+`, `+userCols+`, `+sessionLive+`,
			s.last_seen_at <= now() - $2 * interval '1 millisecond'
		FROM sessions s JOIN users u ON u.id = s.user_id WHERE s.token_hash = $1`,
		tokenHash, sessionTouchEvery.Milliseconds()).
		Scan(append(append(sessionDests(&sess), userDests(&u)...), &live, &stale)...)
	if errors.Is(err, pgx.ErrNoRows) {
		return Session{}, User{}, ErrSessionNotFound
	}
	if err != nil {
		return Session{}, User{}, fmt.Errorf("session: %w", err)
	}
	if !live {
		if _, err := s.pool.Exec(ctx, `DELETE FROM sessions WHERE id = $1`, sess.ID); err != nil {
			return Session{}, User{}, fmt.Errorf("session: %w", err)
		}
		return Session{}, User{}, ErrSessionExpired
	}
	if u.Status != StatusActive {
		return Session{}, User{}, ErrUserDisabled
	}
	if stale && !background {
		// The idle check is repeated so a session that expired since the
		// read is not revived.
		err := s.pool.QueryRow(ctx, `
			WITH t AS (UPDATE sessions s SET last_seen_at = now() WHERE s.id = $1 AND `+sessionLive+`
				RETURNING s.user_id, s.last_seen_at)
			UPDATE users u SET last_seen_at = t.last_seen_at FROM t WHERE u.id = t.user_id
			RETURNING t.last_seen_at`, sess.ID).Scan(&sess.LastSeenAt)
		if errors.Is(err, pgx.ErrNoRows) {
			return Session{}, User{}, ErrSessionExpired
		}
		if err != nil {
			return Session{}, User{}, fmt.Errorf("session: %w", err)
		}
	}
	return sess, u, nil
}

// RotateSession gives live session id a new token (login, step-up and TOTP
// enrolment rotate it, against fixation). With stepUp, auth_at becomes now,
// opening the re-authentication window. The absolute expiry is kept.
func (s *Store) RotateSession(ctx context.Context, id int64, newTokenHash []byte, stepUp bool) (Session, error) {
	out, err := scanSession(s.pool.QueryRow(ctx, `
		UPDATE sessions s SET token_hash = $2, last_seen_at = now(),
			auth_at = CASE WHEN $3 THEN now() ELSE s.auth_at END
		WHERE s.id = $1 AND `+sessionLive+` RETURNING `+sessionCols, id, newTokenHash, stepUp))
	if err != nil {
		return Session{}, fmt.Errorf("rotate session: %w", err)
	}
	return out, nil
}

// SessionsOf lists user id's live sessions, most recently seen first.
func (s *Store) SessionsOf(ctx context.Context, userID int64) ([]Session, error) {
	rows, err := s.pool.Query(ctx, `SELECT `+sessionCols+` FROM sessions s
		WHERE s.user_id = $1 AND `+sessionLive+` ORDER BY s.last_seen_at DESC, s.id DESC`, userID)
	if err != nil {
		return nil, fmt.Errorf("sessions: %w", err)
	}
	out, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (Session, error) {
		var x Session
		err := r.Scan(sessionDests(&x)...)
		return x, err
	})
	if err != nil {
		return nil, fmt.Errorf("sessions: %w", err)
	}
	return out, nil
}

// DeleteSessionByToken deletes the session with this token hash (logout)
// and returns it; ErrSessionNotFound when there was none.
func (s *Store) DeleteSessionByToken(ctx context.Context, tokenHash []byte) (Session, error) {
	out, err := scanSession(s.pool.QueryRow(ctx, `DELETE FROM sessions s WHERE s.token_hash = $1 RETURNING `+sessionCols, tokenHash))
	if err != nil {
		return Session{}, fmt.Errorf("delete session: %w", err)
	}
	return out, nil
}

// DeleteSession deletes session id of user userID (a user revoking one of
// their own sessions, or an admin one of the user's). A session of another
// user is ErrSessionNotFound.
func (s *Store) DeleteSession(ctx context.Context, userID, id int64) (Session, error) {
	out, err := scanSession(s.pool.QueryRow(ctx, `DELETE FROM sessions s WHERE s.id = $1 AND s.user_id = $2
		RETURNING `+sessionCols, id, userID))
	if err != nil {
		return Session{}, fmt.Errorf("delete session: %w", err)
	}
	return out, nil
}

func deleteOtherSessions(ctx context.Context, db dbtx, userID, keep int64) (int64, error) {
	tag, err := db.Exec(ctx, `DELETE FROM sessions WHERE user_id = $1 AND id <> $2`, userID, keep)
	if err != nil {
		return 0, err
	}
	return tag.RowsAffected(), nil
}

// DeleteUserSessions deletes user id's sessions except keep (0 keeps none):
// "sign out everywhere", or an admin's revoke. It returns how many.
func (s *Store) DeleteUserSessions(ctx context.Context, userID, keep int64) (int64, error) {
	n, err := deleteOtherSessions(ctx, s.pool, userID, keep)
	if err != nil {
		return 0, fmt.Errorf("delete sessions: %w", err)
	}
	return n, nil
}

// DeleteIdPSessions deletes the sessions of provider named by an IdP
// back-channel logout: by sid when not empty, else by subject. It returns
// the deleted sessions.
func (s *Store) DeleteIdPSessions(ctx context.Context, provider, sid, subject string) ([]Session, error) {
	if provider == "" || (sid == "" && subject == "") {
		return nil, nil
	}
	rows, err := s.pool.Query(ctx, `
		DELETE FROM sessions s WHERE s.provider = $1
			AND (($2 <> '' AND s.idp_sid = $2) OR ($2 = '' AND s.idp_subject = $3))
		RETURNING `+sessionCols, provider, sid, subject)
	if err != nil {
		return nil, fmt.Errorf("delete idp sessions: %w", err)
	}
	out, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (Session, error) {
		var x Session
		err := r.Scan(sessionDests(&x)...)
		return x, err
	})
	if err != nil {
		return nil, fmt.Errorf("delete idp sessions: %w", err)
	}
	return out, nil
}

// ClaimSessionRevalidation claims live session id for an IdP refresh when
// its last revalidation is older than every: revalidated_at moves to now
// in the same statement, so of several concurrent requests exactly one
// gets ok and the session's sealed tokens. No row lock is held across the
// refresh (a lock held over a 10s IdP call would outlive the pool's 5s
// idle-in-transaction limit).
func (s *Store) ClaimSessionRevalidation(ctx context.Context, id int64, every time.Duration) (Session, bool, error) {
	out, err := scanSession(s.pool.QueryRow(ctx, `
		UPDATE sessions s SET revalidated_at = now()
		WHERE s.id = $1 AND `+sessionLive+` AND s.refresh_token_enc IS NOT NULL
			AND (s.revalidated_at IS NULL OR s.revalidated_at <= now() - $2 * interval '1 millisecond')
		RETURNING `+sessionCols, id, every.Milliseconds()))
	if errors.Is(err, ErrSessionNotFound) {
		return Session{}, false, nil
	}
	if err != nil {
		return Session{}, false, fmt.Errorf("claim revalidation: %w", err)
	}
	return out, true, nil
}

// SetSessionIdPTokens stores a session's new sealed IdP tokens after a
// refresh; a nil value keeps the stored one.
func (s *Store) SetSessionIdPTokens(ctx context.Context, id int64, idTokenEnc, refreshTokenEnc []byte) error {
	tag, err := s.pool.Exec(ctx, `UPDATE sessions SET id_token_enc = COALESCE($2, id_token_enc),
		refresh_token_enc = COALESCE($3, refresh_token_enc), revalidated_at = now() WHERE id = $1`,
		id, idTokenEnc, refreshTokenEnc)
	if err != nil {
		return fmt.Errorf("set idp tokens: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return ErrSessionNotFound
	}
	return nil
}

// AuthPurged counts what PurgeAuth removed.
type AuthPurged struct {
	Sessions, Pending, Links, Invites, Tokens int64
}

// revokedTokenKeep is how long a revoked or expired token stays listed.
const revokedTokenKeep = 90 * 24 * time.Hour

// PurgeAuth is the leader's auth sweep, run from Maintain: it deletes
// expired sessions (idle or absolute), expired pending rows, used or
// expired links, and tokens revoked or expired more than 90 days ago, and
// clears expired invites (the invited user stays, for an admin to invite
// again). Every limit is compared with the database clock. On a schema
// older than migration 00017 (Maintain on a database not yet migrated) it
// does nothing.
func (s *Store) PurgeAuth(ctx context.Context) (AuthPurged, error) {
	var p AuthPurged
	var migrated bool
	if err := s.pool.QueryRow(ctx, `SELECT to_regclass('api_tokens') IS NOT NULL`).Scan(&migrated); err != nil {
		return p, fmt.Errorf("purge auth: %w", err)
	}
	if !migrated {
		return p, nil
	}
	steps := []struct {
		n    *int64
		sql  string
		args []any
	}{
		{&p.Sessions, `DELETE FROM sessions s WHERE NOT ` + sessionLive, nil},
		{&p.Pending, `DELETE FROM auth_pending WHERE expires_at <= now()`, nil},
		{&p.Links, `DELETE FROM auth_links WHERE used_at IS NOT NULL OR expires_at <= now()`, nil},
		{&p.Invites, `UPDATE users SET invite_provider = NULL, invite_subject = NULL, invite_expires_at = NULL
			WHERE invite_expires_at <= now()`, nil},
		{&p.Tokens, `DELETE FROM api_tokens WHERE COALESCE(revoked_at, expires_at) <= now() - $1 * interval '1 millisecond'`,
			[]any{revokedTokenKeep.Milliseconds()}},
	}
	for _, st := range steps {
		tag, err := s.pool.Exec(ctx, st.sql, st.args...)
		if err != nil {
			return p, fmt.Errorf("purge auth: %w", err)
		}
		*st.n = tag.RowsAffected()
	}
	return p, nil
}
