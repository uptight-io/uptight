package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"uptight.io/uptight/internal/authz"
)

// User kinds, origins, role sources and statuses (section 2 of the auth plan).
const (
	KindPerson  = "person"
	KindService = "service"

	OriginNative = "native"
	OriginHeader = "header"

	RoleSourceManual  = "manual"
	RoleSourceDefault = "default"
	RoleSourceIdP     = "idp"
	RoleSourceConfig  = "config"

	StatusInvited  = "invited"
	StatusActive   = "active"
	StatusDisabled = "disabled"
)

// ReservedUsernames are actor names the audit log already gives to things
// that are not people: the api_token, the git config, the config poll,
// central itself, unknown actors, uptight-web's relay token and default
// user, and the fixed actors uptight-web sends for the status listener and
// its startup check. No native user or service account may take one, so
// an audit row stays unambiguous. The header user "web" (uptight-web's
// default user) is the one exception.
var ReservedUsernames = []string{"api", "git", "poll", "status-page", "system", "unknown", "uptight-web", "web"}

// Errors of the users API.
var (
	ErrUserNotFound = errors.New("user not found")
	// ErrUserExists: another user has this username, ignoring case.
	ErrUserExists = errors.New("a user with this username exists")
	// ErrUserDisabled: the user (or a token's owner) is not active.
	ErrUserDisabled = errors.New("user is not active")
	// ErrHeaderConflict: a header name equals a native user's username.
	// Header identities never resolve to native users.
	ErrHeaderConflict = errors.New("header name belongs to a native user")
	// ErrLastAdmin: the change would leave no active admin.
	ErrLastAdmin = errors.New("the last active admin cannot be disabled or demoted")
	// ErrConfigManaged: the role comes from server.yaml and changes only there.
	ErrConfigManaged = errors.New("this user's role is set in server.yaml")
	// ErrInviteNotFound: no live invite for this provider matches.
	ErrInviteNotFound = errors.New("invite not found or expired")
	// ErrInviteAmbiguous: a verified email matches the invites of several users.
	ErrInviteAmbiguous = errors.New("several invites match this email")
	// ErrLinkRefused: only a header user with no password and no identity
	// may be linked to an IdP identity.
	ErrLinkRefused = errors.New("only a header user without a password or identity can be linked")
)

// User is one users row. Locked is computed with the database clock when
// the row is read: password login is locked until LockedUntil.
type User struct {
	ID                             int64
	Username, DisplayName, Email   string
	EmailVerified                  bool
	Kind, Origin                   string
	Role                           authz.Role
	RoleSource                     string
	Status                         string
	InviteProvider, InviteSubject  string
	InviteExpiresAt                *time.Time
	FailedLogins                   int
	FailedWindowStart, LockedUntil *time.Time
	Locked                         bool
	CreatedAt                      time.Time
	CreatedBy, CreatedVia          string
	UpdatedAt                      time.Time
	UpdatedBy                      string
	LastLoginAt, LastSeenAt        *time.Time
	DisabledAt                     *time.Time
	DisabledBy                     string
}

// Active reports whether the user may act at all.
func (u User) Active() bool { return u.Status == StatusActive }

// userCols reads a users row aliased u, in scanUser's order.
const userCols = `u.id, u.username, u.display_name, u.email, u.email_verified, u.kind, u.origin, u.role,
	u.role_source, u.status, COALESCE(u.invite_provider, ''), COALESCE(u.invite_subject, ''), u.invite_expires_at,
	u.failed_logins, u.failed_window_start, u.locked_until, COALESCE(u.locked_until > now(), false),
	u.created_at, u.created_by, u.created_via, u.updated_at, u.updated_by,
	u.last_login_at, u.last_seen_at, u.disabled_at, COALESCE(u.disabled_by, '')`

// userDests returns scan destinations for userCols into u.
func userDests(u *User) []any {
	return []any{&u.ID, &u.Username, &u.DisplayName, &u.Email, &u.EmailVerified, &u.Kind, &u.Origin, &u.Role,
		&u.RoleSource, &u.Status, &u.InviteProvider, &u.InviteSubject, &u.InviteExpiresAt,
		&u.FailedLogins, &u.FailedWindowStart, &u.LockedUntil, &u.Locked,
		&u.CreatedAt, &u.CreatedBy, &u.CreatedVia, &u.UpdatedAt, &u.UpdatedBy,
		&u.LastLoginAt, &u.LastSeenAt, &u.DisabledAt, &u.DisabledBy}
}

func scanUser(row pgx.Row) (User, error) {
	var u User
	err := row.Scan(userDests(&u)...)
	if errors.Is(err, pgx.ErrNoRows) {
		return User{}, ErrUserNotFound
	}
	return u, err
}

// isUnique reports whether err is a unique violation of constraint name.
func isUnique(err error, name string) bool {
	var pgErr *pgconn.PgError
	return errors.As(err, &pgErr) && pgErr.Code == "23505" && pgErr.ConstraintName == name
}

// withDetail returns detail (a JSON object, or empty) with add merged in.
func withDetail(detail json.RawMessage, add map[string]any) json.RawMessage {
	m := map[string]any{}
	if len(detail) > 0 && json.Unmarshal(detail, &m) != nil {
		m = map[string]any{}
	}
	for k, v := range add {
		m[k] = v
	}
	b, err := json.Marshal(m)
	if err != nil {
		return detail
	}
	return b
}

// auditIn writes audit inside tx when it is not nil. An empty Target
// becomes target; an empty TargetKind becomes kind.
func auditIn(ctx context.Context, tx pgx.Tx, audit *AuditEntry, kind, target string, add map[string]any) error {
	if audit == nil {
		return nil
	}
	e := *audit
	if e.TargetKind == "" {
		e.TargetKind = kind
	}
	if e.Target == "" {
		e.Target = target
	}
	if len(add) > 0 {
		e.Detail = withDetail(e.Detail, add)
	}
	return insertAudit(ctx, tx, e)
}

// NewUser is a user to create. Status is StatusActive or StatusInvited
// (default active); Kind defaults to person and RoleSource to manual.
// InviteTTL, with InviteProvider, makes an OIDC invite that expires then.
type NewUser struct {
	Username, DisplayName, Email  string
	EmailVerified                 bool
	Kind, Origin                  string
	Role                          authz.Role
	RoleSource                    string
	Status                        string
	InviteProvider, InviteSubject string
	InviteTTL                     time.Duration
	CreatedBy, CreatedVia         string
}

// CreateUser creates n, with audit (target kind "user", target the
// username, when empty) in the same transaction. A username taken by
// another user, ignoring case, is ErrUserExists.
func (s *Store) CreateUser(ctx context.Context, n NewUser, audit *AuditEntry) (User, error) {
	if n.Kind == "" {
		n.Kind = KindPerson
	}
	if n.RoleSource == "" {
		n.RoleSource = RoleSourceManual
	}
	if n.Status == "" {
		n.Status = StatusActive
	}
	if n.Status == StatusDisabled {
		return User{}, fmt.Errorf("create user: a new user cannot be disabled")
	}
	var u User
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		var err error
		u, err = createUser(ctx, tx, n)
		if err != nil {
			return err
		}
		return auditIn(ctx, tx, audit, "user", u.Username, map[string]any{"via": n.CreatedVia, "role": n.Role})
	})
	if err != nil {
		return User{}, err
	}
	return u, nil
}

func createUser(ctx context.Context, tx pgx.Tx, n NewUser) (User, error) {
	var provider, subject *string
	var inviteMS *int64
	if n.InviteProvider != "" {
		provider, subject = &n.InviteProvider, &n.InviteSubject
		ms := n.InviteTTL.Milliseconds()
		inviteMS = &ms
	}
	u, err := scanUser(tx.QueryRow(ctx, `
		INSERT INTO users AS u (username, display_name, email, email_verified, kind, origin, role, role_source, status,
			invite_provider, invite_subject, invite_expires_at, created_at, created_by, created_via, updated_at, updated_by)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, now() + $12 * interval '1 millisecond',
			now(), $13, $14, now(), $13)
		RETURNING `+userCols,
		n.Username, n.DisplayName, n.Email, n.EmailVerified, n.Kind, n.Origin, n.Role, n.RoleSource, n.Status,
		provider, subject, inviteMS, n.CreatedBy, n.CreatedVia))
	if isUnique(err, "users_username") {
		return User{}, ErrUserExists
	}
	if err != nil {
		return User{}, fmt.Errorf("create user: %w", err)
	}
	return u, nil
}

// EnsureHeaderUser returns the user a proxy header names, creating an
// origin=header user with role defaultRole (role source "default") on its
// first request, with audit in the same transaction. created reports a new
// user. A name equal to a native user's username, ignoring case, is
// ErrHeaderConflict with that user: header identities never resolve to
// native users. A disabled header user is returned as it is; the caller
// refuses it.
func (s *Store) EnsureHeaderUser(ctx context.Context, name string, defaultRole authz.Role, audit *AuditEntry) (u User, created bool, err error) {
	u, err = scanUser(s.pool.QueryRow(ctx, `SELECT `+userCols+` FROM users u WHERE lower(u.username) = lower($1)`, name))
	if err == nil {
		return headerUser(u)
	}
	if !errors.Is(err, ErrUserNotFound) {
		return User{}, false, fmt.Errorf("header user: %w", err)
	}
	err = pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		var err error
		u, err = scanUser(tx.QueryRow(ctx, `
			INSERT INTO users AS u (username, origin, role, role_source, status, created_at, created_by, created_via,
				updated_at, updated_by)
			VALUES ($1, 'header', $2, 'default', 'active', now(), $1, 'header', now(), $1)
			ON CONFLICT ((lower(username))) DO NOTHING
			RETURNING `+userCols, name, defaultRole))
		if errors.Is(err, ErrUserNotFound) {
			return nil // another request created it first
		}
		if err != nil {
			return err
		}
		created = true
		return auditIn(ctx, tx, audit, "user", u.Username, map[string]any{"via": "header", "role": defaultRole})
	})
	if err != nil {
		return User{}, false, fmt.Errorf("header user: %w", err)
	}
	if created {
		return u, true, nil
	}
	u, err = scanUser(s.pool.QueryRow(ctx, `SELECT `+userCols+` FROM users u WHERE lower(u.username) = lower($1)`, name))
	if err != nil {
		return User{}, false, fmt.Errorf("header user: %w", err)
	}
	return headerUser(u)
}

func headerUser(u User) (User, bool, error) {
	if u.Origin != OriginHeader {
		return u, false, ErrHeaderConflict
	}
	return u, false, nil
}

// UserByID returns one user, or ErrUserNotFound.
func (s *Store) UserByID(ctx context.Context, id int64) (User, error) {
	return scanUser(s.pool.QueryRow(ctx, `SELECT `+userCols+` FROM users u WHERE u.id = $1`, id))
}

// UserByUsername returns the user with this username, ignoring case, or
// ErrUserNotFound.
func (s *Store) UserByUsername(ctx context.Context, username string) (User, error) {
	return scanUser(s.pool.QueryRow(ctx, `SELECT `+userCols+` FROM users u WHERE lower(u.username) = lower($1)`, username))
}

// UserFilter selects users; empty fields match everything. Query matches
// part of the username, display name or email, ignoring case.
type UserFilter struct {
	Status       string
	Role         authz.Role
	Origin, Kind string
	Query        string
}

// UserListItem is a user with the facts the Users page shows next to it.
type UserListItem struct {
	User
	HasPassword  bool
	TOTP         bool // a confirmed TOTP enrolment
	Identities   int
	LiveTokens   int
	LastTokenUse *time.Time
	Passkeys     int
}

// ListUsers returns the users matching f, by username.
func (s *Store) ListUsers(ctx context.Context, f UserFilter) ([]UserListItem, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT `+userCols+`,
			EXISTS (SELECT 1 FROM user_passwords p WHERE p.user_id = u.id),
			EXISTS (SELECT 1 FROM user_totp t WHERE t.user_id = u.id AND t.confirmed_at IS NOT NULL),
			(SELECT count(*) FROM user_identities i WHERE i.user_id = u.id),
			(SELECT count(*) FROM api_tokens k WHERE k.owner_id = u.id AND k.revoked_at IS NULL AND k.expires_at > now()),
			(SELECT max(k.last_used_at) FROM api_tokens k WHERE k.owner_id = u.id),
			(SELECT count(*) FROM user_passkeys pk WHERE pk.user_id = u.id)
		FROM users u
		WHERE ($1 = '' OR u.status = $1) AND ($2 = '' OR u.role = $2) AND ($3 = '' OR u.origin = $3)
			AND ($4 = '' OR u.kind = $4)
			AND ($5 = '' OR strpos(lower(u.username || ' ' || u.display_name || ' ' || u.email), lower($5)) > 0)
		ORDER BY lower(u.username), u.id`, f.Status, f.Role, f.Origin, f.Kind, f.Query)
	if err != nil {
		return nil, fmt.Errorf("list users: %w", err)
	}
	out, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (UserListItem, error) {
		var it UserListItem
		err := r.Scan(append(userDests(&it.User), &it.HasPassword, &it.TOTP, &it.Identities, &it.LiveTokens, &it.LastTokenUse,
			&it.Passkeys)...)
		return it, err
	})
	if err != nil {
		return nil, fmt.Errorf("list users: %w", err)
	}
	return out, nil
}

// CountActiveAdmins counts the active admins (zero shows the login page's
// "no administrator yet" hint).
func (s *Store) CountActiveAdmins(ctx context.Context) (int, error) {
	var n int
	err := s.pool.QueryRow(ctx, `SELECT count(*) FROM users WHERE role = 'admin' AND status = 'active'`).Scan(&n)
	return n, err
}

// CountPendingUsers counts the active users waiting for a role (role
// none), for the admins' pending badge.
func (s *Store) CountPendingUsers(ctx context.Context) (int, error) {
	var n int
	err := s.pool.QueryRow(ctx, `SELECT count(*) FROM users WHERE role = 'none' AND status = 'active'`).Scan(&n)
	return n, err
}

// lockUser locks the user row for an update and returns it.
func lockUser(ctx context.Context, tx pgx.Tx, id int64) (User, error) {
	return scanUser(tx.QueryRow(ctx, `SELECT `+userCols+` FROM users u WHERE u.id = $1 FOR UPDATE`, id))
}

// lockAdmins locks every active admin row, in id order, and returns their
// ids. A change that may remove an admin takes these locks before it locks
// its target, so two transactions removing different admins at once
// serialise here without a deadlock, and the second sees the first's result.
func lockAdmins(ctx context.Context, tx pgx.Tx) ([]int64, error) {
	rows, err := tx.Query(ctx, `SELECT id FROM users WHERE role = 'admin' AND status = 'active' ORDER BY id FOR UPDATE`)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowTo[int64])
}

// lockForAdminChange locks the active admins and then user id, and fails
// with ErrLastAdmin when the user is an active admin and no other active
// admin exists.
func lockForAdminChange(ctx context.Context, tx pgx.Tx, id int64) (User, error) {
	admins, err := lockAdmins(ctx, tx)
	if err != nil {
		return User{}, err
	}
	u, err := lockUser(ctx, tx, id)
	if err != nil {
		return User{}, err
	}
	if u.Role != authz.RoleAdmin || u.Status != StatusActive {
		return u, nil
	}
	for _, a := range admins {
		if a != u.ID {
			return u, nil
		}
	}
	return u, ErrLastAdmin
}

// SetUserRole changes a user's role and role source, with audit in the same
// transaction; its detail gains from, to and source. It refuses to demote
// the last active admin (ErrLastAdmin) and to change a role that comes
// from server.yaml unless source is "config" (ErrConfigManaged). A change
// to the same role and source changes nothing and writes no audit row. It
// returns the user before and after.
func (s *Store) SetUserRole(ctx context.Context, id int64, role authz.Role, source, by string, audit *AuditEntry) (before, after User, err error) {
	err = pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		var err error
		var guard error
		if role == authz.RoleAdmin {
			before, err = lockUser(ctx, tx, id)
		} else {
			before, err = lockForAdminChange(ctx, tx, id)
			if errors.Is(err, ErrLastAdmin) {
				guard, err = err, nil
			}
		}
		if err != nil {
			return err
		}
		after = before
		if before.Role == role && before.RoleSource == source {
			return nil
		}
		if before.RoleSource == RoleSourceConfig && source != RoleSourceConfig {
			return ErrConfigManaged
		}
		if guard != nil {
			return guard
		}
		after, err = scanUser(tx.QueryRow(ctx, `
			UPDATE users u SET role = $2, role_source = $3, updated_at = now(), updated_by = $4
			WHERE u.id = $1 RETURNING `+userCols, id, role, source, by))
		if err != nil {
			return err
		}
		return auditIn(ctx, tx, audit, "user", before.Username,
			map[string]any{"from": before.Role, "to": role, "source": source})
	})
	if err != nil {
		return User{}, User{}, fmt.Errorf("set user role: %w", err)
	}
	return before, after, nil
}

// DisableUser disables a user in one transaction: it sets the status,
// deletes the user's sessions, pending sign-in rows and unused links (their
// tokens stop working because token checks require an active owner),
// and writes audit. Disabling the last active admin is ErrLastAdmin. A user
// already disabled is returned unchanged, with no audit row.
func (s *Store) DisableUser(ctx context.Context, id int64, by string, audit *AuditEntry) (User, error) {
	var u User
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		var err error
		u, err = lockForAdminChange(ctx, tx, id)
		if err != nil {
			return err
		}
		if u.Status == StatusDisabled {
			return nil
		}
		u, err = scanUser(tx.QueryRow(ctx, `
			UPDATE users u SET status = 'disabled', disabled_at = now(), disabled_by = $2,
				updated_at = now(), updated_by = $2
			WHERE u.id = $1 RETURNING `+userCols, id, by))
		if err != nil {
			return err
		}
		tag, err := tx.Exec(ctx, `DELETE FROM sessions WHERE user_id = $1`, id)
		if err != nil {
			return err
		}
		sessions := tag.RowsAffected()
		if _, err := tx.Exec(ctx, `DELETE FROM auth_pending WHERE user_id = $1`, id); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `DELETE FROM auth_links WHERE user_id = $1 AND used_at IS NULL`, id); err != nil {
			return err
		}
		return auditIn(ctx, tx, audit, "user", u.Username, map[string]any{"sessions_revoked": sessions})
	})
	if err != nil {
		return User{}, fmt.Errorf("disable user: %w", err)
	}
	return u, nil
}

// EnableUser makes a disabled user active again, with audit. A user that is
// not disabled is returned unchanged, with no audit row.
func (s *Store) EnableUser(ctx context.Context, id int64, by string, audit *AuditEntry) (User, error) {
	var u User
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		var err error
		u, err = lockUser(ctx, tx, id)
		if err != nil || u.Status != StatusDisabled {
			return err
		}
		u, err = scanUser(tx.QueryRow(ctx, `
			UPDATE users u SET status = 'active', disabled_at = NULL, disabled_by = NULL,
				failed_logins = 0, failed_window_start = NULL, locked_until = NULL,
				updated_at = now(), updated_by = $2
			WHERE u.id = $1 RETURNING `+userCols, id, by))
		if err != nil {
			return err
		}
		return auditIn(ctx, tx, audit, "user", u.Username, nil)
	})
	if err != nil {
		return User{}, fmt.Errorf("enable user: %w", err)
	}
	return u, nil
}

// UserProfile is the editable description of a user. It never identifies
// the user.
type UserProfile struct {
	DisplayName, Email string
	EmailVerified      bool
}

// SetUserProfile replaces a user's display name and email.
func (s *Store) SetUserProfile(ctx context.Context, id int64, p UserProfile, by string) (User, error) {
	u, err := scanUser(s.pool.QueryRow(ctx, `
		UPDATE users u SET display_name = $2, email = $3, email_verified = $4, updated_at = now(), updated_by = $5
		WHERE u.id = $1 RETURNING `+userCols, id, p.DisplayName, p.Email, p.EmailVerified, by))
	if err != nil {
		return User{}, fmt.Errorf("set user profile: %w", err)
	}
	return u, nil
}

// PurgeUserPII blanks a user's display name and email, and the email of
// each of their identities, and renames each of their passkeys to
// "Passkey <id>" (the names are the user's own words), for a privacy
// request; with audit.
func (s *Store) PurgeUserPII(ctx context.Context, id int64, by string, audit *AuditEntry) (User, error) {
	var u User
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		var err error
		u, err = scanUser(tx.QueryRow(ctx, `
			UPDATE users u SET display_name = '', email = '', email_verified = false, updated_at = now(), updated_by = $2
			WHERE u.id = $1 RETURNING `+userCols, id, by))
		if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `UPDATE user_identities SET email = '' WHERE user_id = $1`, id); err != nil {
			return err
		}
		// Two steps: a user's own "Passkey 7" on another row would collide
		// with a row renamed to it before that row is renamed in turn.
		// Names never hold control characters, so the first step's names
		// collide with none.
		if _, err := tx.Exec(ctx, `UPDATE user_passkeys SET name = chr(1) || id WHERE user_id = $1`, id); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `UPDATE user_passkeys SET name = 'Passkey ' || id WHERE user_id = $1`, id); err != nil {
			return err
		}
		return auditIn(ctx, tx, audit, "user", u.Username, nil)
	})
	if err != nil {
		return User{}, fmt.Errorf("purge user: %w", err)
	}
	return u, nil
}

// Lockout is the per-account password lockout: Max failures within Window
// lock password login for Lock.
type Lockout struct {
	Max          int
	Window, Lock time.Duration
}

// RecordLoginFailure counts one failed password login of user id, using
// the database clock. A failure outside the current window starts a new
// one. The failure that reaches l.Max locks password login for l.Lock and
// resets the count, so after the lock a fresh l.Max failures are needed.
// An active lock is never extended. locked reports a lock now in force;
// newly reports that this failure set it.
func (s *Store) RecordLoginFailure(ctx context.Context, id int64, l Lockout) (locked, newly bool, until *time.Time, err error) {
	const expired = `(failed_window_start IS NULL OR failed_window_start <= now() - $3 * interval '1 millisecond')`
	const count = `(CASE WHEN ` + expired + ` THEN 1 ELSE failed_logins + 1 END)`
	const active = `(locked_until IS NOT NULL AND locked_until > now())`
	const lock = `(` + count + ` >= $2 AND NOT ` + active + `)`
	err = s.pool.QueryRow(ctx, `
		UPDATE users SET
			failed_logins = CASE WHEN `+lock+` THEN 0 ELSE `+count+` END,
			failed_window_start = CASE WHEN `+lock+` THEN NULL WHEN `+expired+` THEN now() ELSE failed_window_start END,
			locked_until = CASE WHEN `+lock+` THEN now() + $4 * interval '1 millisecond' ELSE locked_until END
		WHERE id = $1
		RETURNING COALESCE(locked_until > now(), false), locked_until,
			-- a lock this statement set leaves the count reset; a failure
			-- during an older lock counts 1 in a new window
			COALESCE(locked_until > now(), false) AND failed_logins = 0 AND failed_window_start IS NULL`,
		id, l.Max, l.Window.Milliseconds(), l.Lock.Milliseconds()).Scan(&locked, &until, &newly)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, false, nil, ErrUserNotFound
	}
	if err != nil {
		return false, false, nil, fmt.Errorf("record login failure: %w", err)
	}
	return locked, newly, until, nil
}

// RecordLogin notes a successful sign-in of user id: last_login_at is set
// and the failure count cleared.
func (s *Store) RecordLogin(ctx context.Context, id int64) error {
	tag, err := s.pool.Exec(ctx, `UPDATE users SET last_login_at = now(), last_seen_at = now(), failed_logins = 0,
		failed_window_start = NULL WHERE id = $1`, id)
	if err != nil {
		return fmt.Errorf("record login: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return ErrUserNotFound
	}
	return nil
}

// UnlockUser clears a password lockout and the failure count, with audit.
func (s *Store) UnlockUser(ctx context.Context, id int64, by string, audit *AuditEntry) (User, error) {
	var u User
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		var err error
		u, err = scanUser(tx.QueryRow(ctx, `
			UPDATE users u SET failed_logins = 0, failed_window_start = NULL, locked_until = NULL,
				updated_at = now(), updated_by = $2
			WHERE u.id = $1 RETURNING `+userCols, id, by))
		if err != nil {
			return err
		}
		return auditIn(ctx, tx, audit, "user", u.Username, nil)
	})
	if err != nil {
		return User{}, fmt.Errorf("unlock user: %w", err)
	}
	return u, nil
}

// SetUserInvite gives user id an OIDC invite for provider, claimable by
// subject (when not empty) or by the user's verified email, until ttl from
// now; with audit. A disabled user cannot be invited (ErrUserDisabled).
func (s *Store) SetUserInvite(ctx context.Context, id int64, provider, subject string, ttl time.Duration, by string, audit *AuditEntry) (User, error) {
	var u User
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		var err error
		u, err = lockUser(ctx, tx, id)
		if err != nil {
			return err
		}
		if u.Status == StatusDisabled {
			return ErrUserDisabled
		}
		u, err = scanUser(tx.QueryRow(ctx, `
			UPDATE users u SET invite_provider = $2, invite_subject = $3,
				invite_expires_at = now() + $4 * interval '1 millisecond', updated_at = now(), updated_by = $5
			WHERE u.id = $1 RETURNING `+userCols, id, provider, subject, ttl.Milliseconds(), by))
		if err != nil {
			return err
		}
		return auditIn(ctx, tx, audit, "user", u.Username, map[string]any{"provider": provider})
	})
	if err != nil {
		return User{}, fmt.Errorf("invite user: %w", err)
	}
	return u, nil
}

// FindInvite returns the user whose live invite for provider matches: by
// subject first, else by email when emailVerified (an unverified email
// never matches). Disabled users never match. Several users matching the
// same email is ErrInviteAmbiguous; none is ErrInviteNotFound.
func (s *Store) FindInvite(ctx context.Context, provider, subject, email string, emailVerified bool) (User, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT `+userCols+`, (u.invite_subject <> '' AND u.invite_subject = $2) AS by_subject FROM users u
		WHERE u.invite_provider = $1 AND u.invite_expires_at > now() AND u.status <> 'disabled'
			AND ((u.invite_subject <> '' AND u.invite_subject = $2)
				OR ($4 AND $3 <> '' AND u.email <> '' AND lower(u.email) = lower($3)))
		ORDER BY by_subject DESC, u.id LIMIT 3`, provider, subject, email, emailVerified)
	if err != nil {
		return User{}, fmt.Errorf("find invite: %w", err)
	}
	type match struct {
		u         User
		bySubject bool
	}
	ms, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (match, error) {
		var m match
		err := r.Scan(append(userDests(&m.u), &m.bySubject)...)
		return m, err
	})
	if err != nil {
		return User{}, fmt.Errorf("find invite: %w", err)
	}
	switch {
	case len(ms) == 0:
		return User{}, ErrInviteNotFound
	case ms[0].bySubject:
		return ms[0].u, nil
	case len(ms) > 1:
		return User{}, ErrInviteAmbiguous
	}
	return ms[0].u, nil
}

// ClaimInvite completes user id's invite at its first OIDC login in one
// transaction: the invite must still be live, for id.Provider, and the user
// not disabled (else ErrInviteNotFound); the identity is added (an
// identity already linked anywhere is ErrIdentityExists); the user becomes
// active and native, and the invite is cleared. From then on only the
// identity's (issuer, subject) is used. With audit, whose detail gains iss
// and sub.
func (s *Store) ClaimInvite(ctx context.Context, userID int64, id Identity, audit *AuditEntry) (User, Identity, error) {
	var u User
	var ident Identity
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		var live bool
		err := tx.QueryRow(ctx, `SELECT COALESCE(invite_provider = $2 AND invite_expires_at > now(), false)
				AND status <> 'disabled'
			FROM users WHERE id = $1 FOR UPDATE`, userID, id.Provider).Scan(&live)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrUserNotFound
		}
		if err != nil {
			return err
		}
		if !live {
			return ErrInviteNotFound
		}
		id.UserID = userID
		if ident, err = addIdentity(ctx, tx, id); err != nil {
			return err
		}
		u, err = scanUser(tx.QueryRow(ctx, `
			UPDATE users u SET status = 'active', origin = 'native', invite_provider = NULL, invite_subject = NULL,
				invite_expires_at = NULL, updated_at = now(), updated_by = 'oidc:' || $2
			WHERE u.id = $1 RETURNING `+userCols, userID, id.Provider))
		if err != nil {
			return err
		}
		return auditIn(ctx, tx, audit, "user", u.Username, map[string]any{"iss": id.Issuer, "sub": id.Subject})
	})
	if err != nil {
		return User{}, Identity{}, fmt.Errorf("claim invite: %w", err)
	}
	return u, ident, nil
}

// LinkHeaderUser links an IdP identity to an existing header user (the
// opt-in link_existing rules) in one transaction. Only an active
// origin=header user with no password and no identity can be linked
// (ErrLinkRefused); the user becomes native, so header assertions for the
// name are refused from then on. With audit, whose detail gains iss and sub.
func (s *Store) LinkHeaderUser(ctx context.Context, userID int64, id Identity, audit *AuditEntry) (User, Identity, error) {
	var u User
	var ident Identity
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		var ok bool
		err := tx.QueryRow(ctx, `
			SELECT origin = 'header' AND status = 'active'
				AND NOT EXISTS (SELECT 1 FROM user_passwords WHERE user_id = users.id)
				AND NOT EXISTS (SELECT 1 FROM user_identities WHERE user_id = users.id)
			FROM users WHERE id = $1 FOR UPDATE`, userID).Scan(&ok)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrUserNotFound
		}
		if err != nil {
			return err
		}
		if !ok {
			return ErrLinkRefused
		}
		id.UserID = userID
		if ident, err = addIdentity(ctx, tx, id); err != nil {
			return err
		}
		u, err = scanUser(tx.QueryRow(ctx, `
			UPDATE users u SET origin = 'native', updated_at = now(), updated_by = 'oidc:' || $2
			WHERE u.id = $1 RETURNING `+userCols, userID, id.Provider))
		if err != nil {
			return err
		}
		return auditIn(ctx, tx, audit, "user", u.Username, map[string]any{"iss": id.Issuer, "sub": id.Subject})
	})
	if err != nil {
		return User{}, Identity{}, fmt.Errorf("link header user: %w", err)
	}
	return u, ident, nil
}

// AuditActor is one distinct audit actor with no user of that name.
type AuditActor struct {
	Name   string
	Rows   int
	LastAt time.Time
}

// AuditActorsWithoutUser lists the distinct audit_log actors that no user
// has as username (ignoring case), most recent first, so header-era actors
// can be imported as header users before they next act. It leaves out the
// actors that are never people: the built-in ones (api, git, poll, system,
// unknown, the status listener's status-page, an older uptight-web's
// uptight-web, the remediation actor uptight), the cli:, mcp:,
// maintenance:, idp:, token: and agent: prefixes, and the names in
// exclude (ignoring case): the caller passes the maintenance tokens of
// server.yaml, whose bare names were the actor before 0.11.
func (s *Store) AuditActorsWithoutUser(ctx context.Context, exclude []string) ([]AuditActor, error) {
	lower := []string{"api", "git", "poll", "system", "unknown", "status-page", "uptight-web",
		strings.ToLower(RemediationAuditActor)}
	for _, n := range exclude {
		lower = append(lower, strings.ToLower(n))
	}
	rows, err := s.pool.Query(ctx, `
		SELECT a.actor, count(*), max(a.at) FROM audit_log a
		WHERE lower(a.actor) <> ALL($1::text[])
			AND a.actor !~ '^(cli|mcp|maintenance|idp|token|agent):'
			AND NOT EXISTS (SELECT 1 FROM users u WHERE lower(u.username) = lower(a.actor))
		GROUP BY a.actor ORDER BY max(a.at) DESC, a.actor`, lower)
	if err != nil {
		return nil, fmt.Errorf("audit actors: %w", err)
	}
	out, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (AuditActor, error) {
		var a AuditActor
		err := r.Scan(&a.Name, &a.Rows, &a.LastAt)
		return a, err
	})
	if err != nil {
		return nil, fmt.Errorf("audit actors: %w", err)
	}
	return out, nil
}

// idTarget formats an id as an audit target.
func idTarget(id int64) string { return strconv.FormatInt(id, 10) }
