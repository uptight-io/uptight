package store

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"

	"uptight.io/uptight/internal/authz"
)

// BootstrapActor is the actor of the first admin's creation and of the
// setup link the leader logs for them, and both rows' created_by.
const BootstrapActor = "system:bootstrap"

// BootstrapStatus is what BootstrapAdmin did.
type BootstrapStatus string

// The results of BootstrapAdmin.
const (
	// BootstrapCreated: the user was created and given a setup link.
	BootstrapCreated BootstrapStatus = "created"
	// BootstrapReused: the user existed (a native admin with no password)
	// and got a new setup link, replacing its unused ones.
	BootstrapReused BootstrapStatus = "reused"
	// BootstrapSkipped: a usable admin exists; nothing changed.
	BootstrapSkipped BootstrapStatus = "skipped"
	// BootstrapConflict: the username belongs to a user that cannot be the
	// first admin (Reason says why); nothing changed.
	BootstrapConflict BootstrapStatus = "conflict"
)

// BootstrapResult is BootstrapAdmin's answer. ExpiresAt is the link's
// expiry for Created and Reused.
type BootstrapResult struct {
	Status    BootstrapStatus
	Reason    string
	User      User
	ExpiresAt time.Time
}

// bootstrapLockKey is the transaction advisory lock that serialises
// BootstrapAdmin across nodes ("uptboot" in ASCII).
const bootstrapLockKey int64 = 0x7570_7462_6f6f_74

// usableAdminWhere is true for a users row u that is an admin someone can
// sign in as: an active person with a password or an IdP identity, or,
// when $1 (header users are accepted), a header user.
const usableAdminWhere = `u.role = 'admin' AND u.status = 'active' AND u.kind = 'person' AND (
	EXISTS (SELECT 1 FROM user_passwords p WHERE p.user_id = u.id) OR
	EXISTS (SELECT 1 FROM user_identities i WHERE i.user_id = u.id) OR
	($1 AND u.origin = 'header'))`

// HasUsableAdmin reports whether an admin exists that someone can sign in
// as. headerAllowed counts header admins (header and combined mode).
func (s *Store) HasUsableAdmin(ctx context.Context, headerAllowed bool) (bool, error) {
	return s.OtherUsableAdmin(ctx, headerAllowed, 0)
}

// OtherUsableAdmin reports whether a usable admin (see HasUsableAdmin)
// other than the user userID exists.
func (s *Store) OtherUsableAdmin(ctx context.Context, headerAllowed bool, userID int64) (bool, error) {
	var ok bool
	err := s.pool.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM users u WHERE `+usableAdminWhere+` AND u.id <> $2)`,
		headerAllowed, userID).Scan(&ok)
	if err != nil {
		return false, fmt.Errorf("usable admin: %w", err)
	}
	return ok, nil
}

// BootstrapAdmin makes the first admin's setup link while no usable admin
// exists (see HasUsableAdmin), in one transaction under an advisory lock:
// it creates the native admin username, or reuses it when it is a native,
// active admin person with no password, and stores a setup link with
// tokenHash expiring ttl from now, replacing the user's unused setup links.
// Both are audited with actor BootstrapActor; node goes into the link's
// audit detail. A username taken by any other kind of user is Conflict.
func (s *Store) BootstrapAdmin(ctx context.Context, username string, headerAllowed bool, tokenHash []byte,
	ttl time.Duration, node string) (BootstrapResult, error) {
	var res BootstrapResult
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		res = BootstrapResult{}
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock($1)`, bootstrapLockKey); err != nil {
			return err
		}
		var exists bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM users u WHERE `+usableAdminWhere+`)`,
			headerAllowed).Scan(&exists); err != nil {
			return err
		}
		if exists {
			res.Status = BootstrapSkipped
			return nil
		}
		system := func(action string) *AuditEntry {
			return &AuditEntry{At: time.Now(), Actor: BootstrapActor, Action: action, Auth: authz.KindSystem}
		}
		u, err := scanUser(tx.QueryRow(ctx, `SELECT `+userCols+` FROM users u WHERE lower(u.username) = lower($1) FOR UPDATE`,
			username))
		switch {
		case errors.Is(err, ErrUserNotFound):
			u, err = createUser(ctx, tx, NewUser{Username: username, Kind: KindPerson, Origin: OriginNative,
				Role: authz.RoleAdmin, RoleSource: RoleSourceManual, Status: StatusActive,
				CreatedBy: BootstrapActor, CreatedVia: "bootstrap"})
			if err != nil {
				return err
			}
			if err := auditIn(ctx, tx, system("user.create"), "user", u.Username,
				map[string]any{"via": "bootstrap", "role": u.Role}); err != nil {
				return err
			}
			res.Status = BootstrapCreated
		case err != nil:
			return err
		default:
			var hasPassword bool
			if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM user_passwords WHERE user_id = $1)`, u.ID).
				Scan(&hasPassword); err != nil {
				return err
			}
			if reason := bootstrapConflict(u, hasPassword); reason != "" {
				res = BootstrapResult{Status: BootstrapConflict, Reason: reason, User: u}
				return nil
			}
			res.Status = BootstrapReused
		}
		l, err := insertLink(ctx, tx, AuthLink{TokenHash: tokenHash, UserID: u.ID, Purpose: LinkSetup,
			CreatedBy: BootstrapActor}, ttl)
		if err != nil {
			return err
		}
		if err := auditIn(ctx, tx, system("auth.setup_link_created"), "user", u.Username,
			map[string]any{"purpose": LinkSetup, "bootstrap": true, "node": node}); err != nil {
			return err
		}
		res.User, res.ExpiresAt = u, l.ExpiresAt
		return nil
	})
	if err != nil {
		return BootstrapResult{}, fmt.Errorf("bootstrap admin: %w", err)
	}
	return res, nil
}

// bootstrapConflict says why u cannot be the first admin, or "" when it can.
func bootstrapConflict(u User, hasPassword bool) string {
	switch {
	case u.Kind != KindPerson:
		return "is a service account"
	case u.Origin != OriginNative:
		return "is a " + u.Origin + " user"
	case u.Status != StatusActive:
		return "is " + u.Status
	case u.Role != authz.RoleAdmin:
		return "is not an admin"
	case hasPassword:
		return "has a password"
	}
	return ""
}
