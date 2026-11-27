package store

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
)

// ErrIdentityNotFound: no identity has this (issuer, subject) or id.
var ErrIdentityNotFound = errors.New("identity not found")

// ErrIdentityExists: this (issuer, subject) is already linked to a user.
var ErrIdentityExists = errors.New("this identity is already linked to a user")

// Identity is one IdP identity of a user. It is keyed on (Issuer, Subject),
// never on email; Email and Groups are what the IdP last said.
type Identity struct {
	ID                        int64
	UserID                    int64
	Provider, Issuer, Subject string
	Email                     string
	Groups                    []string
	CreatedAt                 time.Time
	LastLoginAt               *time.Time
}

const identityCols = `i.id, i.user_id, i.provider, i.issuer, i.subject, i.email, i.groups, i.created_at, i.last_login_at`

func identityDests(i *Identity) []any {
	return []any{&i.ID, &i.UserID, &i.Provider, &i.Issuer, &i.Subject, &i.Email, &i.Groups, &i.CreatedAt, &i.LastLoginAt}
}

func scanIdentity(row pgx.Row) (Identity, error) {
	var i Identity
	err := row.Scan(identityDests(&i)...)
	if errors.Is(err, pgx.ErrNoRows) {
		return Identity{}, ErrIdentityNotFound
	}
	return i, err
}

func addIdentity(ctx context.Context, tx pgx.Tx, id Identity) (Identity, error) {
	groups := id.Groups
	if groups == nil {
		groups = []string{}
	}
	i, err := scanIdentity(tx.QueryRow(ctx, `
		INSERT INTO user_identities AS i (user_id, provider, issuer, subject, email, groups, created_at, last_login_at)
		VALUES ($1, $2, $3, $4, $5, $6, now(), now())
		RETURNING `+identityCols, id.UserID, id.Provider, id.Issuer, id.Subject, id.Email, groups))
	if isUnique(err, "user_identities_issuer_subject_key") {
		return Identity{}, ErrIdentityExists
	}
	return i, err
}

// AddIdentity links an IdP identity to user id.UserID (a JIT user just
// created, or an admin's manual link), with audit. An identity already
// linked anywhere is ErrIdentityExists. Invites and header users go
// through ClaimInvite and LinkHeaderUser instead.
func (s *Store) AddIdentity(ctx context.Context, id Identity, audit *AuditEntry) (Identity, error) {
	var out Identity
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		var err error
		if out, err = addIdentity(ctx, tx, id); err != nil {
			return err
		}
		return auditIn(ctx, tx, audit, "user", idTarget(id.UserID), map[string]any{"iss": id.Issuer, "sub": id.Subject})
	})
	if err != nil {
		return Identity{}, fmt.Errorf("add identity: %w", err)
	}
	return out, nil
}

// CreateUserWithIdentity creates a user and links its first identity in
// one transaction (OIDC JIT), with audit. A taken username is
// ErrUserExists, and the login is refused: JIT never merges or suffixes.
func (s *Store) CreateUserWithIdentity(ctx context.Context, n NewUser, id Identity, audit *AuditEntry) (User, Identity, error) {
	var u User
	var ident Identity
	if n.Kind == "" {
		n.Kind = KindPerson
	}
	if n.RoleSource == "" {
		n.RoleSource = RoleSourceDefault
	}
	if n.Status == "" {
		n.Status = StatusActive
	}
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		var err error
		if u, err = createUser(ctx, tx, n); err != nil {
			return err
		}
		id.UserID = u.ID
		if ident, err = addIdentity(ctx, tx, id); err != nil {
			return err
		}
		return auditIn(ctx, tx, audit, "user", u.Username,
			map[string]any{"via": n.CreatedVia, "role": n.Role, "iss": id.Issuer, "sub": id.Subject})
	})
	if err != nil {
		return User{}, Identity{}, fmt.Errorf("create user: %w", err)
	}
	return u, ident, nil
}

// IdentityBySubject returns the identity with this (issuer, subject) and
// its user, or ErrIdentityNotFound.
func (s *Store) IdentityBySubject(ctx context.Context, issuer, subject string) (Identity, User, error) {
	var i Identity
	var u User
	err := s.pool.QueryRow(ctx, `SELECT `+identityCols+`, `+userCols+`
		FROM user_identities i JOIN users u ON u.id = i.user_id
		WHERE i.issuer = $1 AND i.subject = $2`, issuer, subject).
		Scan(append(identityDests(&i), userDests(&u)...)...)
	if errors.Is(err, pgx.ErrNoRows) {
		return Identity{}, User{}, ErrIdentityNotFound
	}
	if err != nil {
		return Identity{}, User{}, fmt.Errorf("identity: %w", err)
	}
	return i, u, nil
}

// IdentitiesOf lists a user's identities, oldest first.
func (s *Store) IdentitiesOf(ctx context.Context, userID int64) ([]Identity, error) {
	rows, err := s.pool.Query(ctx, `SELECT `+identityCols+` FROM user_identities i WHERE i.user_id = $1 ORDER BY i.id`, userID)
	if err != nil {
		return nil, fmt.Errorf("identities: %w", err)
	}
	out, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (Identity, error) {
		var i Identity
		err := r.Scan(identityDests(&i)...)
		return i, err
	})
	if err != nil {
		return nil, fmt.Errorf("identities: %w", err)
	}
	return out, nil
}

// TouchIdentity records a login through identity id with the email and
// groups the IdP sent this time.
func (s *Store) TouchIdentity(ctx context.Context, id int64, email string, groups []string) error {
	if groups == nil {
		groups = []string{}
	}
	tag, err := s.pool.Exec(ctx, `UPDATE user_identities SET email = $2, groups = $3, last_login_at = now() WHERE id = $1`,
		id, email, groups)
	if err != nil {
		return fmt.Errorf("touch identity: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return ErrIdentityNotFound
	}
	return nil
}

// DeleteIdentity unlinks identity id from user userID, with audit. It is
// ErrIdentityNotFound when the identity is not that user's.
func (s *Store) DeleteIdentity(ctx context.Context, userID, id int64, audit *AuditEntry) error {
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		i, err := scanIdentity(tx.QueryRow(ctx, `DELETE FROM user_identities i WHERE i.id = $1 AND i.user_id = $2
			RETURNING `+identityCols, id, userID))
		if err != nil {
			return err
		}
		return auditIn(ctx, tx, audit, "user", idTarget(userID), map[string]any{"iss": i.Issuer, "sub": i.Subject})
	})
	if err != nil {
		return fmt.Errorf("delete identity: %w", err)
	}
	return nil
}
