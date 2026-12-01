package store

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
)

// Errors of the passkeys API.
var (
	// ErrPasskeyNotFound: the user has no passkey with this id or
	// credential id.
	ErrPasskeyNotFound = errors.New("passkey not found")
	// ErrPasskeyExists: a passkey with this credential id is registered,
	// to this user or another. It is refused, never replaced.
	ErrPasskeyExists = errors.New("this passkey is already registered")
	// ErrPasskeyNameTaken: the user has another passkey of this name,
	// ignoring case.
	ErrPasskeyNameTaken = errors.New("a passkey with this name exists")
	// ErrTooManyPasskeys: the user has MaxPasskeys passkeys.
	ErrTooManyPasskeys = errors.New("too many passkeys")
)

// MaxPasskeys caps one user's passkeys.
const MaxPasskeys = 20

// Passkey is one user_passkeys row: a WebAuthn credential of a local
// account, as the auth layer hands it over after verifying it. The store
// never parses or verifies a credential itself. RPID is the relying party
// the passkey was registered for; it works only there. CloneWarningAt is
// set when a sign-in showed a signature counter that did not move forward:
// the passkey is refused from then on, until it is removed.
type Passkey struct {
	ID, UserID                                int64
	CredentialID, PublicKey, AAGUID           []byte
	SignCount                                 uint32
	Transports                                []string
	AttestationType, Attachment, RPID, Name   string
	BackupEligible, BackupState, UserVerified bool
	CreatedAt                                 time.Time
	LastUsedAt, CloneWarningAt                *time.Time
}

// passkeyCols reads a user_passkeys row aliased pk, in passkeyDests' order.
const passkeyCols = `pk.id, pk.user_id, pk.credential_id, pk.public_key, pk.aaguid, pk.sign_count, pk.transports,
	pk.attestation_type, pk.attachment, pk.rp_id, pk.name, pk.backup_eligible, pk.backup_state, pk.user_verified,
	pk.created_at, pk.last_used_at, pk.clone_warning_at`

// passkeyDests returns scan destinations for passkeyCols into p; count
// takes sign_count, which the caller converts.
func passkeyDests(p *Passkey, count *int64) []any {
	return []any{&p.ID, &p.UserID, &p.CredentialID, &p.PublicKey, &p.AAGUID, count, &p.Transports,
		&p.AttestationType, &p.Attachment, &p.RPID, &p.Name, &p.BackupEligible, &p.BackupState, &p.UserVerified,
		&p.CreatedAt, &p.LastUsedAt, &p.CloneWarningAt}
}

func scanPasskey(row pgx.Row, extra ...any) (Passkey, error) {
	var p Passkey
	var count int64
	err := row.Scan(append(passkeyDests(&p, &count), extra...)...)
	if errors.Is(err, pgx.ErrNoRows) {
		return Passkey{}, ErrPasskeyNotFound
	}
	if err != nil {
		return Passkey{}, err
	}
	p.SignCount = uint32(count)
	if p.Transports == nil {
		p.Transports = []string{}
	}
	return p, nil
}

// aaguidText formats a 16-byte AAGUID the usual UUID way, for audit.
func aaguidText(b []byte) string {
	if len(b) != 16 {
		return fmt.Sprintf("%x", b)
	}
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

// WebAuthnHandle returns user id's WebAuthn user handle, storing fresh (32
// random bytes) first when the user has none. The handle never changes
// once stored, so of concurrent callers every one gets the same handle.
// It is ErrUserNotFound for an unknown user.
func (s *Store) WebAuthnHandle(ctx context.Context, userID int64, fresh []byte) ([]byte, error) {
	var h []byte
	err := s.pool.QueryRow(ctx, `UPDATE users SET webauthn_handle = COALESCE(webauthn_handle, $2) WHERE id = $1
		RETURNING webauthn_handle`, userID, fresh).Scan(&h)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrUserNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("webauthn handle: %w", err)
	}
	return h, nil
}

// PasskeysOf lists user id's passkeys, oldest first.
func (s *Store) PasskeysOf(ctx context.Context, userID int64) ([]Passkey, error) {
	rows, err := s.pool.Query(ctx, `SELECT `+passkeyCols+` FROM user_passkeys pk WHERE pk.user_id = $1
		ORDER BY pk.created_at, pk.id`, userID)
	if err != nil {
		return nil, fmt.Errorf("passkeys: %w", err)
	}
	out, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (Passkey, error) { return scanPasskey(r) })
	if err != nil {
		return nil, fmt.Errorf("passkeys: %w", err)
	}
	return out, nil
}

// PasskeyByCredentialID returns the passkey with this credential id and
// its owner's WebAuthn user handle (a passkey sign-in compares it with the
// handle the authenticator returned). An unknown credential id is
// ErrPasskeyNotFound.
func (s *Store) PasskeyByCredentialID(ctx context.Context, credID []byte) (Passkey, []byte, error) {
	var handle []byte
	p, err := scanPasskey(s.pool.QueryRow(ctx, `SELECT `+passkeyCols+`, u.webauthn_handle
		FROM user_passkeys pk JOIN users u ON u.id = pk.user_id WHERE pk.credential_id = $1`, credID), &handle)
	if errors.Is(err, ErrPasskeyNotFound) {
		return Passkey{}, nil, err
	}
	if err != nil {
		return Passkey{}, nil, fmt.Errorf("passkey: %w", err)
	}
	return p, handle, nil
}

// AddPasskey stores p for p.UserID, with audit in the same transaction
// (target kind "user", target the user id, when empty; its detail gains
// passkey_id, name, aaguid, backup_eligible and transports). The user row
// is locked, so concurrent adds count each other: with MaxPasskeys
// passkeys it is ErrTooManyPasskeys. A credential id registered before
// (to anyone) is ErrPasskeyExists, a name the user has, ignoring case,
// ErrPasskeyNameTaken, and a user that is not active ErrUserDisabled.
// ID, CreatedAt, LastUsedAt and CloneWarningAt of p are ignored.
func (s *Store) AddPasskey(ctx context.Context, p Passkey, audit *AuditEntry) (Passkey, error) {
	if len(p.AAGUID) == 0 {
		p.AAGUID = make([]byte, 16)
	}
	transports := p.Transports
	if transports == nil {
		transports = []string{}
	}
	var out Passkey
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		var status string
		err := tx.QueryRow(ctx, `SELECT status FROM users WHERE id = $1 FOR NO KEY UPDATE`, p.UserID).Scan(&status)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrUserNotFound
		}
		if err != nil {
			return err
		}
		if status != StatusActive {
			return ErrUserDisabled
		}
		var n int
		if err := tx.QueryRow(ctx, `SELECT count(*) FROM user_passkeys WHERE user_id = $1`, p.UserID).Scan(&n); err != nil {
			return err
		}
		if n >= MaxPasskeys {
			return ErrTooManyPasskeys
		}
		out, err = scanPasskey(tx.QueryRow(ctx, `
			INSERT INTO user_passkeys AS pk (user_id, credential_id, public_key, sign_count, transports, aaguid,
				attestation_type, attachment, backup_eligible, backup_state, user_verified, rp_id, name)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)
			RETURNING `+passkeyCols,
			p.UserID, p.CredentialID, p.PublicKey, int64(p.SignCount), transports, p.AAGUID,
			p.AttestationType, p.Attachment, p.BackupEligible, p.BackupState, p.UserVerified, p.RPID, p.Name))
		switch {
		case isUnique(err, "user_passkeys_credential_id_key"):
			return ErrPasskeyExists
		case isUnique(err, "user_passkeys_name"):
			return ErrPasskeyNameTaken
		case err != nil:
			return err
		}
		return auditIn(ctx, tx, audit, "user", idTarget(p.UserID), map[string]any{
			"passkey_id": out.ID, "name": out.Name, "aaguid": aaguidText(out.AAGUID),
			"backup_eligible": out.BackupEligible, "transports": out.Transports})
	})
	if err != nil {
		return Passkey{}, fmt.Errorf("add passkey: %w", err)
	}
	return out, nil
}

// UsePasskey records a verified sign-in with passkey id: the signature
// counter moves to count and backup_state is updated. It is a
// compare-and-set: it reports false, changing nothing, when count does not
// move forward (a regression, or a concurrent sign-in that won the race),
// or when the passkey is flagged as cloned or gone. A counter that stays 0
// (an authenticator without one, as synced passkeys are) is accepted.
func (s *Store) UsePasskey(ctx context.Context, id int64, count uint32, backupState bool) (bool, error) {
	tag, err := s.pool.Exec(ctx, `UPDATE user_passkeys SET sign_count = $2, backup_state = $3, last_used_at = now()
		WHERE id = $1 AND clone_warning_at IS NULL AND (($2::bigint = 0 AND sign_count = 0) OR $2::bigint > sign_count)`,
		id, int64(count), backupState)
	if err != nil {
		return false, fmt.Errorf("use passkey: %w", err)
	}
	return tag.RowsAffected() == 1, nil
}

// FlagPasskeyClone marks passkey id as possibly cloned, which refuses it
// from then on. The first flag sets clone_warning_at and writes audit
// (target kind "user", target the owner's id, when empty; its detail
// gains passkey_id and name); a passkey already flagged is left as it is,
// with no audit row. An unknown id is ErrPasskeyNotFound.
func (s *Store) FlagPasskeyClone(ctx context.Context, id int64, audit *AuditEntry) error {
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		var userID int64
		var name string
		var flagged bool
		err := tx.QueryRow(ctx, `SELECT user_id, name, clone_warning_at IS NOT NULL FROM user_passkeys
			WHERE id = $1 FOR UPDATE`, id).Scan(&userID, &name, &flagged)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrPasskeyNotFound
		}
		if err != nil || flagged {
			return err
		}
		if _, err := tx.Exec(ctx, `UPDATE user_passkeys SET clone_warning_at = now() WHERE id = $1`, id); err != nil {
			return err
		}
		return auditIn(ctx, tx, audit, "user", idTarget(userID), map[string]any{"passkey_id": id, "name": name})
	})
	if err != nil {
		return fmt.Errorf("flag passkey: %w", err)
	}
	return nil
}

// RenamePasskey renames user userID's passkey id, with audit (target kind
// "user", target the user id, when empty; its detail gains passkey_id,
// from and name). A passkey of another user is ErrPasskeyNotFound, a name
// another of the user's passkeys has, ignoring case, ErrPasskeyNameTaken.
// The same name changes nothing and writes no audit row.
func (s *Store) RenamePasskey(ctx context.Context, userID, id int64, name string, audit *AuditEntry) (Passkey, error) {
	var out Passkey
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		before, err := scanPasskey(tx.QueryRow(ctx, `SELECT `+passkeyCols+` FROM user_passkeys pk
			WHERE pk.id = $1 AND pk.user_id = $2 FOR UPDATE`, id, userID))
		if err != nil {
			return err
		}
		out = before
		if before.Name == name {
			return nil
		}
		out, err = scanPasskey(tx.QueryRow(ctx, `UPDATE user_passkeys pk SET name = $2 WHERE pk.id = $1
			RETURNING `+passkeyCols, id, name))
		if isUnique(err, "user_passkeys_name") {
			return ErrPasskeyNameTaken
		}
		if err != nil {
			return err
		}
		return auditIn(ctx, tx, audit, "user", idTarget(userID),
			map[string]any{"passkey_id": id, "from": before.Name, "name": name})
	})
	if err != nil {
		return Passkey{}, fmt.Errorf("rename passkey: %w", err)
	}
	return out, nil
}

// DeletePasskey removes user userID's passkey id and, in the same
// transaction, ends the sessions that signed in with it except
// keepSession (0 keeps none; the kept session stays signed in, no longer
// tied to the passkey), with audit (target kind "user", target the user
// id, when empty; its detail gains passkey_id, name and sessions_revoked).
// It returns the removed passkey and the number of sessions ended. A
// passkey of another user is ErrPasskeyNotFound. The passkey row is locked
// first, so a sign-in with it that is finishing at the same time either
// creates its session before (and the session ends here) or fails.
func (s *Store) DeletePasskey(ctx context.Context, userID, id, keepSession int64, audit *AuditEntry) (Passkey, int64, error) {
	var out Passkey
	var revoked int64
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		var err error
		out, err = scanPasskey(tx.QueryRow(ctx, `SELECT `+passkeyCols+` FROM user_passkeys pk
			WHERE pk.id = $1 AND pk.user_id = $2 FOR UPDATE`, id, userID))
		if err != nil {
			return err
		}
		tag, err := tx.Exec(ctx, `DELETE FROM sessions WHERE passkey_id = $1 AND id <> $2`, id, keepSession)
		if err != nil {
			return err
		}
		revoked = tag.RowsAffected()
		if _, err := tx.Exec(ctx, `DELETE FROM user_passkeys WHERE id = $1`, id); err != nil {
			return err
		}
		return auditIn(ctx, tx, audit, "user", idTarget(userID),
			map[string]any{"passkey_id": id, "name": out.Name, "sessions_revoked": revoked})
	})
	if err != nil {
		return Passkey{}, 0, fmt.Errorf("delete passkey: %w", err)
	}
	return out, revoked, nil
}

// DeletePasskeys removes all of user userID's passkeys and ends every
// session that signed in with one of them (the CLI's passkey-reset), with
// audit (target kind "user", target the user id, when empty; its detail
// gains passkeys_removed and sessions_revoked). A user with no passkeys
// changes nothing and writes no audit row: removed is then 0.
func (s *Store) DeletePasskeys(ctx context.Context, userID int64, audit *AuditEntry) (removed, revoked int64, err error) {
	err = pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT id FROM user_passkeys WHERE user_id = $1 ORDER BY id FOR UPDATE`, userID)
		if err != nil {
			return err
		}
		ids, err := pgx.CollectRows(rows, pgx.RowTo[int64])
		if err != nil || len(ids) == 0 {
			return err
		}
		tag, err := tx.Exec(ctx, `DELETE FROM sessions WHERE passkey_id = ANY($1)`, ids)
		if err != nil {
			return err
		}
		revoked = tag.RowsAffected()
		tag, err = tx.Exec(ctx, `DELETE FROM user_passkeys WHERE id = ANY($1)`, ids)
		if err != nil {
			return err
		}
		removed = tag.RowsAffected()
		return auditIn(ctx, tx, audit, "user", idTarget(userID),
			map[string]any{"passkeys_removed": removed, "sessions_revoked": revoked})
	})
	if err != nil {
		return 0, 0, fmt.Errorf("delete passkeys: %w", err)
	}
	return removed, revoked, nil
}

// CountPasskeysOutsideRP counts the passkeys registered for a relying
// party other than rpID (public_url's host changed): they no longer work.
func (s *Store) CountPasskeysOutsideRP(ctx context.Context, rpID string) (int64, error) {
	var n int64
	if err := s.pool.QueryRow(ctx, `SELECT count(*) FROM user_passkeys WHERE rp_id <> $1`, rpID).Scan(&n); err != nil {
		return 0, fmt.Errorf("count passkeys: %w", err)
	}
	return n, nil
}
