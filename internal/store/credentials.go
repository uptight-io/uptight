package store

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
)

// ErrNoCredential: the user has no such credential.
var ErrNoCredential = errors.New("no such credential")

// The store keeps credentials as the auth layer hands them over: a PHC
// string for a password, a sealed seed for TOTP, sha256 hashes for recovery
// codes. It never hashes, seals or compares a secret itself.

// Password is a user's password hash.
type Password struct {
	Hash      string
	ChangedAt time.Time
}

// PasswordOf returns user id's password hash, or ErrNoCredential.
func (s *Store) PasswordOf(ctx context.Context, userID int64) (Password, error) {
	var p Password
	err := s.pool.QueryRow(ctx, `SELECT hash, changed_at FROM user_passwords WHERE user_id = $1`, userID).
		Scan(&p.Hash, &p.ChangedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return Password{}, ErrNoCredential
	}
	if err != nil {
		return Password{}, fmt.Errorf("password: %w", err)
	}
	return p, nil
}

// SetPassword sets user id's password hash and, in the same transaction,
// deletes the user's other sessions (all but keepSession; 0 keeps none)
// and writes audit. It returns the number of sessions deleted.
func (s *Store) SetPassword(ctx context.Context, userID int64, hash string, keepSession int64, audit *AuditEntry) (int64, error) {
	var revoked int64
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `
			INSERT INTO user_passwords (user_id, hash, changed_at) VALUES ($1, $2, now())
			ON CONFLICT (user_id) DO UPDATE SET hash = EXCLUDED.hash, changed_at = EXCLUDED.changed_at`,
			userID, hash); err != nil {
			return err
		}
		var err error
		if revoked, err = deleteOtherSessions(ctx, tx, userID, keepSession); err != nil {
			return err
		}
		return auditIn(ctx, tx, audit, "user", idTarget(userID), map[string]any{"sessions_revoked": revoked})
	})
	if err != nil {
		return 0, fmt.Errorf("set password: %w", err)
	}
	return revoked, nil
}

// RehashPassword replaces user id's hash with newHash only while it is still
// oldHash (a rehash at login after the parameters changed), so it never
// overwrites a password set meanwhile. It keeps changed_at and sessions.
func (s *Store) RehashPassword(ctx context.Context, userID int64, oldHash, newHash string) (bool, error) {
	tag, err := s.pool.Exec(ctx, `UPDATE user_passwords SET hash = $3 WHERE user_id = $1 AND hash = $2`,
		userID, oldHash, newHash)
	if err != nil {
		return false, fmt.Errorf("rehash password: %w", err)
	}
	return tag.RowsAffected() == 1, nil
}

// DeletePassword removes user id's password, with audit. It is
// ErrNoCredential when there is none. A caller must also remove the
// user's passkeys (DeletePasskeys): they sign in without the password, and
// registering one requires a password, so nothing else guards a user left
// with passkeys only.
func (s *Store) DeletePassword(ctx context.Context, userID int64, audit *AuditEntry) error {
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `DELETE FROM user_passwords WHERE user_id = $1`, userID)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return ErrNoCredential
		}
		return auditIn(ctx, tx, audit, "user", idTarget(userID), nil)
	})
	if err != nil {
		return fmt.Errorf("delete password: %w", err)
	}
	return nil
}

// TOTP is a user's TOTP enrolment. SecretEnc is the sealed seed. An
// enrolment with no ConfirmedAt is still being set up and does not count as
// a second factor.
type TOTP struct {
	SecretEnc   []byte
	ConfirmedAt *time.Time
	LastStep    int64
}

// Confirmed reports a finished enrolment.
func (t TOTP) Confirmed() bool { return t.ConfirmedAt != nil }

// TOTPOf returns user id's TOTP enrolment, or ErrNoCredential.
func (s *Store) TOTPOf(ctx context.Context, userID int64) (TOTP, error) {
	var t TOTP
	err := s.pool.QueryRow(ctx, `SELECT secret_enc, confirmed_at, last_step FROM user_totp WHERE user_id = $1`, userID).
		Scan(&t.SecretEnc, &t.ConfirmedAt, &t.LastStep)
	if errors.Is(err, pgx.ErrNoRows) {
		return TOTP{}, ErrNoCredential
	}
	if err != nil {
		return TOTP{}, fmt.Errorf("totp: %w", err)
	}
	return t, nil
}

// BeginTOTP stores a new, unconfirmed sealed seed for user id. A confirmed
// enrolment is never replaced this way (ErrTOTPConfirmed): it must be
// removed first, with step-up.
func (s *Store) BeginTOTP(ctx context.Context, userID int64, secretEnc []byte) error {
	tag, err := s.pool.Exec(ctx, `
		INSERT INTO user_totp (user_id, secret_enc) VALUES ($1, $2)
		ON CONFLICT (user_id) DO UPDATE SET secret_enc = EXCLUDED.secret_enc, last_step = 0
		WHERE user_totp.confirmed_at IS NULL`, userID, secretEnc)
	if err != nil {
		return fmt.Errorf("begin totp: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return ErrTOTPConfirmed
	}
	return nil
}

// ErrTOTPConfirmed: the user already has a confirmed TOTP enrolment.
var ErrTOTPConfirmed = errors.New("totp is already enrolled")

// ConfirmTOTP finishes user id's enrolment with the first valid code's step,
// replaces the recovery codes with recoveryHashes, deletes the user's other
// sessions (all but keepSession) and writes audit, in one transaction.
// Without an unconfirmed enrolment it is ErrNoCredential.
func (s *Store) ConfirmTOTP(ctx context.Context, userID, step int64, recoveryHashes [][]byte, keepSession int64, audit *AuditEntry) error {
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `UPDATE user_totp SET confirmed_at = now(), last_step = $2
			WHERE user_id = $1 AND confirmed_at IS NULL`, userID, step)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return ErrNoCredential
		}
		if err := setRecoveryCodes(ctx, tx, userID, recoveryHashes); err != nil {
			return err
		}
		revoked, err := deleteOtherSessions(ctx, tx, userID, keepSession)
		if err != nil {
			return err
		}
		return auditIn(ctx, tx, audit, "user", idTarget(userID), map[string]any{"sessions_revoked": revoked})
	})
	if err != nil {
		return fmt.Errorf("confirm totp: %w", err)
	}
	return nil
}

// UseTOTPStep records that a code of step was accepted for user id. It
// reports false, and records nothing, when that step or a later one was
// already used (a replayed code) or the enrolment is not confirmed. Two
// requests with the same code race on one row update: one wins.
func (s *Store) UseTOTPStep(ctx context.Context, userID, step int64) (bool, error) {
	tag, err := s.pool.Exec(ctx, `UPDATE user_totp SET last_step = $2
		WHERE user_id = $1 AND confirmed_at IS NOT NULL AND last_step < $2`, userID, step)
	if err != nil {
		return false, fmt.Errorf("use totp step: %w", err)
	}
	return tag.RowsAffected() == 1, nil
}

// DeleteTOTP removes user id's TOTP enrolment and recovery codes (own
// removal, or the CLI's totp-reset), with audit. It is ErrNoCredential
// when there is no enrolment.
func (s *Store) DeleteTOTP(ctx context.Context, userID int64, audit *AuditEntry) error {
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `DELETE FROM user_totp WHERE user_id = $1`, userID)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return ErrNoCredential
		}
		if _, err := tx.Exec(ctx, `DELETE FROM user_recovery_codes WHERE user_id = $1`, userID); err != nil {
			return err
		}
		return auditIn(ctx, tx, audit, "user", idTarget(userID), nil)
	})
	if err != nil {
		return fmt.Errorf("delete totp: %w", err)
	}
	return nil
}

func setRecoveryCodes(ctx context.Context, tx pgx.Tx, userID int64, hashes [][]byte) error {
	if _, err := tx.Exec(ctx, `DELETE FROM user_recovery_codes WHERE user_id = $1`, userID); err != nil {
		return err
	}
	if len(hashes) == 0 {
		return nil
	}
	_, err := tx.Exec(ctx, `INSERT INTO user_recovery_codes (user_id, code_hash)
		SELECT $1, h FROM unnest($2::bytea[]) AS h ON CONFLICT DO NOTHING`, userID, hashes)
	return err
}

// SetRecoveryCodes replaces user id's recovery codes with hashes (a new
// set; the old codes stop working).
func (s *Store) SetRecoveryCodes(ctx context.Context, userID int64, hashes [][]byte) error {
	if err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		return setRecoveryCodes(ctx, tx, userID, hashes)
	}); err != nil {
		return fmt.Errorf("set recovery codes: %w", err)
	}
	return nil
}

// UseRecoveryCode spends the recovery code with this hash. It reports false
// for an unknown or already used code; each code works once, even under
// concurrent use.
func (s *Store) UseRecoveryCode(ctx context.Context, userID int64, hash []byte) (bool, error) {
	tag, err := s.pool.Exec(ctx, `UPDATE user_recovery_codes SET used_at = now()
		WHERE user_id = $1 AND code_hash = $2 AND used_at IS NULL`, userID, hash)
	if err != nil {
		return false, fmt.Errorf("use recovery code: %w", err)
	}
	return tag.RowsAffected() == 1, nil
}

// RecoveryCodesLeft counts user id's unused recovery codes.
func (s *Store) RecoveryCodesLeft(ctx context.Context, userID int64) (int, error) {
	var n int
	err := s.pool.QueryRow(ctx, `SELECT count(*) FROM user_recovery_codes WHERE user_id = $1 AND used_at IS NULL`, userID).Scan(&n)
	return n, err
}
