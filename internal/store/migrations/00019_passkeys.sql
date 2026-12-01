-- +goose Up
-- Passkeys (WebAuthn) of local accounts, each user's WebAuthn user handle,
-- the passkey a session signed in with, and the WebAuthn ceremonies in
-- auth_pending (data holds the library's session data). sessions.method
-- gains 'passkey'. Small tables: plain index builds and CHECK scans.
SET LOCAL lock_timeout = '5s';
ALTER TABLE users ADD COLUMN webauthn_handle bytea
  CHECK (webauthn_handle IS NULL OR octet_length(webauthn_handle) = 32);
CREATE UNIQUE INDEX users_webauthn_handle ON users (webauthn_handle) WHERE webauthn_handle IS NOT NULL;
CREATE TABLE user_passkeys (
  id bigserial PRIMARY KEY,
  user_id bigint NOT NULL REFERENCES users(id),
  credential_id bytea NOT NULL UNIQUE CHECK (octet_length(credential_id) BETWEEN 1 AND 1023),
  public_key bytea NOT NULL CHECK (octet_length(public_key) BETWEEN 1 AND 2048),
  sign_count bigint NOT NULL DEFAULT 0 CHECK (sign_count BETWEEN 0 AND 4294967295),
  transports text[] NOT NULL DEFAULT '{}',
  aaguid bytea NOT NULL CHECK (octet_length(aaguid) = 16),
  attestation_type text NOT NULL DEFAULT 'none',
  attachment text NOT NULL DEFAULT '',
  backup_eligible boolean NOT NULL, backup_state boolean NOT NULL, user_verified boolean NOT NULL,
  rp_id text NOT NULL,
  name text NOT NULL CHECK (length(name) BETWEEN 1 AND 64),
  created_at timestamptz NOT NULL DEFAULT now(),
  last_used_at timestamptz,
  clone_warning_at timestamptz);
CREATE INDEX user_passkeys_user ON user_passkeys (user_id);
CREATE UNIQUE INDEX user_passkeys_name ON user_passkeys (user_id, lower(name));
ALTER TABLE sessions ADD COLUMN passkey_id bigint REFERENCES user_passkeys(id) ON DELETE SET NULL;
CREATE INDEX sessions_passkey ON sessions (passkey_id) WHERE passkey_id IS NOT NULL;
ALTER TABLE auth_pending ADD COLUMN data jsonb,
  DROP CONSTRAINT auth_pending_kind_check,
  ADD CONSTRAINT auth_pending_kind_check CHECK (kind IN
    ('oidc','mfa','enroll','reauth','jti','passkey_login','passkey_register','passkey_reauth'));

-- +goose Down
SET LOCAL lock_timeout = '5s';
DELETE FROM auth_pending WHERE kind IN ('passkey_login','passkey_register','passkey_reauth');
ALTER TABLE auth_pending DROP CONSTRAINT auth_pending_kind_check,
  ADD CONSTRAINT auth_pending_kind_check CHECK (kind IN ('oidc','mfa','enroll','reauth','jti')),
  DROP COLUMN data;
DELETE FROM sessions WHERE passkey_id IS NOT NULL;   -- a downgrade drops passkeys: their sessions end
ALTER TABLE sessions DROP COLUMN passkey_id;          -- drops sessions_passkey and the FK
DROP TABLE user_passkeys;
DROP INDEX users_webauthn_handle;
ALTER TABLE users DROP COLUMN webauthn_handle;
