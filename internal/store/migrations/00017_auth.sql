-- +goose Up
-- Users, their credentials and identities, sessions, pending sign-in flows,
-- one-time links and API tokens, all in central's database so every node
-- of a cluster and every uptight-web instance sees the same state. Tokens,
-- session cookies, link codes and flow states are stored only as sha256
-- hashes. Expiry is always compared with the database clock. Users are
-- never deleted, because audit rows refer to them. audit_log gains the
-- acting user's id and how the request was authenticated; cluster_nodes
-- gains each node's auth_hash so a node list can show a differing auth
-- block. Adding a column with a constant default is catalog-only, so
-- neither table is rewritten. The audit index is built concurrently by
-- 00018.
SET LOCAL lock_timeout = '5s';
CREATE TABLE users (
  id bigserial PRIMARY KEY,
  username text NOT NULL CHECK (length(username) BETWEEN 1 AND 256),
  display_name text NOT NULL DEFAULT '', email text NOT NULL DEFAULT '', email_verified boolean NOT NULL DEFAULT false,
  kind text NOT NULL DEFAULT 'person' CHECK (kind IN ('person','service')),
  origin text NOT NULL CHECK (origin IN ('native','header')),
  role text NOT NULL CHECK (role IN ('none','viewer','responder','editor','admin')),
  role_source text NOT NULL DEFAULT 'manual' CHECK (role_source IN ('manual','default','idp','config')),
  status text NOT NULL CHECK (status IN ('invited','active','disabled')),
  invite_provider text, invite_subject text, invite_expires_at timestamptz,
  failed_logins int NOT NULL DEFAULT 0, failed_window_start timestamptz, locked_until timestamptz,
  created_at timestamptz NOT NULL, created_by text NOT NULL, created_via text NOT NULL,
  updated_at timestamptz NOT NULL, updated_by text NOT NULL,
  last_login_at timestamptz, last_seen_at timestamptz,
  disabled_at timestamptz, disabled_by text,
  CONSTRAINT users_disabled CHECK ((status = 'disabled') = (disabled_at IS NOT NULL)));
CREATE UNIQUE INDEX users_username ON users (lower(username));
CREATE INDEX users_email ON users (lower(email)) WHERE email <> '';
CREATE INDEX users_admins ON users (id) WHERE role = 'admin' AND status = 'active';
CREATE TABLE user_identities (
  id bigserial PRIMARY KEY, user_id bigint NOT NULL REFERENCES users(id),
  provider text NOT NULL, issuer text NOT NULL, subject text NOT NULL,
  email text NOT NULL DEFAULT '', groups text[] NOT NULL DEFAULT '{}',
  created_at timestamptz NOT NULL, last_login_at timestamptz, UNIQUE (issuer, subject));
CREATE INDEX user_identities_user ON user_identities (user_id);
CREATE TABLE user_passwords (user_id bigint PRIMARY KEY REFERENCES users(id), hash text NOT NULL, changed_at timestamptz NOT NULL);
CREATE TABLE user_totp (user_id bigint PRIMARY KEY REFERENCES users(id), secret_enc bytea NOT NULL,
  confirmed_at timestamptz, last_step bigint NOT NULL DEFAULT 0);
CREATE TABLE user_recovery_codes (user_id bigint NOT NULL REFERENCES users(id), code_hash bytea NOT NULL,
  used_at timestamptz, PRIMARY KEY (user_id, code_hash));
-- method: password | password+totp | oidc:<provider> | link:setup | link:reset | link:break_glass
CREATE TABLE sessions (
  id bigserial PRIMARY KEY, token_hash bytea NOT NULL UNIQUE,
  user_id bigint NOT NULL REFERENCES users(id),
  method text NOT NULL,
  device boolean NOT NULL DEFAULT false, idle_seconds int NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now(), auth_at timestamptz NOT NULL,
  last_seen_at timestamptz NOT NULL, expires_at timestamptz NOT NULL,
  provider text NOT NULL DEFAULT '', idp_sid text NOT NULL DEFAULT '', idp_subject text NOT NULL DEFAULT '',
  id_token_enc bytea, refresh_token_enc bytea, revalidated_at timestamptz,
  ip text NOT NULL DEFAULT '', user_agent text NOT NULL DEFAULT '');
CREATE INDEX sessions_user ON sessions (user_id);
CREATE INDEX sessions_expires ON sessions (expires_at);
CREATE INDEX sessions_sid ON sessions (provider, idp_sid) WHERE idp_sid <> '';
-- OIDC flows, the second factor, enrol-only, reauth and back-channel jti:
-- each row is taken once
CREATE TABLE auth_pending (
  token_hash bytea PRIMARY KEY,
  kind text NOT NULL CHECK (kind IN ('oidc','mfa','enroll','reauth','jti')),
  provider text, binding_hash bytea, nonce text, pkce_verifier text, return_to text,
  device boolean NOT NULL DEFAULT false,
  user_id bigint REFERENCES users(id), attempts int NOT NULL DEFAULT 0,
  created_at timestamptz NOT NULL DEFAULT now(), expires_at timestamptz NOT NULL);
CREATE INDEX auth_pending_expires ON auth_pending (expires_at);
CREATE TABLE auth_links (token_hash bytea PRIMARY KEY, user_id bigint NOT NULL REFERENCES users(id),
  purpose text NOT NULL CHECK (purpose IN ('setup','reset','break_glass')),
  created_by text NOT NULL, created_at timestamptz NOT NULL, expires_at timestamptz NOT NULL, used_at timestamptz);
CREATE TABLE api_tokens (
  id bigserial PRIMARY KEY, name text NOT NULL, kind text NOT NULL CHECK (kind IN ('api','mcp')),
  token_hash bytea NOT NULL UNIQUE, prefix text NOT NULL,
  owner_id bigint NOT NULL REFERENCES users(id),
  role text NOT NULL CHECK (role IN ('viewer','responder','editor','admin')),
  created_at timestamptz NOT NULL, created_by text NOT NULL, expires_at timestamptz NOT NULL,
  last_used_at timestamptz, last_used_ip text NOT NULL DEFAULT '', revoked_at timestamptz, revoked_by text);
CREATE UNIQUE INDEX api_tokens_owner_name ON api_tokens (owner_id, lower(name)) WHERE revoked_at IS NULL;
ALTER TABLE audit_log ADD COLUMN actor_user_id bigint, ADD COLUMN auth text NOT NULL DEFAULT '';
ALTER TABLE cluster_nodes ADD COLUMN auth_hash text NOT NULL DEFAULT '';

-- +goose Down
SET LOCAL lock_timeout = '5s';
ALTER TABLE cluster_nodes DROP COLUMN auth_hash;
-- dropping the column also drops 00018's index on it
ALTER TABLE audit_log DROP COLUMN auth, DROP COLUMN actor_user_id;
DROP TABLE api_tokens, auth_links, auth_pending, sessions, user_recovery_codes, user_totp, user_passwords, user_identities, users;
