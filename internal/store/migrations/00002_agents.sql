-- +goose Up
ALTER TABLE checks ADD COLUMN agent_id text;
CREATE INDEX checks_agent ON checks (agent_id) WHERE agent_id IS NOT NULL;
CREATE TABLE agents (id text PRIMARY KEY, hostname text NOT NULL, display_host text NOT NULL, key_hash text UNIQUE,
  version text NOT NULL DEFAULT '', reported_tags jsonb NOT NULL DEFAULT '{}', token_name text NOT NULL,
  enrolled_at timestamptz NOT NULL, last_seen_at timestamptz, revoked_at timestamptz, retired_at timestamptz,
  inventory jsonb NOT NULL DEFAULT '[]', inventory_hash text NOT NULL DEFAULT 'empty', assignment_version text NOT NULL DEFAULT '');
CREATE UNIQUE INDEX agents_display_host_active ON agents (display_host) WHERE retired_at IS NULL;
CREATE TABLE discovery_decisions (id bigserial PRIMARY KEY, agent_id text REFERENCES agents(id), kind text NOT NULL,
  identity text NOT NULL, action text NOT NULL CHECK (action IN ('watch','ignore')), created_by text NOT NULL DEFAULT '', created_at timestamptz NOT NULL);
CREATE UNIQUE INDEX discovery_decisions_scope ON discovery_decisions (COALESCE(agent_id, ''), kind, identity);

-- +goose Down
DROP TABLE discovery_decisions;
DROP TABLE agents;
DROP INDEX checks_agent;
ALTER TABLE checks DROP COLUMN agent_id;
