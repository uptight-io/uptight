-- +goose Up
-- Vulnerability remediation (0.10.0). remediations is one request to one
-- agent to upgrade packages: who asked (requested_by, auto) and when, the
-- CVEs it fixes, the packages and target versions, and its lifecycle:
-- queued (stored) -> sent (in a push response) -> running (the agent's
-- helper took it) -> succeeded | failed | refused (the host said no) |
-- canceled. expired marks a row central failed for want of a report (a
-- timeout, a revoked or retired agent, an agent downgraded below 0.10.0):
-- the host's own outcome, should it arrive later, still replaces it.
-- agent_remediation is each agent's last remediation report
-- (agent.yaml switch, support, allow_kernel). Both are new tables.
CREATE TABLE remediations (id bigserial PRIMARY KEY, agent_id text NOT NULL REFERENCES agents(id),
  cves text[] NOT NULL DEFAULT '{}', packages jsonb NOT NULL, requested_by text NOT NULL,
  requested_at timestamptz NOT NULL, auto boolean NOT NULL DEFAULT false,
  status text NOT NULL CHECK (status IN ('queued','sent','running','succeeded','failed','refused','canceled')),
  sent_at timestamptz, started_at timestamptz, finished_at timestamptz,
  reason text NOT NULL DEFAULT '', result jsonb, reboot_required boolean NOT NULL DEFAULT false,
  expired boolean NOT NULL DEFAULT false);
CREATE INDEX remediations_open ON remediations (agent_id, id) WHERE status IN ('queued','sent','running');
CREATE INDEX remediations_agent ON remediations (agent_id, id DESC);
CREATE INDEX remediations_cves ON remediations USING gin (cves);
CREATE TABLE agent_remediation (agent_id text PRIMARY KEY REFERENCES agents(id), report jsonb NOT NULL,
  updated_at timestamptz NOT NULL);

-- +goose Down
DROP TABLE agent_remediation;
DROP TABLE remediations;
