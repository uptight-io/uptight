-- +goose Up
-- Vulnerability detection (0.9.0). Agents report their installed OS packages
-- (agent_packages, agents.packages_hash); the leader stores the feeds
-- (vuln_feeds and the vuln_* data tables), the matches per (agent, CVE,
-- package), the classification tables (vuln_agent_scope, vuln_match_accepts),
-- the accepts and the synthetic alert checks (vuln_alerts). Adding a column
-- with a constant default is catalog-only; everything else is new tables.
SET LOCAL lock_timeout = '5s';
ALTER TABLE agents ADD COLUMN packages_hash text NOT NULL DEFAULT '';
CREATE TABLE agent_packages (agent_id text PRIMARY KEY REFERENCES agents(id), hash text NOT NULL,
  report jsonb NOT NULL, updated_at timestamptz NOT NULL,
  -- scalar copies of the report's fields: PackageSummaries never detoasts report
  format text NOT NULL DEFAULT '', os text NOT NULL DEFAULT '', release text NOT NULL DEFAULT '',
  codename text NOT NULL DEFAULT '', kernel text NOT NULL DEFAULT '', unsupported text NOT NULL DEFAULT '',
  truncated boolean NOT NULL DEFAULT false, count int NOT NULL DEFAULT 0,
  -- matched_at: the last recompute; matched_hash: the hash of the report it matched
  -- (a report whose hash differs is stale, whatever the nodes' clocks say)
  matched_at timestamptz, matched_hash text NOT NULL DEFAULT '', open_matches int NOT NULL DEFAULT 0);
CREATE TABLE vuln_feeds (name text PRIMARY KEY, url text NOT NULL DEFAULT '', etag text NOT NULL DEFAULT '',
  last_modified text NOT NULL DEFAULT '', checked_at timestamptz, fetched_at timestamptz, changed_at timestamptz,
  status text NOT NULL DEFAULT 'never', error text NOT NULL DEFAULT '', records int NOT NULL DEFAULT 0,
  state jsonb NOT NULL DEFAULT '{}');
CREATE TABLE vuln_osv_entries (name text PRIMARY KEY, cve text NOT NULL, crc32 bigint NOT NULL);
CREATE TABLE vuln_ubuntu (release text NOT NULL, source text NOT NULL, cve text NOT NULL, pro boolean NOT NULL,
  fixed text NOT NULL DEFAULT '', PRIMARY KEY (release, source, cve, pro));
CREATE INDEX vuln_ubuntu_cve ON vuln_ubuntu (cve);
CREATE TABLE vuln_cves (cve text PRIMARY KEY, title text NOT NULL DEFAULT '', description text NOT NULL DEFAULT '',
  ubuntu_priority text NOT NULL DEFAULT '', nvd_severity text NOT NULL DEFAULT '', nvd_score real,
  nvd_vector text NOT NULL DEFAULT '', published timestamptz, in_ubuntu boolean NOT NULL DEFAULT false,
  in_nvd boolean NOT NULL DEFAULT false);
CREATE TABLE vuln_nvd_cpes (cve text NOT NULL, part text NOT NULL, vendor text NOT NULL, product text NOT NULL,
  version text NOT NULL, start_incl text NOT NULL DEFAULT '', start_excl text NOT NULL DEFAULT '',
  end_incl text NOT NULL DEFAULT '', end_excl text NOT NULL DEFAULT '');
CREATE INDEX vuln_nvd_cpes_product ON vuln_nvd_cpes (product);
CREATE INDEX vuln_nvd_cpes_cve ON vuln_nvd_cpes (cve);
CREATE TABLE vuln_kev (cve text PRIMARY KEY, date_added date NOT NULL, vendor text NOT NULL, product text NOT NULL,
  name text NOT NULL, ransomware boolean NOT NULL);
CREATE TABLE vuln_epss (cve text PRIMARY KEY, score real NOT NULL, percentile real NOT NULL);
CREATE TABLE vuln_matches (agent_id text NOT NULL REFERENCES agents(id), cve text NOT NULL, package text NOT NULL,
  source text NOT NULL, installed text NOT NULL, fixed text NOT NULL DEFAULT '', fix_state text NOT NULL,
  severity text NOT NULL, kernel boolean NOT NULL DEFAULT false, nvd boolean NOT NULL DEFAULT false,
  actionable boolean NOT NULL DEFAULT false,
  first_seen timestamptz NOT NULL, last_seen timestamptz NOT NULL, resolved_at timestamptz,
  PRIMARY KEY (agent_id, cve, package));
CREATE INDEX vuln_matches_open_cve ON vuln_matches (cve) WHERE resolved_at IS NULL;
CREATE INDEX vuln_matches_open_agent ON vuln_matches (agent_id) WHERE resolved_at IS NULL;
-- the "hot" rows: everything evaluation and the cards read (not the many non-KEV no_fix rows)
CREATE INDEX vuln_matches_open_hot ON vuln_matches (cve, agent_id)
  WHERE resolved_at IS NULL AND (actionable OR fix_state <> 'no_fix');
CREATE TABLE vuln_agent_scope (agent_id text PRIMARY KEY REFERENCES agents(id), env text NOT NULL,
  host text NOT NULL);
CREATE INDEX vuln_agent_scope_env ON vuln_agent_scope (env);
CREATE TABLE vuln_accepts (id bigserial PRIMARY KEY, cve text NOT NULL,
  scope text NOT NULL CHECK (scope IN ('all','env','host')), value text NOT NULL DEFAULT '', reason text NOT NULL,
  expires_at timestamptz NOT NULL, created_by text NOT NULL, created_at timestamptz NOT NULL,
  deleted_by text, deleted_at timestamptz);
CREATE INDEX vuln_accepts_cve ON vuln_accepts (cve);
CREATE TABLE vuln_match_accepts (agent_id text NOT NULL REFERENCES agents(id), cve text NOT NULL,
  accept_id bigint NOT NULL REFERENCES vuln_accepts(id), PRIMARY KEY (agent_id, cve));
CREATE TABLE vuln_alerts (name text PRIMARY KEY, cve text NOT NULL, env text NOT NULL,
  created_at timestamptz NOT NULL, last_matched_at timestamptz NOT NULL, UNIQUE (cve, env));

-- +goose Down
SET LOCAL lock_timeout = '5s';
DROP TABLE vuln_alerts;
DROP TABLE vuln_match_accepts;
DROP TABLE vuln_accepts;
DROP TABLE vuln_agent_scope;
DROP TABLE vuln_matches;
DROP TABLE vuln_epss;
DROP TABLE vuln_kev;
DROP TABLE vuln_nvd_cpes;
DROP TABLE vuln_cves;
DROP TABLE vuln_ubuntu;
DROP TABLE vuln_osv_entries;
DROP TABLE vuln_feeds;
DROP TABLE agent_packages;
ALTER TABLE agents DROP COLUMN packages_hash;
