-- +goose Up
-- Agent auto-upgrade (0.8.0). version_since is when the agent's reported
-- version last changed (existing agents: the migration time); upgrade is
-- its last upgrade report; upgrade_requested the order central recorded.
-- Adding a column with a non-volatile default is catalog-only.
SET LOCAL lock_timeout = '5s';
ALTER TABLE agents ADD COLUMN version_since timestamptz NOT NULL DEFAULT now(),
  ADD COLUMN upgrade jsonb, ADD COLUMN upgrade_requested jsonb;

-- +goose Down
SET LOCAL lock_timeout = '5s';
ALTER TABLE agents DROP COLUMN upgrade_requested, DROP COLUMN upgrade, DROP COLUMN version_since;
