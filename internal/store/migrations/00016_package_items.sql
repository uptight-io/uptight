-- +goose Up
-- The package inventory: one row per installed package of each
-- stored package report, so a fleet-wide search by name reads an index
-- instead of every report's jsonb. agent_packages.items_hash is the hash of
-- the report the rows were built from; a report whose hash differs (every
-- report stored before this migration, or by an older central during a
-- rolling upgrade) is rebuilt from its jsonb in the background by each
-- central after it starts (Store.SyncPackageItems), never by a read. So
-- this migration only creates: it backfills nothing and is quick. Adding a
-- column with a constant default is catalog-only.
SET LOCAL lock_timeout = '5s';
ALTER TABLE agent_packages ADD COLUMN items_hash text NOT NULL DEFAULT '';
CREATE TABLE agent_package_items (
  agent_id text NOT NULL REFERENCES agent_packages(agent_id) ON DELETE CASCADE,
  name text NOT NULL, version text NOT NULL, arch text NOT NULL DEFAULT '',
  source text NOT NULL DEFAULT '', source_version text NOT NULL DEFAULT '',
  PRIMARY KEY (agent_id, name, arch, version));
-- by name, in the order names are listed (ignoring case, then byte order):
-- the search walks the distinct names, the version spread and the servers
-- of one package read one range each
CREATE INDEX agent_package_items_name ON agent_package_items
  ((lower(name) COLLATE "C"), (name COLLATE "C"), version, agent_id);

-- +goose Down
SET LOCAL lock_timeout = '5s';
DROP TABLE agent_package_items;
ALTER TABLE agent_packages DROP COLUMN items_hash;
