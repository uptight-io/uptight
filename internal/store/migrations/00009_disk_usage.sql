-- +goose Up
-- Disk usage history. results.value is a disk check's used % (df-style,
-- 0..100) and results.value2 its inode used %, NULL when the filesystem does
-- not report inodes (btrfs, vfat, zfs). Both are stored for every status, up
-- included, and are NULL for every other check type. results_hourly keeps the
-- maximum of each per check-hour. ALTER TABLE on the partitioned parents
-- adds the columns to every existing partition, and partitions created later
-- inherit them. Nullable columns without a default are a catalog-only change
-- (no rewrite). The lock timeout makes the migration fail fast, instead of
-- queueing every result insert behind its ACCESS EXCLUSIVE request, while a
-- long reader (for example pg_dump) holds results.
SET LOCAL lock_timeout = '5s';
ALTER TABLE results ADD COLUMN value smallint, ADD COLUMN value2 smallint;
ALTER TABLE results_hourly ADD COLUMN max_value smallint, ADD COLUMN max_value2 smallint;

-- +goose Down
SET LOCAL lock_timeout = '5s';
ALTER TABLE results_hourly DROP COLUMN max_value2, DROP COLUMN max_value;
ALTER TABLE results DROP COLUMN value2, DROP COLUMN value;
