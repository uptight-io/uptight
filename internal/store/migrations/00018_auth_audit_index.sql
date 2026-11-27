-- +goose NO TRANSACTION
-- +goose Up
-- The audit user filter's index, built without blocking writes to a large
-- audit_log. CREATE INDEX CONCURRENTLY cannot run in a transaction, so goose
-- runs each statement on its own. A build that failed part way (a crash, a
-- cancel, a deadlock) leaves an INVALID index of this name, and goose does
-- not record the version, so the next start runs this file again: the DROP
-- removes that leftover first, so the rerun builds a valid index instead of
-- skipping it.
DROP INDEX CONCURRENTLY IF EXISTS audit_log_actor_user;
CREATE INDEX CONCURRENTLY audit_log_actor_user ON audit_log (actor_user_id, id DESC) WHERE actor_user_id IS NOT NULL;

-- +goose Down
DROP INDEX CONCURRENTLY IF EXISTS audit_log_actor_user;
