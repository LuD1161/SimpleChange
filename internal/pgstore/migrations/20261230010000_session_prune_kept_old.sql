-- How many old sessions the last full session prune kept, per
-- organisation (docs/adr/0015-prune-unused-sessions.md, "Few expired"). A
-- prune with SessionPruneOptions.MinExpired set counts the sessions issued
-- before its grace cutoff on the (org_id, issued_at) index and subtracts
-- these, which are still stored and still old, to estimate what a full
-- pass could delete. A row written before this column existed reads 0,
-- which only makes the estimate larger, so the next full pass is never
-- put off longer than asked. Adding a column with a constant default does
-- not rewrite the table.
--
-- There is no Down section on purpose, as in the earlier migrations.

-- +goose Up

ALTER TABLE sc_session_prune ADD COLUMN kept_old bigint NOT NULL DEFAULT 0 CHECK (kept_old >= 0);
