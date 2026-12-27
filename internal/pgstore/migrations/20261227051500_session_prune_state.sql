-- The session prune's cheap first checks (docs/adr/0015-prune-unused-sessions.md,
-- "Cost"): the newest event and whether any session expired early enough
-- to delete are read from issue-time and event-time indexes, as on SQLite,
-- instead of scanning every session and change. Both are created on the
-- partitioned tables, so every month follows. Their keys grow with time,
-- so inserts touch the right edge of each index.
--
-- sc_session_prune records how many of each organisation's sessions the
-- last full prune kept; a prune with SessionPruneOptions.Growth set skips
-- its full pass until the org has gained that share again. Losing a row
-- only makes the next prune run its full pass; db prune deletes every row
-- for that reason.
--
-- There is no Down section on purpose, as in the earlier migrations.

-- +goose Up

CREATE INDEX sc_sessions_time ON sc_sessions (org_id, issued_at);
CREATE INDEX sc_timeline_rows_time ON sc_timeline_rows (org_id, occurred_at);

CREATE TABLE sc_session_prune (
    org_id text        NOT NULL CHECK (org_id <> ''),
    kept   bigint      NOT NULL CHECK (kept >= 0),
    newest timestamptz NOT NULL,
    -- Full passes in a row that another writer stopped before they
    -- finished (each repeats the reads); 0 after one finishes.
    interrupted integer NOT NULL DEFAULT 0 CHECK (interrupted >= 0),
    PRIMARY KEY (org_id)
);
