-- Where the last full session prune left each organisation
-- (docs/adr/0015-prune-unused-sessions.md, "Cost"): the largest sc_sessions
-- rowid when it finished and how many of the org's sessions it kept. A
-- prune with SessionPruneOptions.Growth set compares the rowids added since
-- with the kept count and skips its full pass when too few were added.
-- Losing a row only makes the next prune run its full pass; db prune
-- deletes every row for that reason.
--
-- There is no Down section on purpose, as in the earlier migrations.

-- +goose Up

CREATE TABLE sc_session_prune (
    org_id     TEXT    NOT NULL CHECK (org_id <> ''),
    rowid_mark INTEGER NOT NULL,
    kept       INTEGER NOT NULL CHECK (kept >= 0),
    newest     INTEGER NOT NULL,
    -- Full passes in a row that another writer stopped before they
    -- finished (each repeats the reads); 0 after one finishes.
    interrupted INTEGER NOT NULL DEFAULT 0 CHECK (interrupted >= 0),
    PRIMARY KEY (org_id)
) STRICT;
