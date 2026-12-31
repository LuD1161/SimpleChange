-- Stored attribution answers (docs/adr/0022-incremental-attribution.md).
--
-- Each change's attribution is computed once and stored with the inputs it
-- read (its links). A later run recomputes only the changes written since
-- its mark and the stored answers a newly written input reopens, found by
-- an index lookup on the link: it never scans the stored history.
--
-- This migration:
--   * adds sc_ingest_seq, one counter for the whole file. A write
--     transaction that writes a timeline row or a session gives it the
--     number top + 1 and, before it commits, moves top there. One writer
--     at a time (BEGIN IMMEDIATE), so numbers follow commit order, and a
--     run that read top = S has seen every row numbered at or below S.
--   * adds ingest_seq to sc_timeline_rows and sc_sessions. Rows stored
--     before this migration read 0: the first fill attributes every change
--     whatever its number, so they need none.
--   * indexes the two columns for numbers above 0 only, so the existing
--     rows cost nothing and new ones append at the end of the index.
--   * adds triggers that refuse a write without the right number: an
--     insert or a content update whose ingest_seq is not top + 1. A binary
--     older than this migration never sets the column, so its write fails
--     with an error that says to upgrade, instead of storing a change the
--     next run would not see. A later migration that copies these tables
--     must drop the triggers first and create them again after.
--   * adds the answers, their links (an interned value table and a link
--     table, indexed both ways: by answer, to replace an answer's links,
--     and by link, to reopen) and one meta row per organisation.
--
-- There is no Down section on purpose, as in the earlier migrations.

-- +goose Up

CREATE TABLE sc_ingest_seq (
    id  INTEGER PRIMARY KEY CHECK (id = 1),
    top INTEGER NOT NULL CHECK (top >= 0)
) STRICT;
INSERT INTO sc_ingest_seq (id, top) VALUES (1, 0);

ALTER TABLE sc_timeline_rows ADD COLUMN ingest_seq INTEGER NOT NULL DEFAULT 0;
ALTER TABLE sc_sessions ADD COLUMN ingest_seq INTEGER NOT NULL DEFAULT 0;

CREATE INDEX sc_timeline_rows_seq ON sc_timeline_rows (org_id, ingest_seq) WHERE ingest_seq > 0;
CREATE INDEX sc_sessions_seq ON sc_sessions (org, ingest_seq) WHERE ingest_seq > 0;

-- +goose StatementBegin
CREATE TRIGGER sc_timeline_rows_seq_insert BEFORE INSERT ON sc_timeline_rows
WHEN NEW.ingest_seq IS NOT (SELECT top + 1 FROM sc_ingest_seq WHERE id = 1)
BEGIN
    SELECT RAISE(ABORT, 'simple-change: this store needs a newer simple-change to write (timeline row without an ingest sequence number)');
END;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE TRIGGER sc_timeline_rows_seq_update BEFORE UPDATE ON sc_timeline_rows
WHEN NEW.ingest_seq IS NOT (SELECT top + 1 FROM sc_ingest_seq WHERE id = 1)
BEGIN
    SELECT RAISE(ABORT, 'simple-change: this store needs a newer simple-change to write (timeline row without an ingest sequence number)');
END;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE TRIGGER sc_sessions_seq_insert BEFORE INSERT ON sc_sessions
WHEN NEW.ingest_seq IS NOT (SELECT top + 1 FROM sc_ingest_seq WHERE id = 1)
BEGIN
    SELECT RAISE(ABORT, 'simple-change: this store needs a newer simple-change to write (session without an ingest sequence number)');
END;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE TRIGGER sc_sessions_seq_update BEFORE UPDATE ON sc_sessions
WHEN NEW.ingest_seq IS NOT (SELECT top + 1 FROM sc_ingest_seq WHERE id = 1)
BEGIN
    SELECT RAISE(ABORT, 'simple-change: this store needs a newer simple-change to write (session without an ingest sequence number)');
END;
-- +goose StatementEnd

-- One answer per change (event key), ordered as the timeline orders
-- events, so a read of a page of events reads one range of answers.
CREATE TABLE sc_attr_answers (
    id              INTEGER PRIMARY KEY,
    org_id          TEXT    NOT NULL CHECK (org_id <> ''),
    occurred_at     INTEGER NOT NULL,
    source_event_id TEXT    NOT NULL,
    source_tenant   TEXT    NOT NULL,
    source          TEXT    NOT NULL,
    answer          BLOB    NOT NULL,
    UNIQUE (org_id, occurred_at, source_event_id, source_tenant, source)
) STRICT;

-- The answer of one event by its key alone (a replaced event may move in
-- time).
CREATE INDEX sc_attr_answers_event ON sc_attr_answers (org_id, source_event_id, source_tenant, source);

CREATE TABLE sc_attr_link_values (
    id     INTEGER PRIMARY KEY,
    org_id TEXT NOT NULL,
    kind   TEXT NOT NULL,
    value  TEXT NOT NULL,
    UNIQUE (org_id, kind, value)
) STRICT;

CREATE TABLE sc_attr_links (
    org_id TEXT    NOT NULL,
    answer INTEGER NOT NULL,
    link   INTEGER NOT NULL,
    PRIMARY KEY (org_id, answer, link)
) STRICT, WITHOUT ROWID;

CREATE INDEX sc_attr_links_link ON sc_attr_links (org_id, link, answer);

CREATE TABLE sc_attr_meta (
    org_id TEXT    PRIMARY KEY,
    mark   INTEGER NOT NULL CHECK (mark >= 0),
    engine TEXT    NOT NULL,
    config TEXT    NOT NULL,
    state  BLOB    NOT NULL
) STRICT;
