-- Deletion records of stored attribution answers
-- (docs/adr/0022-incremental-attribution.md, section 4).
--
-- When an input a stored answer may have read leaves the store (a session
-- cleanup deletes, retention deletes an IAM user's rows), the links it
-- carried are written here with the transaction's ingest sequence number.
-- The next attribution run reads the records in (mark, top] like changed
-- rows and sessions and recomputes the answers that recorded those links.
-- A record at or below its org's mark has been read; db prune deletes
-- those in its transaction.
--
-- The insert trigger refuses a record without the right number, as for
-- rows and sessions (20261231000000_attribution_answers.sql).

-- +goose Up

CREATE TABLE sc_attr_reopens (
    org_id     TEXT    NOT NULL CHECK (org_id <> ''),
    ingest_seq INTEGER NOT NULL CHECK (ingest_seq > 0),
    kind       TEXT    NOT NULL,
    value      TEXT    NOT NULL
) STRICT;

CREATE INDEX sc_attr_reopens_seq ON sc_attr_reopens (org_id, ingest_seq);

-- +goose StatementBegin
CREATE TRIGGER sc_attr_reopens_seq_insert BEFORE INSERT ON sc_attr_reopens
WHEN NEW.ingest_seq IS NOT (SELECT top + 1 FROM sc_ingest_seq WHERE id = 1)
BEGIN
    SELECT RAISE(ABORT, 'simple-change: this store needs a newer simple-change to write (deletion record without an ingest sequence number)');
END;
-- +goose StatementEnd
