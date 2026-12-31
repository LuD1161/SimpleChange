-- Deletion records of stored attribution answers
-- (docs/adr/0022-incremental-attribution.md, section 4), Postgres.
--
-- When an input a stored answer may have read leaves the store (a session
-- cleanup deletes, retention deletes an IAM user's rows), the links it
-- carried are written here with the transaction's ingest sequence number.
-- The next attribution run reads the records in (mark, top] like changed
-- rows and sessions and recomputes the answers that recorded those links.
-- A record at or below its org's mark has been read; db prune deletes
-- those in its transaction.
--
-- The writer draws one nextval under the org's ingest lock, as a row or
-- session write does (20261231000000_attribution_answers.sql).

-- +goose Up

CREATE TABLE sc_attr_reopens (
    org_id     text   COLLATE "C" NOT NULL CHECK (org_id <> ''),
    ingest_seq bigint NOT NULL CHECK (ingest_seq > 0),
    kind       text   COLLATE "C" NOT NULL,
    value      text   COLLATE "C" NOT NULL
);

CREATE INDEX sc_attr_reopens_seq ON sc_attr_reopens (org_id, ingest_seq);
