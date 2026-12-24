-- Raw records (ADR-0016): the redacted copy of the CloudTrail record each
-- stored change came from, so a reader can see what CloudTrail logged
-- (GET /sec/change/events/{id}/raw). Secrets are replaced before a record
-- reaches the database (rules.Set.RawRecord): this table never holds one.
--
-- One row per event that has timeline rows, keyed by the event as rows are,
-- so reading a file twice stores each once. A batch that leaves an event
-- with no rows deletes its record; dropped writes, session-only records and
-- ignored calls never get one, so unrelated traffic does not grow it.
-- Not partitioned: retention deletes records older than the window start
-- (db prune), as it does dropped writes.
--
-- There is no Down section on purpose, as in the earlier migrations.

-- +goose Up

CREATE TABLE sc_raw_records (
    org_id          text        NOT NULL CHECK (org_id <> ''),
    source          text        NOT NULL,
    source_tenant   text        NOT NULL,
    source_event_id text        NOT NULL,
    occurred_at     timestamptz NOT NULL,
    raw_ref         text        NOT NULL DEFAULT '',
    record          text        NOT NULL,
    bytes           integer     NOT NULL,
    truncated       boolean     NOT NULL DEFAULT false,
    PRIMARY KEY (org_id, source, source_tenant, source_event_id)
);

-- The raw view looks an event up by id within its org; prune deletes by
-- time (every key leads with org_id, as on every sc_ table).
CREATE INDEX sc_raw_records_event ON sc_raw_records (org_id, source_event_id);
CREATE INDEX sc_raw_records_time ON sc_raw_records (org_id, occurred_at);
