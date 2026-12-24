-- Dropped writes (ADR-0012): one row per write record that produced no
-- timeline row (a failed call, a record without a readOnly flag, an AWS
-- service event, a call whose rule named no resource in it). The
-- Unexplained page adds them up beside its headline, so a write that did not
-- become a change is visible there and not only in ingest telemetry.
--
-- Keyed by the event, as timeline rows are, so reading a file twice stores
-- each once. A batch that writes rows for an event deletes its dropped
-- write. Not partitioned: retention deletes rows older than the window
-- start (db prune), and there is one row per dropped event, not per entity.
--
-- There is no Down section on purpose, as in the earlier migrations.

-- +goose Up

CREATE TABLE sc_dropped_writes (
    org_id             text        NOT NULL CHECK (org_id <> ''),
    source             text        NOT NULL,
    source_tenant      text        NOT NULL,
    source_event_id    text        NOT NULL,
    event_source       text        NOT NULL,
    event_name         text        NOT NULL,
    region             text        NOT NULL DEFAULT '',
    reason             text        NOT NULL,
    occurred_at        timestamptz NOT NULL,
    normalizer_version text        NOT NULL DEFAULT '',
    PRIMARY KEY (org_id, source, source_tenant, source_event_id)
);

-- The page groups an org's dropped writes by call; prune deletes by time
-- (every key leads with org_id, as on every sc_ table).
CREATE INDEX sc_dropped_writes_call ON sc_dropped_writes (org_id, event_source, event_name);
CREATE INDEX sc_dropped_writes_time ON sc_dropped_writes (org_id, occurred_at);
