-- The SQLite store's schema (ADR-0006): the same tables, columns and keys
-- as the Postgres store's migrations (ADR-0005), so the two stores hold the
-- same data and answer the same queries. What differs:
--
--   * No partitions. Rows and sessions get a time index instead, and
--     `db prune` deletes by time range, then returns the pages with
--     PRAGMA incremental_vacuum (the database is created with
--     auto_vacuum=INCREMENTAL by the connection settings, before this runs).
--   * Times are INTEGER Unix nanoseconds (UTC), so they round-trip exactly
--     and sort as numbers. The zero time.Time is the smallest integer.
--   * JSON columns (changed, actor, caller, related, regions) are TEXT holding
--     the bytes the Go encoder wrote; facts_hash is a BLOB.
--   * Tables are STRICT, so a value of the wrong type is an error, as it is
--     in Postgres. Text compares with the default BINARY collation: bytewise,
--     the order Go's strings.Compare gives.
--   * No foreign keys, as in Postgres.
--
-- Every table leads with org_id, and so does every key and index.
--
-- There is no Down section on purpose: undoing this migration drops tables,
-- and SimpleChange ships no command that destroys data without approval.

-- +goose Up

CREATE TABLE sc_aws_accounts (
    org_id       TEXT    NOT NULL CHECK (org_id <> ''),
    account_id   TEXT    NOT NULL CHECK (length(account_id) = 12 AND account_id NOT GLOB '*[^0-9]*'),
    role_arn     TEXT    NOT NULL CHECK (role_arn LIKE 'arn:%:iam::%:role/%'),
    external_id  TEXT    NOT NULL CHECK (external_id <> ''),
    regions      TEXT    NOT NULL DEFAULT '[]',
    connected_at INTEGER NOT NULL,
    PRIMARY KEY (org_id, account_id)
) STRICT;

CREATE TABLE sc_ingest_cursors (
    org_id     TEXT    NOT NULL CHECK (org_id <> ''),
    source     TEXT    NOT NULL CHECK (source <> ''),
    -- <12-digit account>/<region>/<event class>
    scope      TEXT    NOT NULL CHECK (scope GLOB '[0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9]/?*/?*'
                                       AND scope NOT GLOB '*/*/*/*'),
    "cursor"   TEXT    NOT NULL DEFAULT '',
    updated_at INTEGER NOT NULL,
    last_error TEXT    NOT NULL DEFAULT '',
    PRIMARY KEY (org_id, source, scope)
) STRICT;

CREATE TABLE sc_org_generation (
    org_id     TEXT    NOT NULL CHECK (org_id <> ''),
    generation INTEGER NOT NULL DEFAULT 0 CHECK (generation >= 0),
    PRIMARY KEY (org_id)
) STRICT;

CREATE TABLE sc_timeline_rows (
    org_id             TEXT    NOT NULL CHECK (org_id <> ''),
    source             TEXT    NOT NULL,
    source_tenant      TEXT    NOT NULL,
    source_event_id    TEXT    NOT NULL,
    subject            TEXT    NOT NULL,
    occurred_at        INTEGER NOT NULL,
    entity_key         TEXT    NOT NULL DEFAULT '',
    entity_type        TEXT    NOT NULL DEFAULT '',
    source_region      TEXT    NOT NULL DEFAULT '',
    event_class        TEXT    NOT NULL DEFAULT '',
    observed_at        INTEGER NOT NULL,
    outcome            TEXT    NOT NULL DEFAULT '',
    error_code         TEXT    NOT NULL DEFAULT '',
    action             TEXT    NOT NULL DEFAULT '',
    source_action      TEXT    NOT NULL DEFAULT '',
    changed            TEXT,
    actor              TEXT    NOT NULL,
    related            TEXT,
    subject_path       TEXT    NOT NULL DEFAULT '',
    subject_from       TEXT    NOT NULL DEFAULT '',
    causation_id       TEXT    NOT NULL DEFAULT '',
    raw_ref            TEXT    NOT NULL DEFAULT '',
    normalizer_version TEXT    NOT NULL DEFAULT '',
    ingest_mode        TEXT    NOT NULL DEFAULT '',
    facts_hash         BLOB    NOT NULL,
    PRIMARY KEY (org_id, source, source_tenant, source_event_id, subject, occurred_at)
) STRICT;

-- entity history: one subject's rows in time order
CREATE INDEX sc_timeline_rows_subject ON sc_timeline_rows (org_id, subject, occurred_at);
-- retention: db prune deletes by time, one org at a time
CREATE INDEX sc_timeline_rows_time ON sc_timeline_rows (org_id, occurred_at);

CREATE TABLE sc_sts_sessions (
    org_id          TEXT    NOT NULL CHECK (org_id <> ''),
    source_tenant   TEXT    NOT NULL,
    source_event_id TEXT    NOT NULL,
    issued_at       INTEGER NOT NULL,
    kind            TEXT    NOT NULL DEFAULT '',
    access_key_id   TEXT    NOT NULL,
    expires         INTEGER,
    role_arn        TEXT    NOT NULL DEFAULT '',
    session_name    TEXT    NOT NULL DEFAULT '',
    session_arn     TEXT    NOT NULL DEFAULT '',
    caller          TEXT    NOT NULL,
    provider        TEXT    NOT NULL DEFAULT '',
    subject         TEXT    NOT NULL DEFAULT '',
    PRIMARY KEY (org_id, source_tenant, source_event_id, issued_at)
) STRICT;

CREATE INDEX sc_sts_sessions_access_key ON sc_sts_sessions (org_id, access_key_id, issued_at);
CREATE INDEX sc_sts_sessions_roles ON sc_sts_sessions (org_id, kind, role_arn, provider);
CREATE INDEX sc_sts_sessions_session_arn ON sc_sts_sessions (org_id, session_arn, issued_at) WHERE session_arn <> '';
CREATE INDEX sc_sts_sessions_time ON sc_sts_sessions (org_id, issued_at);

-- seq keeps the order intervals were added, as the identity column does in
-- Postgres; the unique key is Postgres's primary key.
CREATE TABLE sc_coverage (
    seq           INTEGER PRIMARY KEY AUTOINCREMENT,
    org_id        TEXT    NOT NULL CHECK (org_id <> ''),
    source        TEXT    NOT NULL,
    source_tenant TEXT    NOT NULL,
    region        TEXT    NOT NULL DEFAULT '',
    event_class   TEXT    NOT NULL DEFAULT '',
    from_ts       INTEGER NOT NULL,
    to_ts         INTEGER NOT NULL CHECK (to_ts >= from_ts),
    status        TEXT    NOT NULL,
    reason        TEXT    NOT NULL DEFAULT '',
    UNIQUE (org_id, source, source_tenant, region, event_class, from_ts, to_ts, status)
) STRICT;

CREATE TABLE sc_dropped_writes (
    org_id             TEXT    NOT NULL CHECK (org_id <> ''),
    source             TEXT    NOT NULL,
    source_tenant      TEXT    NOT NULL,
    source_event_id    TEXT    NOT NULL,
    event_source       TEXT    NOT NULL,
    event_name         TEXT    NOT NULL,
    region             TEXT    NOT NULL DEFAULT '',
    reason             TEXT    NOT NULL,
    occurred_at        INTEGER NOT NULL,
    normalizer_version TEXT    NOT NULL DEFAULT '',
    PRIMARY KEY (org_id, source, source_tenant, source_event_id)
) STRICT;

CREATE INDEX sc_dropped_writes_call ON sc_dropped_writes (org_id, event_source, event_name);
CREATE INDEX sc_dropped_writes_time ON sc_dropped_writes (org_id, occurred_at);

CREATE TABLE sc_raw_records (
    org_id          TEXT    NOT NULL CHECK (org_id <> ''),
    source          TEXT    NOT NULL,
    source_tenant   TEXT    NOT NULL,
    source_event_id TEXT    NOT NULL,
    occurred_at     INTEGER NOT NULL,
    raw_ref         TEXT    NOT NULL DEFAULT '',
    record          TEXT    NOT NULL,
    bytes           INTEGER NOT NULL,
    truncated       INTEGER NOT NULL DEFAULT 0 CHECK (truncated IN (0, 1)),
    PRIMARY KEY (org_id, source, source_tenant, source_event_id)
) STRICT;

CREATE INDEX sc_raw_records_event ON sc_raw_records (org_id, source_event_id);
CREATE INDEX sc_raw_records_time ON sc_raw_records (org_id, occurred_at);
