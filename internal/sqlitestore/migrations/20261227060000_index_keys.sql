-- Session and raw record indexes that a growing database can keep
-- writing cheaply (ADR-0021).
--
-- Every session insert also inserts into each index of sc_sessions. Three
-- of them were keyed on values that are effectively random: the unique key
-- led with the event id, and the access key and session ARN indexes held
-- the whole key and ARN. Once those indexes are larger than the page
-- cache, nearly every insert lands on a different page, and every page a
-- transaction touches is written to the WAL and again to the file. On a
-- synthetic 4.5 million session store, one hour of sessions wrote 3.4 GB
-- of index and table pages this way.
--
-- This migration:
--   * orders the unique key by issue time before the event id, so new
--     sessions, which are recent, go to the end of the key instead of to
--     a random page. The columns are the same, so deduplication and the
--     upsert's conflict target are unchanged.
--   * indexes the access key and the session name by their last eight
--     characters instead of in full, which halves both indexes. The
--     readers compare the full value on the row, so a shared suffix never
--     returns a wrong session; it only reads one more row. The suffix of
--     an AWS access key id is its random part.
--   * adds sc_sessions_staged, where a bulk ingest appends the sessions
--     it reads and from which it moves them into sc_sessions in one
--     transaction now and then (DB.MergeSessions), so the session
--     indexes are written once per merge instead of once per batch.
--   * leads sc_raw_records' primary key with the event id, so it also
--     serves the lookup by event id alone (RawRecords), and drops the
--     separate (org_id, source_event_id) index: one random index fewer for
--     every change written.
--
-- Both keys are part of their tables, so the tables are rebuilt: the rows
-- are copied (sessions with their rowids, which the session prune uses),
-- then the old tables are dropped. db migrate needs free disk space of up
-- to twice the two tables' size, indexes included (1.4 times measured: the
-- copies pass through the WAL), and hands it back when it finishes. The view sc_sts_sessions is dropped and created again
-- unchanged.
--
-- There is no Down section on purpose, as in the earlier migrations.

-- +goose Up

DROP VIEW sc_sts_sessions;

CREATE TABLE sc_sessions_new (
    org             INTEGER NOT NULL REFERENCES sc_session_strings (id),
    tenant          INTEGER NOT NULL REFERENCES sc_session_strings (id),
    event_id        ANY     NOT NULL CHECK (typeof(event_id) IN ('text', 'blob')),
    issued_at       INTEGER NOT NULL,
    kind            INTEGER NOT NULL REFERENCES sc_session_strings (id),
    access_key_id   TEXT    NOT NULL,
    expires         INTEGER,
    role            INTEGER NOT NULL REFERENCES sc_session_strings (id),
    session_name    TEXT    NOT NULL DEFAULT '',
    arn_prefix      INTEGER NOT NULL REFERENCES sc_session_strings (id),
    arn_tail        TEXT    NOT NULL DEFAULT '',
    caller          ANY     NOT NULL CHECK (typeof(caller) IN ('integer', 'text')),
    provider        INTEGER NOT NULL REFERENCES sc_session_strings (id),
    subject         TEXT    NOT NULL DEFAULT '',
    UNIQUE (org, tenant, issued_at, event_id)
) STRICT;

INSERT INTO sc_sessions_new (rowid, org, tenant, event_id, issued_at, kind, access_key_id, expires, role, session_name,
    arn_prefix, arn_tail, caller, provider, subject)
SELECT rowid, org, tenant, event_id, issued_at, kind, access_key_id, expires, role, session_name,
    arn_prefix, arn_tail, caller, provider, subject
FROM sc_sessions ORDER BY rowid;

DROP TABLE sc_sessions;
ALTER TABLE sc_sessions_new RENAME TO sc_sessions;

-- SessionsByKey: the key's last eight characters, then the full key on the row.
CREATE INDEX sc_sessions_access_key ON sc_sessions (org, substr(access_key_id, -8));
-- SessionRoles: web identity sessions only (kind 3), as before.
CREATE INDEX sc_sessions_roles ON sc_sessions (org, role, provider) WHERE kind = 3;
-- SessionsByARN: the ARN prefix and the session name's last eight
-- characters; issue time last, so a session name that repeats (a Lambda
-- function, a CI job) is still read only over the window asked for.
CREATE INDEX sc_sessions_arn ON sc_sessions (org, arn_prefix, substr(arn_tail, -8), issued_at) WHERE arn_tail <> '';
-- Retention and the session prune, by issue time.
CREATE INDEX sc_sessions_time ON sc_sessions (org, issued_at);

CREATE VIEW sc_sts_sessions AS
SELECT s.rowid AS sid, s.org AS org_ref, s.kind AS kind_ref, s.arn_prefix AS arn_prefix_ref, s.arn_tail AS arn_tail,
       o.value AS org_id, t.value AS source_tenant,
       CASE WHEN typeof(s.event_id) = 'blob'
            THEN lower(substr(hex(s.event_id), 1, 8) || '-' || substr(hex(s.event_id), 9, 4) || '-' ||
                       substr(hex(s.event_id), 13, 4) || '-' || substr(hex(s.event_id), 17, 4) || '-' ||
                       substr(hex(s.event_id), 21))
            ELSE s.event_id END AS source_event_id,
       s.issued_at, k.value AS kind, s.access_key_id, s.expires, r.value AS role_arn, s.session_name,
       p.value || s.arn_tail AS session_arn,
       CASE WHEN typeof(s.caller) = 'integer' THEN c.value ELSE s.caller END AS caller,
       v.value AS provider, s.subject
FROM sc_sessions s
JOIN sc_session_strings o ON o.id = s.org
JOIN sc_session_strings t ON t.id = s.tenant
JOIN sc_session_strings k ON k.id = s.kind
JOIN sc_session_strings r ON r.id = s.role
JOIN sc_session_strings p ON p.id = s.arn_prefix
JOIN sc_session_strings v ON v.id = s.provider
LEFT JOIN sc_session_strings c ON c.id = s.caller AND typeof(s.caller) = 'integer';

-- Sessions a bulk ingest has read and not yet merged into sc_sessions,
-- encoded as sc_sessions encodes them, in the order they were read (seq).
-- No index but seq: appending costs one page per page of sessions. seq is
-- AUTOINCREMENT so it never goes back after a merge empties the table:
-- the session prune compares its high-water mark (sqlite_sequence) to tell
-- whether anything was staged since it read.
CREATE TABLE sc_sessions_staged (
    seq             INTEGER PRIMARY KEY AUTOINCREMENT,
    org             INTEGER NOT NULL,
    tenant          INTEGER NOT NULL,
    event_id        ANY     NOT NULL CHECK (typeof(event_id) IN ('text', 'blob')),
    issued_at       INTEGER NOT NULL,
    kind            INTEGER NOT NULL,
    access_key_id   TEXT    NOT NULL,
    expires         INTEGER,
    role            INTEGER NOT NULL,
    session_name    TEXT    NOT NULL DEFAULT '',
    arn_prefix      INTEGER NOT NULL,
    arn_tail        TEXT    NOT NULL DEFAULT '',
    caller          ANY     NOT NULL CHECK (typeof(caller) IN ('integer', 'text')),
    provider        INTEGER NOT NULL,
    subject         TEXT    NOT NULL DEFAULT ''
) STRICT;

-- The raw records, with the event id second in the key. The columns are
-- those of the table as the earlier migrations left it, in the same order.
CREATE TABLE sc_raw_records_new (
    org_id          TEXT    NOT NULL CHECK (org_id <> ''),
    source          TEXT    NOT NULL,
    source_tenant   TEXT    NOT NULL,
    source_event_id TEXT    NOT NULL,
    occurred_at     INTEGER NOT NULL,
    raw_ref         TEXT    NOT NULL DEFAULT '',
    record          TEXT    NOT NULL,
    bytes           INTEGER NOT NULL,
    truncated       INTEGER NOT NULL DEFAULT 0 CHECK (truncated IN (0, 1)),
    record_z        BLOB,
    summary         INTEGER NOT NULL DEFAULT 0 CHECK (summary IN (0, 1)),
    unredacted      INTEGER NOT NULL DEFAULT 0 CHECK (unredacted IN (0, 1)),
    PRIMARY KEY (org_id, source_event_id, source, source_tenant)
) STRICT;

INSERT INTO sc_raw_records_new (rowid, org_id, source, source_tenant, source_event_id, occurred_at, raw_ref, record, bytes,
    truncated, record_z, summary, unredacted)
SELECT rowid, org_id, source, source_tenant, source_event_id, occurred_at, raw_ref, record, bytes,
    truncated, record_z, summary, unredacted
FROM sc_raw_records ORDER BY rowid;

DROP TABLE sc_raw_records;
ALTER TABLE sc_raw_records_new RENAME TO sc_raw_records;

-- retention: db prune deletes by time, one org at a time
CREATE INDEX sc_raw_records_time ON sc_raw_records (org_id, occurred_at);
