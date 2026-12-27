-- STS sessions take most of a busy account's database, and nearly all of
-- their bytes repeat: the organisation, account, kind, role, the session
-- ARN up to its name, the identity provider, and the caller of a service's
-- AssumeRole. This migration stores each such string once, in
-- sc_session_strings, and the session row refers to it by a small integer
-- (ADR-0020). An event id in the canonical lowercase UUID form is kept as
-- its 16 bytes. The session ARN is split at its last slash: the part up to
-- and including the slash is a shared string, the session name after it
-- stays in the row. A caller that carries an access key (a role chained
-- from another session) is unique to its session, so it stays inline as
-- text; any other caller is a shared string.
--
-- sc_sts_sessions becomes a view with the old columns, so every read gives
-- the same values as before, and the rows move to sc_sessions. Writes go to
-- sc_sessions (internal/sqlitestore/sessiondict.go encodes them exactly as
-- this migration does).
--
-- The kinds get fixed ids, so the roles index can be partial on
-- web_identity (3), the one kind attribution lists roles of.
--
-- There is no Down section on purpose, as in the earlier migrations.

-- +goose Up

CREATE TABLE sc_session_strings (
    id    INTEGER PRIMARY KEY,
    value TEXT    NOT NULL UNIQUE
) STRICT;

INSERT INTO sc_session_strings (id, value) VALUES
    (1, ''), (2, 'assume_role'), (3, 'web_identity'), (4, 'saml'), (5, 'federation_token'),
    (6, 'session_token'), (7, 'sso_federate'), (8, 'sso_role_credentials');

CREATE TABLE sc_sessions (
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
    UNIQUE (org, tenant, event_id, issued_at)
) STRICT;

-- The old rows, encoded. The ARN prefix is everything up to the last
-- slash (rtrim drops the trailing characters that are not a slash); an ARN
-- with no slash, or ending with one, is kept whole as the tail, so a row
-- has an ARN exactly when its tail is not empty.
CREATE TEMP TABLE sc_session_split AS
SELECT rowid AS r,
       CASE WHEN session_arn LIKE '%/%' AND substr(session_arn, -1) <> '/'
            THEN rtrim(session_arn, replace(session_arn, '/', '')) ELSE '' END AS prefix
FROM sc_sts_sessions;

INSERT OR IGNORE INTO sc_session_strings (value)
SELECT org_id FROM sc_sts_sessions
UNION SELECT source_tenant FROM sc_sts_sessions
UNION SELECT kind FROM sc_sts_sessions
UNION SELECT role_arn FROM sc_sts_sessions
UNION SELECT provider FROM sc_sts_sessions
UNION SELECT prefix FROM temp.sc_session_split
UNION SELECT caller FROM sc_sts_sessions WHERE json_extract(caller, '$.access_key_id') IS NULL;

INSERT INTO sc_sessions (org, tenant, event_id, issued_at, kind, access_key_id, expires, role, session_name,
    arn_prefix, arn_tail, caller, provider, subject)
SELECT (SELECT id FROM sc_session_strings WHERE value = s.org_id),
       (SELECT id FROM sc_session_strings WHERE value = s.source_tenant),
       CASE WHEN s.source_event_id GLOB '[0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f]-[0-9a-f][0-9a-f][0-9a-f][0-9a-f]-[0-9a-f][0-9a-f][0-9a-f][0-9a-f]-[0-9a-f][0-9a-f][0-9a-f][0-9a-f]-[0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f]'
            THEN unhex(replace(s.source_event_id, '-', '')) ELSE s.source_event_id END,
       s.issued_at,
       (SELECT id FROM sc_session_strings WHERE value = s.kind),
       s.access_key_id, s.expires,
       (SELECT id FROM sc_session_strings WHERE value = s.role_arn),
       s.session_name,
       (SELECT id FROM sc_session_strings WHERE value = x.prefix),
       substr(s.session_arn, length(x.prefix) + 1),
       CASE WHEN json_extract(s.caller, '$.access_key_id') IS NULL
            THEN (SELECT id FROM sc_session_strings WHERE value = s.caller) ELSE s.caller END,
       (SELECT id FROM sc_session_strings WHERE value = s.provider),
       s.subject
FROM sc_sts_sessions s JOIN temp.sc_session_split x ON x.r = s.rowid;

DROP TABLE temp.sc_session_split;
DROP TABLE sc_sts_sessions;

CREATE INDEX sc_sessions_access_key ON sc_sessions (org, access_key_id, issued_at);
CREATE INDEX sc_sessions_roles ON sc_sessions (org, role, provider) WHERE kind = 3;
CREATE INDEX sc_sessions_arn ON sc_sessions (org, arn_prefix, arn_tail, issued_at) WHERE arn_tail <> '';
CREATE INDEX sc_sessions_time ON sc_sessions (org, issued_at);

-- The old columns, decoded. sid, org_ref, kind_ref, arn_prefix_ref and
-- arn_tail let queries reach the indexes above through the view.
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
