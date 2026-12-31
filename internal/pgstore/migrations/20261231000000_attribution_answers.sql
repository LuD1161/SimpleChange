-- Stored attribution answers (docs/adr/0022-incremental-attribution.md),
-- Postgres. The SQLite migration of the same name is the reference for
-- the shape of the data; this one adds the Postgres rules of ADR-0022
-- section 1 (the ingest sequence under the per-org ingest lock).
--
-- One bigint sequence for the whole database numbers every inserted or
-- replaced timeline row and session. A write transaction takes the
-- per-organisation advisory ingest lock (the same lock ReplaceEvents
-- already takes on "sc_org:" || org), draws one number with nextval, uses
-- it for all its writes, and holds the lock until commit. TopSeq takes
-- the lock in its own short transaction and reads the sequence's last
-- value, so every number at or below it belongs to a committed
-- transaction of that organisation.
--
-- The ingest_seq column is NOT NULL with no default: a binary older than
-- this migration does not set it, so its insert fails (the BEFORE INSERT
-- trigger below says to upgrade), and an update that does not raise it
-- fails on the BEFORE UPDATE trigger. Rows stored before this migration
-- read 0: the first fill attributes every change whatever its number.
--
-- There is no Down section on purpose, as in the earlier migrations.

-- +goose Up

CREATE SEQUENCE sc_ingest_seq;

ALTER TABLE sc_timeline_rows ADD COLUMN ingest_seq bigint NOT NULL DEFAULT 0;
ALTER TABLE sc_sessions ADD COLUMN ingest_seq bigint NOT NULL DEFAULT 0;
ALTER TABLE sc_timeline_rows ALTER COLUMN ingest_seq DROP DEFAULT;
ALTER TABLE sc_sessions ALTER COLUMN ingest_seq DROP DEFAULT;

-- Partial, so the existing rows (0) cost nothing and new ones append.
CREATE INDEX sc_timeline_rows_seq ON sc_timeline_rows (org_id, ingest_seq) WHERE ingest_seq > 0;
CREATE INDEX sc_sessions_seq ON sc_sessions (org_id, ingest_seq) WHERE ingest_seq > 0;

-- One guard for both partitioned tables: an insert must carry a positive
-- number and an update must raise it (a content update by an older binary
-- would keep the old number, which the next run would not see). Row-level
-- triggers on a partitioned table are cloned to every partition, existing
-- and future.
-- +goose StatementBegin
CREATE FUNCTION sc_ingest_seq_guard() RETURNS trigger
LANGUAGE plpgsql AS $fn$
BEGIN
    IF TG_OP = 'INSERT' THEN
        IF NEW.ingest_seq IS NULL OR NEW.ingest_seq <= 0 THEN
            RAISE EXCEPTION 'simple-change: this store needs a newer simple-change to write (% without an ingest sequence number); upgrade simple-change', TG_TABLE_NAME
                USING ERRCODE = 'feature_not_supported';
        END IF;
    ELSIF TG_OP = 'UPDATE' THEN
        -- A newer writer draws a new number and raises it. The one
        -- exception is a row written twice in the same transaction (one
        -- event twice in a batch): the transaction sets
        -- simple_change.ingest_seq to the number it drew, so the second
        -- write may keep it. An older binary never sets that, and never
        -- raises the column, so its content updates are refused.
        IF NEW.ingest_seq IS NULL
           OR NEW.ingest_seq < OLD.ingest_seq
           OR (NEW.ingest_seq = OLD.ingest_seq
               AND coalesce(current_setting('simple_change.ingest_seq', true), '') <> NEW.ingest_seq::text) THEN
            RAISE EXCEPTION 'simple-change: this store needs a newer simple-change to write (% update without a new ingest sequence number); upgrade simple-change', TG_TABLE_NAME
                USING ERRCODE = 'feature_not_supported';
        END IF;
    END IF;
    RETURN NEW;
END
$fn$;
-- +goose StatementEnd

CREATE TRIGGER sc_timeline_rows_seq_guard BEFORE INSERT OR UPDATE ON sc_timeline_rows
FOR EACH ROW EXECUTE FUNCTION sc_ingest_seq_guard();
CREATE TRIGGER sc_sessions_seq_guard BEFORE INSERT OR UPDATE ON sc_sessions
FOR EACH ROW EXECUTE FUNCTION sc_ingest_seq_guard();

-- sc_sts_sessions gains ingest_seq at the end, so ChangedSessions can read
-- the changed sessions through the view. Column order and names of the
-- columns before it are unchanged.
CREATE OR REPLACE VIEW sc_sts_sessions AS
SELECT s.org_id,
       CASE WHEN s.tenant = 0 THEN '' ELSE
           (SELECT d.value FROM sc_session_strings d WHERE d.org_id = s.org_id AND d.id = s.tenant) END AS source_tenant,
       CASE WHEN octet_length(s.event_key) = 16 THEN encode(s.event_key, 'hex')::uuid::text
            WHEN octet_length(s.event_key) = 17 AND get_byte(s.event_key, 16) = 0
            THEN convert_from(substring(s.event_key FROM 1 FOR 16), 'UTF8')
            ELSE convert_from(s.event_key, 'UTF8') END AS source_event_id,
       s.issued_at,
       CASE s.kind WHEN 0 THEN '' WHEN -1 THEN 'assume_role' WHEN -2 THEN 'web_identity' WHEN -3 THEN 'saml'
                   WHEN -4 THEN 'federation_token' WHEN -5 THEN 'session_token' WHEN -6 THEN 'sso_federate'
                   WHEN -7 THEN 'sso_role_credentials'
                   ELSE (SELECT d.value FROM sc_session_strings d WHERE d.org_id = s.org_id AND d.id = s.kind) END AS kind,
       s.access_key_id,
       s.expires,
       CASE WHEN s.role = 0 THEN '' ELSE
           (SELECT d.value FROM sc_session_strings d WHERE d.org_id = s.org_id AND d.id = s.role) END AS role_arn,
       s.session_name,
       CASE WHEN s.arn_prefix = 0 THEN s.arn_tail ELSE
           (SELECT d.value FROM sc_session_strings d WHERE d.org_id = s.org_id AND d.id = s.arn_prefix) || s.arn_tail END AS session_arn,
       CASE WHEN s.caller_ref = 0 THEN s.caller ELSE
           (SELECT d.value FROM sc_session_strings d WHERE d.org_id = s.org_id AND d.id = s.caller_ref) END::jsonb AS caller,
       CASE WHEN s.provider = 0 THEN '' ELSE
           (SELECT d.value FROM sc_session_strings d WHERE d.org_id = s.org_id AND d.id = s.provider) END AS provider,
       s.subject,
       s.event_key,
       s.kind AS kind_ref,
       s.role AS role_ref,
       s.provider AS provider_ref,
       s.arn_prefix AS arn_prefix_ref,
       s.arn_tail,
       s.ingest_seq
FROM sc_sessions s;

-- One answer per change (event key), ordered as the timeline orders
-- events (occurred_at in Unix nanoseconds, zero time as int64 minimum, and
-- the key strings bytewise in the C collation), so a read of a page of
-- events reads one range of answers.
CREATE TABLE sc_attr_answers (
    org_id          text   COLLATE "C" NOT NULL CHECK (org_id <> ''),
    id              bigint GENERATED ALWAYS AS IDENTITY,
    occurred_at     bigint NOT NULL,
    source_event_id text   COLLATE "C" NOT NULL,
    source_tenant   text   COLLATE "C" NOT NULL,
    source          text   COLLATE "C" NOT NULL,
    answer          bytea  NOT NULL,
    PRIMARY KEY (org_id, id),
    UNIQUE (org_id, occurred_at, source_event_id, source_tenant, source)
);

-- The answer of one event by its key alone (a replaced event may move in
-- time).
CREATE INDEX sc_attr_answers_event ON sc_attr_answers (org_id, source_event_id, source_tenant, source);

CREATE TABLE sc_attr_link_values (
    org_id text COLLATE "C" NOT NULL CHECK (org_id <> ''),
    id     bigint GENERATED ALWAYS AS IDENTITY,
    kind   text COLLATE "C" NOT NULL,
    value  text COLLATE "C" NOT NULL,
    PRIMARY KEY (org_id, id),
    UNIQUE (org_id, kind, value)
);

CREATE TABLE sc_attr_links (
    org_id text   COLLATE "C" NOT NULL,
    answer bigint NOT NULL,
    link   bigint NOT NULL,
    PRIMARY KEY (org_id, answer, link)
);
CREATE INDEX sc_attr_links_link ON sc_attr_links (org_id, link, answer);

CREATE TABLE sc_attr_meta (
    org_id text COLLATE "C" PRIMARY KEY,
    mark   bigint NOT NULL CHECK (mark >= 0),
    engine text   NOT NULL,
    config text   NOT NULL,
    state  bytea  NOT NULL
);
