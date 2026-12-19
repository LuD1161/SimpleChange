-- The timeline store (ADR-0005): one row per entity per source event, the
-- STS sessions attribution joins calls to, and the coverage intervals.
--
-- sc_timeline_rows and sc_sts_sessions are partitioned by month on the
-- event's own time, so retention can drop a whole month at once. Postgres
-- requires the partition column in every unique key, so both keys end with
-- it; the column is the record's eventTime, fixed for a given event, so
-- deduplication is unchanged. Monthly partitions are created by
-- sc_ensure_month below, which ingest calls inside its write transaction
-- before the first row of a month it has not seen. The DEFAULT partitions
-- only catch a row whose month was somehow not created; ingest counts what
-- they hold in telemetry (store.default_partition_rows), and it should be 0.
--
-- The tables live in schema public: sc_ensure_month runs with a pinned
-- search_path and names them there.
--
-- There is no Down section on purpose: undoing this migration drops tables,
-- and SimpleChange ships no command that destroys data without approval.

-- +goose Up

CREATE TABLE sc_timeline_rows (
    org_id             text        NOT NULL CHECK (org_id <> ''),
    source             text        NOT NULL,
    source_tenant      text        NOT NULL,
    source_event_id    text        NOT NULL,
    subject            text        NOT NULL,
    occurred_at        timestamptz NOT NULL,
    entity_key         text        NOT NULL DEFAULT '',
    entity_type        text        NOT NULL DEFAULT '',
    source_region      text        NOT NULL DEFAULT '',
    event_class        text        NOT NULL DEFAULT '',
    observed_at        timestamptz NOT NULL,
    outcome            text        NOT NULL DEFAULT '',
    error_code         text        NOT NULL DEFAULT '',
    action             text        NOT NULL DEFAULT '',
    source_action      text        NOT NULL DEFAULT '',
    -- json, not jsonb: changed[].after is the record's own JSON, and jsonb
    -- would rewrite numbers such as 1e5 and break byte-identical exports
    changed            json,
    actor              jsonb       NOT NULL,
    related            text[],
    subject_path       text        NOT NULL DEFAULT '',
    subject_from       text        NOT NULL DEFAULT '',
    causation_id       text        NOT NULL DEFAULT '',
    raw_ref            text        NOT NULL DEFAULT '',
    normalizer_version text        NOT NULL DEFAULT '',
    ingest_mode        text        NOT NULL DEFAULT '',
    -- sha256 of the row without observed_at, raw_ref and ingest_mode (the
    -- fields store.Facts leaves out): equal hashes mean a re-delivery
    facts_hash         bytea       NOT NULL,
    PRIMARY KEY (org_id, source, source_tenant, source_event_id, subject, occurred_at)
) PARTITION BY RANGE (occurred_at);

CREATE INDEX sc_timeline_rows_subject ON sc_timeline_rows (org_id, subject, occurred_at);
CREATE TABLE sc_timeline_rows_default PARTITION OF sc_timeline_rows DEFAULT;

CREATE TABLE sc_sts_sessions (
    org_id          text        NOT NULL CHECK (org_id <> ''),
    source_tenant   text        NOT NULL,
    source_event_id text        NOT NULL,
    issued_at       timestamptz NOT NULL,
    kind            text        NOT NULL DEFAULT '',
    access_key_id   text        NOT NULL,
    expires         timestamptz,
    role_arn        text        NOT NULL DEFAULT '',
    session_name    text        NOT NULL DEFAULT '',
    session_arn     text        NOT NULL DEFAULT '',
    caller          jsonb       NOT NULL,
    provider        text        NOT NULL DEFAULT '',
    subject         text        NOT NULL DEFAULT '',
    PRIMARY KEY (org_id, source_tenant, source_event_id, issued_at)
) PARTITION BY RANGE (issued_at);

-- Attribution looks a session up by the access key a call was signed with,
-- inside a time window, and lists the roles assumed per kind.
CREATE INDEX sc_sts_sessions_access_key ON sc_sts_sessions (org_id, access_key_id, issued_at);
CREATE INDEX sc_sts_sessions_roles ON sc_sts_sessions (org_id, kind, role_arn, provider);
CREATE TABLE sc_sts_sessions_default PARTITION OF sc_sts_sessions DEFAULT;

-- Not partitioned: after merging it is small, and partitioning by interval
-- start would drop intervals that reach into kept months. The key is the
-- identity AddCoverage deduplicates on: everything but the reason. seq
-- keeps the order intervals were added in, as the JSONL store does.
CREATE TABLE sc_coverage (
    org_id        text           NOT NULL CHECK (org_id <> ''),
    source        text           NOT NULL,
    source_tenant text           NOT NULL,
    region        text           NOT NULL DEFAULT '',
    event_class   text           NOT NULL DEFAULT '',
    from_ts       timestamptz    NOT NULL,
    to_ts         timestamptz    NOT NULL CHECK (to_ts >= from_ts),
    status        text           NOT NULL,
    reason        text           NOT NULL DEFAULT '',
    seq           bigint         GENERATED ALWAYS AS IDENTITY,
    PRIMARY KEY (org_id, source, source_tenant, region, event_class, from_ts, to_ts, status)
);

-- sc_ensure_month creates one month's partition of both partitioned tables
-- if it is missing. Creating a partition is DDL, which the runtime role
-- must not have, so the function runs with its owner's rights (SECURITY
-- DEFINER, owned by the migrate role) and does exactly this one thing:
-- the month is validated, the table names are fixed, and search_path is
-- pinned so no object the caller creates can be picked up instead.
--
-- Two writers (two organisations) can reach a new month at once. They
-- serialise on a transaction-level advisory lock per month, in a namespace
-- of its own (1396919631 is "SCMO"), so the second sees the first's tables
-- instead of failing on a duplicate and rolling back its whole batch.
-- +goose StatementBegin
CREATE FUNCTION sc_ensure_month(month date) RETURNS void
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $fn$
DECLARE
    upper_bound date;
    suffix      text;
    parent      text;
BEGIN
    IF month IS NULL OR extract(day FROM month) <> 1 THEN
        RAISE EXCEPTION 'sc_ensure_month: % is not the first day of a month', month
            USING ERRCODE = 'invalid_parameter_value';
    END IF;
    PERFORM pg_advisory_xact_lock(1396919631, (extract(year FROM month)::int * 100 + extract(month FROM month)::int));
    upper_bound := (month + interval '1 month')::date;
    suffix := to_char(month, 'YYYY_MM');
    FOREACH parent IN ARRAY ARRAY['sc_timeline_rows', 'sc_sts_sessions'] LOOP
        -- Bounds are written in UTC, so they do not depend on the
        -- session's TimeZone.
        EXECUTE format('CREATE TABLE IF NOT EXISTS public.%I PARTITION OF public.%I FOR VALUES FROM (%L) TO (%L)',
            parent || '_' || suffix, parent, month::text || ' 00:00:00+00', upper_bound::text || ' 00:00:00+00');
    END LOOP;
END
$fn$;
-- +goose StatementEnd

REVOKE ALL ON FUNCTION sc_ensure_month(date) FROM PUBLIC;
