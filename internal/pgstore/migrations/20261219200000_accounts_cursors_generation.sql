-- Connected AWS accounts, per-stream ingest cursors and the per-org store
-- generation. Every table leads with org_id, and so does every key, so each
-- query is scoped to one organisation and row-level security can be added
-- later without changing a key.
--
-- There is no Down section on purpose: undoing this migration drops tables,
-- and SimpleChange ships no command that destroys data without approval.

-- +goose Up

CREATE TABLE sc_aws_accounts (
    org_id       text        NOT NULL CHECK (org_id <> ''),
    account_id   text        NOT NULL CHECK (account_id ~ '^[0-9]{12}$'),
    -- the read-only role SimpleChange assumes in the account
    role_arn     text        NOT NULL CHECK (role_arn LIKE 'arn:%:iam::%:role/%'),
    -- the external ID the role's trust policy requires (confused-deputy guard)
    external_id  text        NOT NULL CHECK (external_id <> ''),
    regions      text[]      NOT NULL DEFAULT '{}',
    connected_at timestamptz NOT NULL,
    PRIMARY KEY (org_id, account_id)
);

CREATE TABLE sc_ingest_cursors (
    org_id     text        NOT NULL CHECK (org_id <> ''),
    -- the source id rows carry, such as aws.cloudtrail
    source     text        NOT NULL CHECK (source <> ''),
    -- <account>/<region>/<event class>: coverage is kept per event class
    scope      text        NOT NULL CHECK (scope ~ '^[0-9]{12}/[^/]+/[^/]+$'),
    -- opaque to the store: whatever the reader needs to resume
    "cursor"   text        NOT NULL DEFAULT '',
    updated_at timestamptz NOT NULL,
    -- why the last read stopped, empty when it did not fail
    last_error text        NOT NULL DEFAULT '',
    PRIMARY KEY (org_id, source, scope)
);

-- One counter per organisation that every committed write batch bumps, so a
-- reader can tell with one cheap query whether its cached view is stale.
CREATE TABLE sc_org_generation (
    org_id     text   NOT NULL CHECK (org_id <> ''),
    generation bigint NOT NULL DEFAULT 0 CHECK (generation >= 0),
    PRIMARY KEY (org_id)
);
