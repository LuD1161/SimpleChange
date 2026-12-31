-- Manual actor rows (docs/adr/0022-incremental-attribution.md, section 5),
-- Postgres: a person's statement that a principal, over a time range, was
-- a given actor. Rows are append-only: a revoke fills revoked_by and
-- revoked_at once, and nothing else is ever updated or deleted, so the
-- table is the audit trail. Attribution applies the rows in force when it
-- reads an answer; they never change a stored answer.
--
-- Times are Unix nanoseconds, as in sc_attr_answers.occurred_at; from_at
-- and to_at are NULL for no bound.

-- +goose Up

CREATE TABLE sc_attr_manual (
    org_id         text   COLLATE "C" NOT NULL CHECK (org_id <> ''),
    id             bigint GENERATED ALWAYS AS IDENTITY,
    principal      text   COLLATE "C" NOT NULL CHECK (principal <> ''),
    principal_kind text   NOT NULL,
    actor_kind     text   NOT NULL,
    actor_id       text   NOT NULL CHECK (actor_id <> ''),
    from_at        bigint,
    to_at          bigint,
    reason         text   NOT NULL,
    set_by         text   NOT NULL CHECK (set_by <> ''),
    set_at         bigint NOT NULL,
    revoked_by     text,
    revoked_at     bigint,
    PRIMARY KEY (org_id, id)
);

CREATE INDEX sc_attr_manual_org ON sc_attr_manual (org_id, id);

-- +goose StatementBegin
CREATE FUNCTION sc_attr_manual_guard() RETURNS trigger
LANGUAGE plpgsql AS $fn$
BEGIN
    IF TG_OP = 'DELETE' THEN
        RAISE EXCEPTION 'simple-change: manual actor rows are never deleted (revoke them)'
            USING ERRCODE = 'feature_not_supported';
    END IF;
    -- Only one revoke, and it changes nothing but revoked_by/revoked_at.
    IF OLD.revoked_by IS NOT NULL
       OR NEW.org_id IS DISTINCT FROM OLD.org_id OR NEW.id IS DISTINCT FROM OLD.id
       OR NEW.principal IS DISTINCT FROM OLD.principal OR NEW.principal_kind IS DISTINCT FROM OLD.principal_kind
       OR NEW.actor_kind IS DISTINCT FROM OLD.actor_kind OR NEW.actor_id IS DISTINCT FROM OLD.actor_id
       OR NEW.from_at IS DISTINCT FROM OLD.from_at OR NEW.to_at IS DISTINCT FROM OLD.to_at
       OR NEW.reason IS DISTINCT FROM OLD.reason OR NEW.set_by IS DISTINCT FROM OLD.set_by
       OR NEW.set_at IS DISTINCT FROM OLD.set_at
       OR NEW.revoked_by IS NULL OR NEW.revoked_at IS NULL THEN
        RAISE EXCEPTION 'simple-change: a manual actor row can only be revoked, once'
            USING ERRCODE = 'feature_not_supported';
    END IF;
    RETURN NEW;
END
$fn$;
-- +goose StatementEnd

CREATE TRIGGER sc_attr_manual_no_delete BEFORE DELETE ON sc_attr_manual
FOR EACH ROW EXECUTE FUNCTION sc_attr_manual_guard();
CREATE TRIGGER sc_attr_manual_revoke_only BEFORE UPDATE ON sc_attr_manual
FOR EACH ROW EXECUTE FUNCTION sc_attr_manual_guard();
