-- Manual actor rows (docs/adr/0022-incremental-attribution.md, section 5):
-- a person's statement that a principal, over a time range, was a given
-- actor. Rows are append-only: a revoke fills revoked_by and revoked_at
-- once, and nothing else is ever updated or deleted, so the table is the
-- audit trail. Attribution applies the rows in force when it reads an
-- answer; they never change a stored answer.
--
-- Times are Unix nanoseconds, as elsewhere; from_at and to_at are NULL for
-- no bound.

-- +goose Up

CREATE TABLE sc_attr_manual (
    id             INTEGER PRIMARY KEY AUTOINCREMENT,
    org_id         TEXT    NOT NULL CHECK (org_id <> ''),
    principal      TEXT    NOT NULL CHECK (principal <> ''),
    principal_kind TEXT    NOT NULL,
    actor_kind     TEXT    NOT NULL,
    actor_id       TEXT    NOT NULL CHECK (actor_id <> ''),
    from_at        INTEGER,
    to_at          INTEGER,
    reason         TEXT    NOT NULL,
    set_by         TEXT    NOT NULL CHECK (set_by <> ''),
    set_at         INTEGER NOT NULL,
    revoked_by     TEXT,
    revoked_at     INTEGER
) STRICT;

CREATE INDEX sc_attr_manual_org ON sc_attr_manual (org_id, id);

-- +goose StatementBegin
CREATE TRIGGER sc_attr_manual_no_delete BEFORE DELETE ON sc_attr_manual
BEGIN
    SELECT RAISE(ABORT, 'simple-change: manual actor rows are never deleted (revoke them)');
END;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE TRIGGER sc_attr_manual_revoke_only BEFORE UPDATE ON sc_attr_manual
WHEN OLD.revoked_by IS NOT NULL
  OR NEW.id IS NOT OLD.id OR NEW.org_id IS NOT OLD.org_id OR NEW.principal IS NOT OLD.principal
  OR NEW.principal_kind IS NOT OLD.principal_kind OR NEW.actor_kind IS NOT OLD.actor_kind OR NEW.actor_id IS NOT OLD.actor_id
  OR NEW.from_at IS NOT OLD.from_at OR NEW.to_at IS NOT OLD.to_at OR NEW.reason IS NOT OLD.reason
  OR NEW.set_by IS NOT OLD.set_by OR NEW.set_at IS NOT OLD.set_at
  OR NEW.revoked_by IS NULL OR NEW.revoked_at IS NULL
BEGIN
    SELECT RAISE(ABORT, 'simple-change: a manual actor row can only be revoked, once');
END;
-- +goose StatementEnd
