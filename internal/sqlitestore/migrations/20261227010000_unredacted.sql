-- Unredacted rows and copies, as in the Postgres store's migration of the
-- same version: ingest --no-redact stores values as the record logged
-- them, and marks each row and raw copy written that way. Existing rows
-- and copies were all redacted, so the default 0 is right for them.
--
-- There is no Down section on purpose, as in the earlier migration.

-- +goose Up

ALTER TABLE sc_timeline_rows ADD COLUMN unredacted INTEGER NOT NULL DEFAULT 0 CHECK (unredacted IN (0, 1));
ALTER TABLE sc_raw_records ADD COLUMN unredacted INTEGER NOT NULL DEFAULT 0 CHECK (unredacted IN (0, 1));
