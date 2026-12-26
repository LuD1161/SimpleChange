-- Unredacted rows and copies: ingest --no-redact stores values as the
-- record logged them, secrets included, for a search for leaked
-- credentials or a full audit copy. Each row and raw copy written that way
-- is marked, so readers can say the store holds unredacted data. Existing
-- rows and copies were all redacted: the default false is right for them.
--
-- There is no Down section on purpose, as in the earlier migrations.

-- +goose Up

ALTER TABLE sc_timeline_rows ADD COLUMN unredacted boolean NOT NULL DEFAULT false;
ALTER TABLE sc_raw_records ADD COLUMN unredacted boolean NOT NULL DEFAULT false;
