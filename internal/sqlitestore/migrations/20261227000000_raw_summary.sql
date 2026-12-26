-- Record summaries and compression (ADR-0017). summary = 1 marks a row that
-- holds only the source IP, user agent and main request fields; the full
-- record is read from raw_ref. record_z is the record compressed
-- (store.CompressRaw). Rows written before keep their text in record.
--
-- There is no Down section on purpose, as in the earlier migrations.

-- +goose Up

ALTER TABLE sc_raw_records ADD COLUMN record_z BLOB;
ALTER TABLE sc_raw_records ADD COLUMN summary INTEGER NOT NULL DEFAULT 0 CHECK (summary IN (0, 1));
