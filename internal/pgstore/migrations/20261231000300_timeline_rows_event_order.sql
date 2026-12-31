-- The SQLite migration of the same name. sc_timeline_rows_time indexed
-- only (org_id, occurred_at); event rows are read in pages in event order
-- (occurred_at, source_event_id, source_tenant, source, subject), and an
-- index matching that order lets each page stop after its own rows
-- instead of sorting the rest of the table. The time prefix is unchanged.
--
-- There is no Down section on purpose, as in the earlier migrations.

-- +goose Up

DROP INDEX sc_timeline_rows_time;
CREATE INDEX sc_timeline_rows_time ON sc_timeline_rows (org_id, occurred_at, source_event_id, source_tenant, source, subject);
