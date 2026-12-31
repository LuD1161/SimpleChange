-- sc_timeline_rows_time indexed only (org_id, occurred_at). Event rows are
-- read in pages in event order: occurred_at, source_event_id, source_tenant,
-- source, subject. Without the remaining columns in the index, SQLite
-- sorted every page's query in a temp b-tree, which reads the whole
-- remaining range before LIMIT can take a page: reading every change cost
-- one full pass over the rest of the table per page (measured on a
-- synthetic store, roughly the page count times cheaper with this index).
-- Widening the index keeps the time prefix every other query uses and adds
-- the columns the event order needs.
--
-- There is no Down section on purpose, as in the earlier migrations.

-- +goose Up

DROP INDEX sc_timeline_rows_time;
CREATE INDEX sc_timeline_rows_time ON sc_timeline_rows (org_id, occurred_at, source_event_id, source_tenant, source, subject);
