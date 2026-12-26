-- Attribution lists the roles of web identity sessions only
-- (Store.SessionRoles, to recognise CI roles), so the roles index leaves
-- out every other kind, nearly all of the sessions on a busy account. On Postgres the
-- index is dropped and created on the partitioned table, so every month
-- follows.
--
-- There is no Down section on purpose, as in the earlier migrations.

-- +goose Up

DROP INDEX sc_sts_sessions_roles;
CREATE INDEX sc_sts_sessions_roles ON sc_sts_sessions (org_id, role_arn, provider) WHERE kind = 'web_identity';
