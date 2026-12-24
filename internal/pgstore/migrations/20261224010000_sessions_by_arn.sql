-- Attribution joins a call to the STS session that issued its access key.
-- When no session issued that key it may fall back to the session with the
-- call's exact assumed-role ARN (store.Store.SessionsByARN), within the
-- session's lifetime and only when exactly one matches. This index serves
-- that lookup. It is partial: sessions with no ARN (GetSessionToken, the
-- Identity Center sign-ins) are never looked up by one.
--
-- There is no Down section on purpose, as in the earlier migrations.

-- +goose Up

CREATE INDEX sc_sts_sessions_session_arn ON sc_sts_sessions (org_id, session_arn, issued_at) WHERE session_arn <> '';
