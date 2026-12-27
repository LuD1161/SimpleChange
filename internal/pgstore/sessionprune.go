package pgstore

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/LuD1161/SimpleChange/internal/store"
	"github.com/LuD1161/SimpleChange/internal/timeline"
)

var _ store.SessionPruner = (*DB)(nil)

// sessionExpiry is store.SessionExpiry in SQL: the recorded expiry, else
// store.MaxSessionLifetime (36 hours) after issue.
const sessionExpiry = `coalesce(expires, issued_at + interval '36 hours')`

// actorRefs selects the actor fields store.SessionRefs.AddActor reads, as
// one small JSON object, so DISTINCT folds the many calls of one session.
const actorRefs = `jsonb_strip_nulls(jsonb_build_object(
  'access_key_id', %[1]s->'access_key_id', 'source_identity', %[1]s->'source_identity',
  'on_behalf_of_user_id', %[1]s->'on_behalf_of_user_id', 'issuer_arn', %[1]s->'issuer_arn',
  'session_created_at', %[1]s->'session_created_at'))`

// PruneSessions implements store.SessionPruner with the rules of
// store.PlanSessionPrune. It runs in one transaction under the org's
// advisory lock, the one write batches take, so no batch can store a change
// that needs a session between the read that finds the session unused and
// the delete. The timeline rows and the recent sessions are read as their
// distinct references; of the old sessions only those the planner could
// keep are read whole, and the rest are deleted by one statement without
// being sent to the client.
func (d *DB) PruneSessions(ctx context.Context, org string, o store.SessionPruneOptions) (store.SessionPruneStats, error) {
	if o.Grace <= 0 {
		o.Grace = store.DefaultSessionGrace
	}
	var st store.SessionPruneStats
	tx, err := d.pool.Begin(ctx)
	if err != nil {
		return st, d.wrap("begin session prune", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1, 0))`, "sc_org:"+org); err != nil {
		return st, d.wrap("lock org", err)
	}
	var newest *time.Time
	if err := tx.QueryRow(ctx, `SELECT greatest(
  (SELECT max(issued_at) FROM sc_sessions WHERE org_id = $1),
  (SELECT max(occurred_at) FROM sc_timeline_rows WHERE org_id = $1))`, org).Scan(&newest); err != nil {
		return st, d.wrap("newest event", err)
	}
	if newest == nil {
		return st, nil
	}
	st.Newest = newest.UTC()
	cutoff := st.Newest.Add(-o.Grace)

	refs := store.NewSessionRefs()
	if err := addRefs(ctx, tx, refs, `SELECT DISTINCT `+sprintfRefs("actor")+` FROM sc_timeline_rows WHERE org_id = $1`, org); err != nil {
		return st, d.wrap("change references", err)
	}
	seeds := store.NewSessionRefs()
	covered := map[[3]string]bool{}
	// Grouped on the stored ids first, then decoded once per group: most
	// recent sessions share their caller, kind, role and provider.
	rows, err := tx.Query(ctx, `SELECT `+sprintfRefs("(CASE WHEN g.caller_ref = 0 THEN g.caller ELSE "+stringSQL("g.caller_ref")+" END)::jsonb")+`,
  `+kindSQL("g.kind")+`, `+stringSQL("g.role")+`, `+stringSQL("g.provider")+`, g.n
FROM (SELECT caller_ref, caller, kind, role, provider, count(*) AS n FROM sc_sessions
  WHERE org_id = $1 AND `+sessionExpiry+` >= $2 GROUP BY 1, 2, 3, 4, 5) g`, org, cutoff)
	if err != nil {
		return st, d.wrap("recent sessions", err)
	}
	for rows.Next() {
		var raw []byte
		var s timeline.Session
		var n int
		if err := rows.Scan(&raw, &s.Kind, &s.RoleARN, &s.Provider, &n); err != nil {
			rows.Close()
			return st, d.wrap("recent sessions", err)
		}
		var a timeline.Actor
		if err := json.Unmarshal(raw, &a); err != nil {
			rows.Close()
			return st, d.wrap("recent sessions", err)
		}
		seeds.AddActor(&a)
		if k, ok := store.SessionRoleKey(&s); ok {
			covered[k] = true
		}
		st.KeptRecent += n
	}
	if err := rows.Err(); err != nil {
		return st, d.wrap("recent sessions", err)
	}
	var old int
	if err := tx.QueryRow(ctx, `SELECT count(*) FROM sc_sessions WHERE org_id = $1 AND `+sessionExpiry+` < $2`, org, cutoff).Scan(&old); err != nil {
		return st, d.wrap("old sessions", err)
	}
	st.Before = st.KeptRecent + old
	if old == 0 {
		return st, nil
	}
	// Only the old sessions the planner could keep are read: the ones
	// reachable from the changes' and the recent sessions' references, then
	// from their own callers, and the newest one per role. The rest, nearly
	// all of them, are deleted by the server without being sent here.
	cands, err := d.pruneCandidates(ctx, tx, org, cutoff, refs, seeds)
	if err != nil {
		return st, err
	}
	keep := store.PlanSessionPrune(cands, refs, seeds, covered, &st)
	var tenants []string
	var events [][]byte
	var issued []time.Time
	for i, k := range keep {
		if k {
			tenants = append(tenants, cands[i].Tenant)
			events = append(events, eventKey(cands[i].EventID))
			issued = append(issued, cands[i].IssuedAt)
		}
	}
	st.Pruned = old - len(events)
	if o.DryRun || st.Pruned == 0 {
		return st, nil
	}
	// The kept sessions' keys, encoded as sc_sessions stores them: the
	// tenant's id (0 for none) and the event key.
	tag, err := tx.Exec(ctx, `DELETE FROM sc_sessions s WHERE s.org_id = $1 AND `+sessionExpirySQL("s")+` < $2
AND NOT EXISTS (SELECT 1 FROM unnest($3::text[], $4::bytea[], $5::timestamptz[]) AS k(t, e, i)
  LEFT JOIN sc_session_strings ts ON ts.org_id = $1 AND ts.value = k.t
  WHERE s.tenant = coalesce(ts.id, 0) AND s.event_key = k.e AND s.issued_at = k.i)`, org, cutoff, tenants, events, issued)
	if err != nil {
		return st, d.wrap("delete sessions", err)
	}
	if int(tag.RowsAffected()) != st.Pruned {
		// The org lock keeps writers out, so this is a bug, not a race.
		return st, d.wrap("delete sessions", fmt.Errorf("deleted %d sessions, planned %d", tag.RowsAffected(), st.Pruned))
	}
	// Attribution reads sessions, so a served page built before the prune
	// is rebuilt; the rules keep every session a stored change reaches, so
	// the rebuilt page is the same.
	if _, err := d.BumpGenerationTx(ctx, tx, org); err != nil {
		return st, err
	}
	if err := tx.Commit(ctx); err != nil {
		return st, d.wrap("commit session prune", err)
	}
	return st, nil
}

// pruneCandidates reads the old sessions (expired before cutoff) that
// store.PlanSessionPrune could keep: every one reachable from refs and
// seeds by access key or session ARN, following callers until nothing new
// is found (rules 1 and 2), and the newest old session of each role
// (rule 4). The planner gives the same answer on this subset as on all old
// sessions, since every session it can keep is in it.
func (d *DB) pruneCandidates(ctx context.Context, tx pgx.Tx, org string, cutoff time.Time, refs, seeds store.SessionRefs) ([]*timeline.Session, error) {
	var out []*timeline.Session
	seen := map[[2]string]bool{}
	add := func(rows pgx.Rows) error {
		vals, err := pgx.CollectRows(rows, scanSession)
		if err != nil {
			return err
		}
		for i := range vals {
			k := [2]string{vals[i].Tenant, vals[i].EventID + "\x00" + vals[i].IssuedAt.Format(time.RFC3339Nano)}
			if !seen[k] {
				seen[k] = true
				out = append(out, &vals[i])
			}
		}
		return nil
	}
	doneKeys, doneARNs := map[string]bool{}, map[string]bool{}
	frontier := store.NewSessionRefs()
	for _, r := range []store.SessionRefs{refs, seeds} {
		for k := range r.Keys {
			frontier.Keys[k] = true
		}
		for a := range r.ARNs {
			frontier.ARNs[a] = true
		}
	}
	for len(frontier.Keys)+len(frontier.ARNs) > 0 {
		var keys, prefixes, tails []string
		for k := range frontier.Keys {
			if !doneKeys[k] {
				doneKeys[k] = true
				keys = append(keys, k)
			}
		}
		for a := range frontier.ARNs {
			if !doneARNs[a] {
				doneARNs[a] = true
				if p, t := splitARN(a); t != "" {
					prefixes, tails = append(prefixes, p), append(tails, t)
				}
			}
		}
		if len(keys)+len(prefixes) == 0 {
			break
		}
		n := len(out)
		rows, err := tx.Query(ctx, sessionSelect+`WHERE org_id = $1 AND `+sessionExpiry+` < $2
AND (access_key_id = ANY($3) OR (arn_tail <> '' AND (arn_prefix_ref, arn_tail) IN (SELECT `+arnPrefixID("$1", "a.p")+`, a.t
  FROM unnest($4::text[], $5::text[]) AS a(p, t))))`, org, cutoff, keys, prefixes, tails)
		if err != nil {
			return nil, d.wrap("reachable sessions", err)
		}
		if err := add(rows); err != nil {
			return nil, d.wrap("reachable sessions", err)
		}
		frontier = store.NewSessionRefs()
		for _, c := range out[n:] {
			frontier.AddActor(&c.Caller)
		}
	}
	// The newest issue time per role is found on the stored ids; only the
	// sessions issued then are decoded, and ties broken as before.
	rows, err := tx.Query(ctx, `SELECT DISTINCT ON (kind, role_arn, provider) `+strings.TrimPrefix(sessionSelect, "SELECT ")+`
JOIN (SELECT kind AS m_kind, role AS m_role, provider AS m_provider, max(issued_at) AS m_at FROM sc_sessions
  WHERE org_id = $1 AND role <> 0 AND `+sessionExpiry+` < $2 GROUP BY 1, 2, 3) m
  ON kind_ref = m_kind AND role_ref = m_role AND provider_ref = m_provider AND issued_at = m_at
WHERE org_id = $1 AND `+sessionExpiry+` < $2
ORDER BY kind, role_arn, provider, issued_at DESC, source_event_id COLLATE "C" DESC, source_tenant COLLATE "C" DESC`, org, cutoff)
	if err != nil {
		return nil, d.wrap("role sessions", err)
	}
	if err := add(rows); err != nil {
		return nil, d.wrap("role sessions", err)
	}
	return out, nil
}

func sessionExpirySQL(alias string) string {
	return `coalesce(` + alias + `.expires, ` + alias + `.issued_at + interval '36 hours')`
}

func sprintfRefs(col string) string {
	return strings.ReplaceAll(actorRefs, "%[1]s", col)
}

// addRefs adds the actor references query returns (one JSON object per
// row, as actorRefs builds them) to refs.
func addRefs(ctx context.Context, tx pgx.Tx, refs store.SessionRefs, query string, args ...any) error {
	rows, err := tx.Query(ctx, query, args...)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var raw []byte
		if err := rows.Scan(&raw); err != nil {
			return err
		}
		var a timeline.Actor
		if err := json.Unmarshal(raw, &a); err != nil {
			return err
		}
		refs.AddActor(&a)
	}
	return rows.Err()
}
