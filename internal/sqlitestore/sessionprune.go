package sqlitestore

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"strconv"
	"time"

	"github.com/LuD1161/SimpleChange/internal/store"
	"github.com/LuD1161/SimpleChange/internal/timeline"
)

// sessionExpiry is store.SessionExpiry in SQL: the recorded expiry, else
// store.MaxSessionLifetime after issue (times are nanoseconds).
var sessionExpiry = `coalesce(expires, issued_at + ` + strconv.FormatInt(int64(store.MaxSessionLifetime), 10) + `)`

// actorRefs selects the actor fields store.SessionRefs.AddActor reads, as
// one small JSON object, so DISTINCT folds the many calls of one session.
func actorRefs(col string) string {
	f := func(k string) string { return `'` + k + `', json_extract(` + col + `, '$.` + k + `')` }
	return `json_object(` + f("access_key_id") + `, ` + f("source_identity") + `, ` + f("on_behalf_of_user_id") + `, ` +
		f("issuer_arn") + `, ` + f("session_created_at") + `)`
}

// PruneSessions implements store.SessionPruner with the rules of
// store.PlanSessionPrune, as the Postgres store applies them, in one write
// transaction, so no batch can store a change that needs a session between
// the read that finds it unused and the delete. The timeline rows and the
// recent sessions are read only as their distinct references; of the old
// sessions only those the planner could keep are read whole, and the rest,
// nearly all of them on a busy account, are deleted by one statement
// without being loaded: memory stays bounded by what is kept, not by what
// is stored.
func (d *DB) PruneSessions(ctx context.Context, org string, o store.SessionPruneOptions) (store.SessionPruneStats, error) {
	if o.Grace <= 0 {
		o.Grace = store.DefaultSessionGrace
	}
	var st store.SessionPruneStats
	err := d.write(ctx, "session prune", func(tx *sql.Tx) error {
		st = store.SessionPruneStats{}
		var newest sql.NullInt64
		if err := tx.QueryRowContext(ctx, `SELECT max(
  coalesce((SELECT max(issued_at) FROM sc_sts_sessions WHERE org_id = ?1), -9223372036854775808),
  coalesce((SELECT max(occurred_at) FROM sc_timeline_rows WHERE org_id = ?1), -9223372036854775808))`, org).Scan(&newest); err != nil {
			return err
		}
		if !newest.Valid || fromTS(newest.Int64).IsZero() {
			return nil
		}
		st.Newest = fromTS(newest.Int64)
		cutoff := bound(st.Newest.Add(-o.Grace))

		refs := store.NewSessionRefs()
		ar, err := tx.QueryContext(ctx, `SELECT DISTINCT `+actorRefs("actor")+` FROM sc_timeline_rows WHERE org_id = ?`, org)
		if err != nil {
			return err
		}
		if err := addRefs(ar, refs); err != nil {
			return err
		}
		seeds := store.NewSessionRefs()
		covered := map[[3]string]bool{}
		rows, err := tx.QueryContext(ctx, `SELECT `+actorRefs("caller")+` AS c, kind, role_arn, provider, count(*) FROM sc_sts_sessions
WHERE org_id = ? AND `+sessionExpiry+` >= ? GROUP BY c, kind, role_arn, provider`, org, cutoff)
		if err != nil {
			return err
		}
		for rows.Next() {
			var raw string
			var s timeline.Session
			var n int
			if err := rows.Scan(&raw, &s.Kind, &s.RoleARN, &s.Provider, &n); err != nil {
				_ = rows.Close()
				return err
			}
			var a timeline.Actor
			if err := json.Unmarshal([]byte(raw), &a); err != nil {
				_ = rows.Close()
				return err
			}
			seeds.AddActor(&a)
			if k, ok := store.SessionRoleKey(&s); ok {
				covered[k] = true
			}
			st.KeptRecent += n
		}
		if err := rows.Err(); err != nil {
			_ = rows.Close()
			return err
		}
		_ = rows.Close()
		var old int
		if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM sc_sts_sessions WHERE org_id = ? AND `+sessionExpiry+` < ?`, org, cutoff).Scan(&old); err != nil {
			return err
		}
		st.Before = st.KeptRecent + old
		if old == 0 {
			return nil
		}
		cands, err := pruneCandidates(ctx, tx, org, cutoff, refs, seeds)
		if err != nil {
			return err
		}
		keep := store.PlanSessionPrune(cands, refs, seeds, covered, &st)
		var kept [][3]any
		for i, k := range keep {
			if k {
				at, err := ts(cands[i].IssuedAt)
				if err != nil {
					return err
				}
				kept = append(kept, [3]any{cands[i].Tenant, cands[i].EventID, at})
			}
		}
		st.Pruned = old - len(kept)
		if o.DryRun || st.Pruned == 0 {
			return nil
		}
		// The kept old sessions go in a temporary table with their key, so
		// one DELETE removes every other old session by an indexed lookup.
		if _, err := tx.ExecContext(ctx, `CREATE TEMP TABLE IF NOT EXISTS sc_prune_keep (
  source_tenant TEXT NOT NULL, source_event_id TEXT NOT NULL, issued_at INTEGER NOT NULL,
  PRIMARY KEY (source_tenant, source_event_id, issued_at)) WITHOUT ROWID`); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM temp.sc_prune_keep`); err != nil {
			return err
		}
		stm := newStmts(ctx, tx)
		defer stm.close()
		for _, k := range kept {
			if _, err := stm.exec(`INSERT OR IGNORE INTO temp.sc_prune_keep VALUES (?, ?, ?)`, k[0], k[1], k[2]); err != nil {
				return err
			}
		}
		n, err := stm.exec(`DELETE FROM sc_sessions WHERE rowid IN (SELECT v.sid FROM sc_sts_sessions v
WHERE v.org_id = ? AND `+sessionExpiry+` < ?
AND NOT EXISTS (SELECT 1 FROM temp.sc_prune_keep k
  WHERE k.source_tenant = v.source_tenant AND k.source_event_id = v.source_event_id AND k.issued_at = v.issued_at))`, org, cutoff)
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM temp.sc_prune_keep`); err != nil {
			return err
		}
		if int(n) != st.Pruned {
			// The write lock keeps writers out, so this is a bug, not a race.
			return fmt.Errorf("deleted %d sessions, planned %d", n, st.Pruned)
		}
		// Attribution reads sessions, so a served page built before the
		// prune is rebuilt; the rules keep every session a stored change
		// reaches, so the rebuilt page is the same.
		_, err = d.bumpTx(stm, org)
		return err
	})
	if err != nil {
		return store.SessionPruneStats{}, err
	}
	if st.Pruned > 0 && !o.DryRun {
		if err := d.vacuumIfWorthIt(ctx); err != nil {
			return st, err
		}
	}
	return st, nil
}

// pruneCandidates reads the old sessions (expired before cutoff) that
// store.PlanSessionPrune could keep: every one reachable from refs and
// seeds by access key or session ARN, following callers until nothing new
// is found (rules 1 and 2), and the newest old session of each role
// (rule 4). The planner gives the same answer on this subset as on all old
// sessions, since every session it can keep is in it.
func pruneCandidates(ctx context.Context, tx *sql.Tx, org string, cutoff int64, refs, seeds store.SessionRefs) ([]*timeline.Session, error) {
	var out []*timeline.Session
	seen := map[[2]string]bool{}
	add := func(rows *sql.Rows) error {
		vals, err := scanSessions(rows)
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
	for {
		keys, arns := []string{}, []string{}
		for k := range frontier.Keys {
			if !doneKeys[k] {
				doneKeys[k] = true
				keys = append(keys, k)
			}
		}
		for a := range frontier.ARNs {
			if !doneARNs[a] {
				doneARNs[a] = true
				arns = append(arns, a)
			}
		}
		if len(keys)+len(arns) == 0 {
			break
		}
		kj, err := json.Marshal(keys)
		if err != nil {
			return nil, err
		}
		// A session ARN is matched by its two stored parts, so the ARN
		// index serves it (sessiondict.go).
		pairs := make([][2]string, len(arns))
		for i, a := range arns {
			pairs[i][0], pairs[i][1] = splitARN(a)
		}
		aj, err := json.Marshal(pairs)
		if err != nil {
			return nil, err
		}
		n := len(out)
		rows, err := tx.QueryContext(ctx, sessionSelect+`WHERE org_id = ? AND `+sessionExpiry+` < ?
AND access_key_id IN (SELECT value FROM json_each(?))`, org, cutoff, string(kj))
		if err != nil {
			return nil, err
		}
		if err := add(rows); err != nil {
			return nil, err
		}
		// The list is built once, materialized: when the subquery is joined
		// inline SQLite re-reads the whole JSON list for every session, and
		// cleanup time grows as sessions times ARNs.
		rows, err = tx.QueryContext(ctx, `WITH a AS MATERIALIZED (
  SELECT p.id AS pid, json_extract(j.value, '$[1]') AS tail
  FROM json_each(?) j JOIN sc_session_strings p ON p.value = json_extract(j.value, '$[0]')) `+
			sessionSelect+`JOIN a ON a.pid = arn_prefix_ref AND a.tail = arn_tail
WHERE org_id = ? AND arn_tail <> '' AND `+sessionExpiry+` < ?`, string(aj), org, cutoff)
		if err != nil {
			return nil, err
		}
		if err := add(rows); err != nil {
			return nil, err
		}
		frontier = store.NewSessionRefs()
		for _, c := range out[n:] {
			frontier.AddActor(&c.Caller)
		}
	}
	rows, err := tx.QueryContext(ctx, `SELECT source_tenant, source_event_id, issued_at, kind, access_key_id, expires, role_arn,
session_name, session_arn, caller, provider, subject FROM (
  SELECT *, row_number() OVER (PARTITION BY kind, role_arn, provider
    ORDER BY issued_at DESC, source_event_id COLLATE BINARY DESC, source_tenant COLLATE BINARY DESC) AS rn
  FROM sc_sts_sessions WHERE org_id = ? AND role_arn <> '' AND `+sessionExpiry+` < ?)
WHERE rn = 1`, org, cutoff)
	if err != nil {
		return nil, err
	}
	if err := add(rows); err != nil {
		return nil, err
	}
	return out, nil
}

// addRefs adds the actor references rows returns (one JSON object per row,
// as actorRefs builds them) to refs.
func addRefs(rows *sql.Rows, refs store.SessionRefs) error {
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var raw string
		if err := rows.Scan(&raw); err != nil {
			return err
		}
		var a timeline.Actor
		if err := json.Unmarshal([]byte(raw), &a); err != nil {
			return err
		}
		refs.AddActor(&a)
	}
	return rows.Err()
}
