package sqlitestore

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"strconv"
	"strings"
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

// oldSession is the SQL form of "not store.SessionRecent": issued and
// expired before the cutoff (?). The issue-time bound lets the time index
// (org, issued_at) find these rows without reading the recent ones.
var oldSession = `issued_at < ?cutoff AND ` + sessionExpiry + ` < ?cutoff`

// pruneBatch is how many old sessions one delete transaction looks at, so
// a writer waiting for the lock waits for one batch, not the whole prune.
// Tests lower it.
var pruneBatch = 2000

// testHookAfterMerge, when set by a test, runs after PruneSessions merged
// the staged sessions and before it reads.
var testHookAfterMerge func()

// testHookBeforeDelete, when set by a test, runs before each delete
// transaction with the batch's number (0 first).
var testHookBeforeDelete func(batch int)

// PruneTestHooks hands the session prune's test knobs, the hook run before
// each delete transaction and the delete batch size, to the shared store
// tests (storetest.PruneSessionsInterrupted and its kin), which set and
// restore them; storetest's own tests run those checks against SQLite.
// Nothing else uses them.
func PruneTestHooks() (hook *func(batch int), batch *int) {
	return &testHookBeforeDelete, &pruneBatch
}

// errPruneInterrupted ends the deletes when another writer changed the
// org's data after the prune read it.
var errPruneInterrupted = errors.New("the org changed during the session prune")

// PruneSessions implements store.SessionPruner with the rules of
// store.PlanSessionPrune, as the Postgres store applies them.
//
//  1. Cheap checks first. The newest event comes from the time indexes. If
//     no session was issued and expired more than the grace before it
//     (an index range on issue time, empty on a database younger than a
//     day), nothing can be deleted and the prune returns. With o.Growth
//     set, it also returns when fewer sessions were added since the last
//     full pass than that pass kept times o.Growth (the rowid high-water
//     mark in sc_session_prune).
//  2. Reads, outside any write transaction: the timeline rows' and the
//     recent sessions' distinct references, then of the old sessions only
//     those the planner could keep. Memory stays bounded by what is kept.
//  3. Deletes, in short write transactions of at most pruneBatch old
//     sessions each, walking the old sessions in issue-time order. Each
//     transaction first checks that the org's generation is the one the
//     reads saw: every batch that stores a change or a session bumps it,
//     so an unchanged generation means every planned session is still
//     unused. Sessions an ingest stages (ADR-0021) move no generation
//     until merged, so the check also compares the staging table's
//     high-water mark (stagedMark). A change to either stops the deletes
//     (the stats say Interrupted); the next run plans again.
func (d *DB) PruneSessions(ctx context.Context, org string, o store.SessionPruneOptions) (store.SessionPruneStats, error) {
	if o.Grace <= 0 {
		o.Grace = store.DefaultSessionGrace
	}
	// Sessions an ingest left staged (ADR-0021) are merged first: a staged
	// session can be the recent session that keeps an old one, and the
	// reads below do not see staged sessions. The staging table's
	// high-water mark is read before the merge, so a session staged after
	// the merge (which the reads miss) moves it, and the deletes stop; one
	// staged between this read and the merge is merged, and stops them
	// too, which is merely safe.
	var staged int64
	if err := d.db.QueryRowContext(ctx, stagedMark).Scan(&staged); err != nil {
		return store.SessionPruneStats{}, d.wrap("session prune", err)
	}
	if err := d.MergeSessions(ctx); err != nil {
		return store.SessionPruneStats{}, err
	}
	if testHookAfterMerge != nil {
		testHookAfterMerge()
	}
	st, err := d.pruneSessions(ctx, org, o, staged)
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

func (d *DB) pruneSessions(ctx context.Context, org string, o store.SessionPruneOptions, staged int64) (store.SessionPruneStats, error) {
	var st store.SessionPruneStats
	var orgID int64
	switch err := d.db.QueryRowContext(ctx, `SELECT id FROM sc_session_strings WHERE value = ?`, org).Scan(&orgID); {
	case errors.Is(err, sql.ErrNoRows):
		return st, nil // the org never stored a session
	case err != nil:
		return st, d.wrap("session prune", err)
	}
	// The generation first: any write after this read moves it, and the
	// deletes check it.
	gen, err := d.Generation(ctx, org)
	if err != nil {
		return st, err
	}
	var newest sql.NullInt64
	if err := d.db.QueryRowContext(ctx, `SELECT max(
  coalesce((SELECT max(issued_at) FROM sc_sessions WHERE org = ?), -9223372036854775808),
  coalesce((SELECT max(occurred_at) FROM sc_timeline_rows WHERE org_id = ?), -9223372036854775808))`, orgID, org).Scan(&newest); err != nil {
		return st, d.wrap("session prune: newest event", err)
	}
	if !newest.Valid || fromTS(newest.Int64).IsZero() {
		return st, nil
	}
	st.Newest = fromTS(newest.Int64)
	cutoff := bound(st.Newest.Add(-o.Grace))
	old := strings.ReplaceAll(oldSession, "?cutoff", strconv.FormatInt(cutoff, 10))
	oldNoIndex := noTimeIndex(old)

	var any int
	if err := d.db.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM sc_sessions WHERE org = ? AND `+old+`)`, orgID).Scan(&any); err != nil {
		return st, d.wrap("session prune: expired sessions", err)
	}
	if any == 0 {
		st.Skipped = store.PruneSkippedNothingExpired
		return st, nil
	}
	if o.Growth > 0 {
		// The rowid high-water mark is the table's, not the org's: another
		// org's sessions advance it too. That can only make this org's
		// full pass come sooner, never later; a per-org count would need
		// a walk of the org's index entries on every run.
		var mark, kept, maxRow int64
		err := d.db.QueryRowContext(ctx, `SELECT p.rowid_mark, p.kept, (SELECT coalesce(max(rowid), 0) FROM sc_sessions)
FROM sc_session_prune p WHERE p.org_id = ?`, org).Scan(&mark, &kept, &maxRow)
		switch {
		case errors.Is(err, sql.ErrNoRows): // no full pass yet
		case err != nil:
			return st, d.wrap("session prune: last pass", err)
		case maxRow < mark:
			// Rows above the mark were deleted since (db prune resets the
			// state, so this is some other deletion): what was added is
			// unknown, so run the full pass.
		case float64(maxRow-mark) < o.Growth*float64(kept):
			st.Skipped = store.PruneSkippedTooSoon
			return st, nil
		}
	}

	readStart := time.Now()
	refs := store.NewSessionRefs()
	ar, err := d.db.QueryContext(ctx, `SELECT DISTINCT `+actorRefs("actor")+` FROM sc_timeline_rows WHERE org_id = ?`, org)
	if err != nil {
		return st, d.wrap("session prune: change references", err)
	}
	if err := addRefs(ar, refs); err != nil {
		return st, d.wrap("session prune: change references", err)
	}
	seeds, covered, recent, err := d.recentSessionRefs(ctx, orgID, old)
	if err != nil {
		return st, d.wrap("session prune: recent sessions", err)
	}
	st.KeptRecent = recent
	var nOld int
	if err := d.db.QueryRowContext(ctx, `SELECT count(*) FROM sc_sessions WHERE org = ? AND `+old, orgID).Scan(&nOld); err != nil {
		return st, d.wrap("session prune: old sessions", err)
	}
	st.Before = st.KeptRecent + nOld
	cands, sids, err := d.pruneCandidates(ctx, orgID, old, refs, seeds)
	if err != nil {
		return st, d.wrap("session prune: candidates", err)
	}
	keep := store.PlanSessionPrune(cands, refs, seeds, covered, &st)
	kept := map[int64]bool{}
	for i, k := range keep {
		if k {
			kept[sids[i]] = true
		}
	}
	st.Pruned = nOld - len(kept)
	st.Timing.Read = time.Since(readStart)
	if o.DryRun {
		return st, nil
	}
	deleteStart := time.Now()
	pruned, batches, err := d.deleteOld(ctx, org, orgID, old, oldNoIndex, kept, gen, staged, st.Before, newest.Int64)
	st.Timing.Delete, st.Timing.Batches = time.Since(deleteStart), batches
	if errors.Is(err, errPruneInterrupted) {
		st.Pruned, st.Interrupted = pruned, true
		n, err := d.countInterrupted(ctx, org, newest.Int64)
		st.ConsecutiveInterrupted = n
		return st, err
	}
	if err != nil {
		return st, err
	}
	if pruned != st.Pruned {
		// No other writer changed the org (its generation held), so this
		// is a bug, not a race.
		return st, fmt.Errorf("sqlitestore: session prune deleted %d sessions, planned %d", pruned, st.Pruned)
	}
	return st, nil
}

// recentSessionRefs reads the org's recent sessions (not old): their
// count, the role keys they cover, and what their callers point at (the
// planner's seeds). Seeds only matter where they reach an old session (the
// planner follows them to old sessions and nowhere else), so of the
// chained callers, inline text unique to each session, only the access
// keys and session ARNs that some old session carries are returned; the
// rest, nearly all of them, stay in SQLite. Dictionary callers, a few
// strings, are decoded whole.
func (d *DB) recentSessionRefs(ctx context.Context, orgID int64, old string) (store.SessionRefs, map[[3]string]bool, int, error) {
	seeds := store.NewSessionRefs()
	covered := map[[3]string]bool{}
	rows, err := d.db.QueryContext(ctx, `SELECT g.caller, k.value, r.value, p.value, g.n
FROM (SELECT CASE WHEN typeof(caller) = 'integer' THEN caller END AS caller, kind, role, provider, count(*) AS n FROM sc_sessions
  WHERE org = ? AND NOT (`+old+`) GROUP BY 1, 2, 3, 4) g
JOIN sc_session_strings k ON k.id = g.kind
JOIN sc_session_strings r ON r.id = g.role
JOIN sc_session_strings p ON p.id = g.provider`, orgID)
	if err != nil {
		return seeds, nil, 0, err
	}
	defer func() { _ = rows.Close() }()
	var n int
	var dict []int64
	seen := map[int64]bool{}
	for rows.Next() {
		var caller sql.NullInt64
		var s timeline.Session
		var c int
		if err := rows.Scan(&caller, &s.Kind, &s.RoleARN, &s.Provider, &c); err != nil {
			return seeds, nil, 0, err
		}
		n += c
		if k, ok := store.SessionRoleKey(&s); ok {
			covered[k] = true
		}
		if caller.Valid && !seen[caller.Int64] {
			seen[caller.Int64] = true
			dict = append(dict, caller.Int64)
		}
	}
	if err := rows.Err(); err != nil {
		return seeds, nil, 0, err
	}
	_ = rows.Close()
	addJSON := func(q string, args ...any) error {
		rs, err := d.db.QueryContext(ctx, q, args...)
		if err != nil {
			return err
		}
		defer func() { _ = rs.Close() }()
		for rs.Next() {
			var v string
			if err := rs.Scan(&v); err != nil {
				return err
			}
			var a timeline.Actor
			if err := json.Unmarshal([]byte(v), &a); err != nil {
				return fmt.Errorf("caller: %w", err)
			}
			seeds.AddActor(&a)
		}
		return rs.Err()
	}
	// The dictionary callers, each decoded once.
	for len(dict) > 0 {
		chunk := dict[:min(len(dict), 500)]
		dict = dict[len(chunk):]
		ids, err := json.Marshal(chunk)
		if err != nil {
			return seeds, nil, 0, err
		}
		if err := addJSON(`SELECT value FROM sc_session_strings WHERE id IN (SELECT value FROM json_each(?))`, string(ids)); err != nil {
			return seeds, nil, 0, err
		}
	}
	// Chained callers. The few that carry an Identity Center sign-in are
	// decoded whole (store.SessionRefs.AddActor derives the sign-in key);
	// of the rest, the access keys and session ARNs an old session has.
	// The ARN is split as sessiondict.go stores it, so the ARN index
	// serves the lookup.
	// One scan of them, materialised once for the three branches: 'c' is a
	// whole caller with a sign-in, 'k' an access key and 'a' a session ARN
	// that an old session carries.
	rs, err := d.db.QueryContext(ctx, chainedRefs(old), orgID)
	if err != nil {
		return seeds, nil, 0, err
	}
	defer func() { _ = rs.Close() }()
	for rs.Next() {
		var kind, v string
		if err := rs.Scan(&kind, &v); err != nil {
			return seeds, nil, 0, err
		}
		switch kind {
		case "c":
			var a timeline.Actor
			if err := json.Unmarshal([]byte(v), &a); err != nil {
				return seeds, nil, 0, fmt.Errorf("caller: %w", err)
			}
			seeds.AddActor(&a)
		case "k":
			seeds.Keys[v] = true
		case "a":
			seeds.ARNs[v] = true
		}
	}
	if err := rs.Err(); err != nil {
		return seeds, nil, 0, err
	}
	return seeds, covered, n, nil
}

// deleteOld deletes the org's old sessions that are not in kept (by
// rowid), walking them in issue-time order, pruneBatch at a time, each
// batch in its own write transaction that first checks the generation is
// still gen and the staging table's high-water mark still staged. It records the high-water mark for SessionPruneOptions.Growth
// in the last transaction, and returns how many sessions it deleted and in
// how many transactions.
func (d *DB) deleteOld(ctx context.Context, org string, orgID int64, old, oldNoIndex string, kept map[int64]bool, gen, staged int64, before int, newest int64) (pruned, batches int, err error) {
	lastAt, lastRow := int64(math.MinInt64), int64(0)
	for batch, done := 0, false; !done; batch++ {
		del, seen, err := d.oldBatch(ctx, orgID, old, kept, &lastAt, &lastRow)
		if err != nil {
			return pruned, batches, d.wrap("session prune: old sessions", err)
		}
		done = seen < pruneBatch
		if len(del) == 0 && !done {
			continue
		}
		ids, err := json.Marshal(del)
		if err != nil {
			return pruned, batches, err
		}
		if testHookBeforeDelete != nil {
			testHookBeforeDelete(batch)
		}
		var n int64
		err = d.write(ctx, "session prune", func(tx *sql.Tx) error {
			n = 0
			var g int64
			if err := tx.QueryRowContext(ctx, `SELECT coalesce((SELECT generation FROM sc_org_generation WHERE org_id = ?), 0)`, org).Scan(&g); err != nil {
				return err
			}
			var m int64
			if err := tx.QueryRowContext(ctx, stagedMark).Scan(&m); err != nil {
				return err
			}
			if g != gen || m != staged {
				return &keepError{errPruneInterrupted}
			}
			stm := newStmts(ctx, tx)
			defer stm.close()
			if len(del) > 0 {
				// Still old: the cutoff only moves forward, so a session
				// old when read is old now. The unary plus keeps SQLite on
				// the rowid list instead of walking the time index.
				var err error
				if n, err = stm.exec(`DELETE FROM sc_sessions WHERE rowid IN (SELECT value FROM json_each(?)) AND +org = ? AND `+oldNoIndex, string(ids), orgID); err != nil {
					return err
				}
				// Attribution reads sessions, so a served page built
				// before the prune is rebuilt; the rules keep every
				// session a stored change reaches, so the rebuilt page is
				// the same.
				if g, err = d.bumpTx(stm, org); err != nil {
					return err
				}
			}
			if done {
				// The high-water mark is read after the deletes, so a
				// rowid SQLite hands out again later still counts as
				// added.
				if _, err := stm.exec(`INSERT INTO sc_session_prune (org_id, rowid_mark, kept, newest)
VALUES (?, (SELECT coalesce(max(rowid), 0) FROM sc_sessions), ?, ?)
ON CONFLICT (org_id) DO UPDATE SET rowid_mark = excluded.rowid_mark, kept = excluded.kept, newest = excluded.newest, interrupted = 0`,
					org, before-pruned-int(n), newest); err != nil {
					return err
				}
			}
			gen = g
			return nil
		})
		if err != nil {
			return pruned, batches, err
		}
		pruned += int(n)
		batches++
	}
	return pruned, batches, nil
}

// countInterrupted records one more full pass that another writer stopped
// before it finished, in its own transaction, and returns how many in a
// row there have been. A first pass that is interrupted leaves a row with
// a zero mark and count, which never holds the gate shut. The full pass
// that finishes sets the count back to zero.
func (d *DB) countInterrupted(ctx context.Context, org string, newest int64) (int, error) {
	var n int
	err := d.write(ctx, "session prune: interrupted", func(tx *sql.Tx) error {
		return tx.QueryRowContext(ctx, `INSERT INTO sc_session_prune (org_id, rowid_mark, kept, newest, interrupted) VALUES (?, 0, 0, ?, 1)
ON CONFLICT (org_id) DO UPDATE SET interrupted = interrupted + 1 RETURNING interrupted`, org, newest).Scan(&n)
	})
	if err != nil {
		return 0, d.wrap("session prune: interrupted", err)
	}
	return n, nil
}

// resetSessionPruneGate forgets every org's last full session prune, in
// its own transaction, after db prune deleted sessions: the growth gate
// counts from that pass, so the next session prune runs its full pass.
func (d *DB) resetSessionPruneGate(ctx context.Context) error {
	return d.write(ctx, "prune: reset session prune state", func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `DELETE FROM sc_session_prune`)
		return err
	})
}

// oldBatch reads the next pruneBatch old sessions after the cursor
// (issue time, rowid), outside any transaction, and returns the rowids of
// those not kept and how many it read.
func (d *DB) oldBatch(ctx context.Context, orgID int64, old string, kept map[int64]bool, lastAt, lastRow *int64) ([]int64, int, error) {
	rows, err := d.db.QueryContext(ctx, `SELECT rowid, issued_at FROM sc_sessions
WHERE org = ? AND `+old+` AND (issued_at, rowid) > (?, ?) ORDER BY issued_at, rowid LIMIT `+strconv.Itoa(pruneBatch),
		orgID, *lastAt, *lastRow)
	if err != nil {
		return nil, 0, err
	}
	defer func() { _ = rows.Close() }()
	var del []int64
	seen := 0
	for rows.Next() {
		var sid int64
		if err := rows.Scan(&sid, lastAt); err != nil {
			return nil, 0, err
		}
		*lastRow = sid
		seen++
		if !kept[sid] {
			del = append(del, sid)
		}
	}
	return del, seen, rows.Err()
}

// pruneCandidates reads the old sessions that store.PlanSessionPrune
// could keep, with their rowids: every one reachable from refs and seeds
// by access key or session ARN, following callers until nothing new is
// found (rules 1 and 2), and the newest old session of each role (rule 4).
// The planner gives the same answer on this subset as on all old
// sessions, since every session it can keep is in it.
func (d *DB) pruneCandidates(ctx context.Context, orgID int64, old string, refs, seeds store.SessionRefs) ([]*timeline.Session, []int64, error) {
	var out []*timeline.Session
	var sids []int64
	seen := map[int64]bool{}
	const sel = `SELECT sid, source_tenant, source_event_id, issued_at, kind, access_key_id, expires, role_arn,
session_name, session_arn, caller, provider, subject FROM `
	add := func(rows *sql.Rows) error {
		defer func() { _ = rows.Close() }()
		for rows.Next() {
			var sid int64
			var s timeline.Session
			var issued int64
			var expires sql.NullInt64
			var caller string
			if err := rows.Scan(&sid, &s.Tenant, &s.EventID, &issued, &s.Kind, &s.AccessKeyID, &expires, &s.RoleARN,
				&s.SessionName, &s.SessionARN, &caller, &s.Provider, &s.Subject); err != nil {
				return err
			}
			if seen[sid] {
				continue
			}
			seen[sid] = true
			s.SessionName = store.SessionNameFrom(s.SessionName, s.SessionARN)
			s.IssuedAt = fromTS(issued)
			if expires.Valid {
				s.Expires = fromTS(expires.Int64)
			}
			if err := json.Unmarshal([]byte(caller), &s.Caller); err != nil {
				return fmt.Errorf("caller: %w", err)
			}
			store.InternSession(&s)
			out = append(out, &s)
			sids = append(sids, sid)
		}
		return rows.Err()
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
			return nil, nil, err
		}
		// A session ARN is matched by its two stored parts, so the ARN
		// index serves it (sessiondict.go).
		pairs := make([][2]string, len(arns))
		for i, a := range arns {
			pairs[i][0], pairs[i][1] = splitARN(a)
		}
		aj, err := json.Marshal(pairs)
		if err != nil {
			return nil, nil, err
		}
		n := len(out)
		rows, err := d.db.QueryContext(ctx, sel+candidatesByKey(old), orgID, string(kj))
		if err != nil {
			return nil, nil, err
		}
		if err := add(rows); err != nil {
			return nil, nil, err
		}
		rows, err = d.db.QueryContext(ctx, candidatesByARN(sel, old), string(aj), orgID)
		if err != nil {
			return nil, nil, err
		}
		if err := add(rows); err != nil {
			return nil, nil, err
		}
		frontier = store.NewSessionRefs()
		for _, c := range out[n:] {
			frontier.AddActor(&c.Caller)
		}
	}
	rows, err := d.db.QueryContext(ctx, sel+`(
  SELECT *, row_number() OVER (PARTITION BY kind, role_arn, provider
    ORDER BY issued_at DESC, source_event_id COLLATE BINARY DESC, source_tenant COLLATE BINARY DESC) AS rn
  FROM sc_sts_sessions WHERE org_ref = ? AND role_arn <> '' AND `+old+`)
WHERE rn = 1`, orgID)
	if err != nil {
		return nil, nil, err
	}
	if err := add(rows); err != nil {
		return nil, nil, err
	}
	return out, sids, nil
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

// chainedRefs is the query for the access keys and session ARNs of chained
// callers that an old session carries (recentSessionRefs). The session
// indexes hold the last 8 characters of the key and of the ARN tail
// (ADR-0021), so each lookup names that suffix next to the full compare;
// TestPruneLookupPlans checks both indexes serve it. The key lookup keeps
// the issue-time bound off the time index, which SQLite would prefer.
func chainedRefs(old string) string {
	return `WITH r AS MATERIALIZED (
  SELECT DISTINCT json_extract(caller, '$.access_key_id') AS k, json_extract(caller, '$.source_identity') AS si,
    CASE WHEN json_extract(caller, '$.on_behalf_of_user_id') IS NOT NULL THEN caller END AS c
  FROM sc_sessions WHERE org = ?1 AND typeof(caller) = 'text' AND NOT (` + old + `)),
a AS (SELECT DISTINCT si, CASE WHEN si LIKE '%/%' AND substr(si, -1) <> '/' THEN rtrim(si, replace(si, '/', '')) ELSE '' END AS prefix
  FROM r WHERE si IS NOT NULL AND si <> '')
SELECT 'c', c FROM r WHERE c IS NOT NULL
UNION ALL
SELECT DISTINCT 'k', r.k FROM r WHERE r.k IS NOT NULL AND r.k <> ''
  AND EXISTS (SELECT 1 FROM sc_sessions WHERE org = ?1 AND substr(access_key_id, -8) = substr(r.k, -8) AND access_key_id = r.k AND ` + noTimeIndex(old) + `)
UNION ALL
SELECT 'a', a.si FROM a JOIN sc_session_strings p ON p.value = a.prefix
WHERE EXISTS (SELECT 1 FROM sc_sessions WHERE org = ?1 AND arn_prefix = p.id
  AND substr(arn_tail, -8) = substr(substr(a.si, length(a.prefix) + 1), -8) AND arn_tail = substr(a.si, length(a.prefix) + 1)
  AND arn_tail <> '' AND ` + old + `)`
}

// candidatesByKey follows chained callers by access key: the sessions, of
// those selected by sel, with one of the keys in the JSON list. The access
// key index holds the key's last 8 characters (ADR-0021), so the suffixes
// are matched first and the full keys compared in the row; the issue-time
// bound is kept off the time index, which SQLite would otherwise prefer.
func candidatesByKey(old string) string {
	return `sc_sts_sessions WHERE org_ref = ? AND ` + noTimeIndex(old) + `
AND substr(access_key_id, -8) IN (SELECT substr(value, -8) FROM json_each(?2))
AND access_key_id IN (SELECT value FROM json_each(?2))`
}

// candidatesByARN follows chained callers by session ARN, each given as its
// two stored parts. The list is built once, materialized: when the subquery
// is joined inline SQLite re-reads the whole JSON list for every session,
// and cleanup time grows as sessions times ARNs. CROSS JOIN keeps the list
// as the outer loop, so each pair is one lookup on the ARN index, by prefix
// and the tail's last 8 characters (ADR-0021), the full tail compared in
// the row; left to choose, SQLite walked every old session and matched it
// against an automatic index on the prefix alone, which compares each
// session with every ARN of its role (most ARNs share a prefix): 15
// minutes on a synthetic 3-day database.
func candidatesByARN(sel, old string) string {
	return `WITH a AS MATERIALIZED (
  SELECT p.id AS pid, json_extract(j.value, '$[1]') AS tail
  FROM json_each(?) j JOIN sc_session_strings p ON p.value = json_extract(j.value, '$[0]')) ` +
		sel + `a CROSS JOIN sc_sts_sessions ON a.pid = arn_prefix_ref AND substr(arn_tail, -8) = substr(a.tail, -8) AND a.tail = arn_tail
WHERE org_ref = ? AND arn_tail <> '' AND ` + old
}

// noTimeIndex is old with its issue-time bound written so that it cannot
// use the time index.
func noTimeIndex(old string) string { return strings.ReplaceAll(old, "issued_at <", "+issued_at <") }

// stagedMark is the highest seq ever handed out in sc_sessions_staged (0
// before the first): AUTOINCREMENT keeps it from going back when a merge
// empties the table, so a change means a session was staged.
const stagedMark = `SELECT coalesce((SELECT seq FROM sqlite_sequence WHERE name = 'sc_sessions_staged'), 0)`
