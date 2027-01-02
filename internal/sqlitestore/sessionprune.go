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
	"unique"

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
// The deletes touch random pages of the access-key and ARN indexes, and
// each commit writes every page it dirtied to the WAL, so fewer, larger
// transactions write less: on a synthetic 7.5-million-session database,
// deleting 1.4 million sessions took 17.1 s in 82 transactions of 20,000
// against 19.3 s in 810 of 2,000, about 0.2 s per transaction
// (docs/adr/0015-prune-unused-sessions.md). Tests lower it.
var pruneBatch = 20000

// The full pass removes its sessions one of two ways: the batched deletes
// (deleteOld), whose cost grows with the sessions removed, or one copy of
// every other row into a new table that is swapped in (swapOld), whose cost
// grows with the rows left in sc_sessions, every org's, since the copy
// takes them all. prunePath picks the swap when the removed sessions are
// at least pruneSwapRatio times the rows it would copy (with 0.5: at least
// a third of the table's rows go), and at least pruneSwapMinSessions.
//
// The ratio is where the two paths' measured costs cross. On synthetic
// stores of 2 to 6.6 million rows (docs/benchmarks/
// sqlite-session-prune-paths.txt), deleting cost 15 to 21 µs per removed
// session and the swap about 7 µs per row copied plus its share of
// freeing the old table: the delete was faster with 0.25 and 0.41 removed
// per row left, the swap with 0.51 and more. Below a few hundred thousand
// rows a delete costs only 6 to 8 µs per session and the crossover is
// nearer 1, but both paths then take well under a second. Before, the
// choice counted only the org's own sessions (swap when more than half
// went), so a small org beside a large one copied the large one's rows:
// 28.9 s instead of 1.2 s for 100,000 sessions removed beside 3 million.
// Tests lower both numbers.
var (
	pruneSwapMinSessions = 1000
	pruneSwapRatio       = 0.5
)

// pruneForcePath, when a test sets it to prunePathDelete or prunePathSwap,
// makes every full pass remove its sessions that way, whatever the rule
// picks (the path harness times both on the same file).
var pruneForcePath string

const (
	prunePathDelete = "delete"
	prunePathSwap   = "swap"
)

// pruneReadCacheKiB is the page cache the session prune's reads run with
// (PRAGMA cache_size, per connection). They scan the stored changes and
// sessions once, so a larger cache only holds pages that are not read
// again: on a synthetic 7.5-million-session database the pass took as
// long with 64 MiB as with 256 MiB (docs/adr/0015-prune-unused-sessions.md).
const pruneReadCacheKiB = 32 * 1024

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

// newestEvent is the newest session issue time or change time the store
// holds for org, the time the session grace is counted back from (zero
// when the org has neither). db merge uses the same time per source part.
func (d *DB) newestEvent(ctx context.Context, org string) (time.Time, error) {
	var newest sql.NullInt64
	if err := d.db.QueryRowContext(ctx, `SELECT max(
  coalesce((SELECT max(issued_at) FROM sc_sessions WHERE org = (SELECT id FROM sc_session_strings WHERE value = ?1)), -9223372036854775808),
  coalesce((SELECT max(occurred_at) FROM sc_timeline_rows WHERE org_id = ?1), -9223372036854775808))`, org).Scan(&newest); err != nil {
		return time.Time{}, err
	}
	if !newest.Valid {
		return time.Time{}, nil
	}
	return fromTS(newest.Int64), nil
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
	newest, err := d.newestEvent(ctx, org)
	if err != nil {
		return st, d.wrap("session prune: newest event", err)
	}
	if newest.IsZero() {
		return st, nil
	}
	st.Newest = newest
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
	if o.MinExpired > 0 {
		// Both counts walk the issue-time index only (org, issued_at,
		// rowid), never a row. A row from an interrupted first pass, or
		// none, gives kept_old 0: the estimate is only larger.
		var before, keptOld, total int64
		if err := d.db.QueryRowContext(ctx, `SELECT
  (SELECT count(*) FROM sc_sessions INDEXED BY sc_sessions_time WHERE org = ?1 AND issued_at < ?2),
  coalesce((SELECT kept_old FROM sc_session_prune WHERE org_id = ?3), 0),
  (SELECT count(*) FROM sc_sessions INDEXED BY sc_sessions_time WHERE org = ?1)`, orgID, cutoff, org).Scan(&before, &keptOld, &total); err != nil {
			return st, d.wrap("session prune: expired estimate", err)
		}
		st.ExpiredEstimate = int(max(before-keptOld, 0))
		if store.ExpiredEstimate(before, keptOld, total, o.MinExpired) {
			st.Skipped = store.PruneSkippedFewExpired
			return st, nil
		}
	}

	readStart := time.Now()
	// Every read of the plan runs on one connection, with a small page
	// cache. cache_size is per connection, and ingest sets it large (256
	// MiB by default) for its writes; the plan's reads are scans of whole
	// tables and indexes that read each page about once, so on a large
	// store they filled every connection they ran on to that size, for
	// no gain (pruneReadCacheKiB). The connection gets its cache size
	// back, and is released, before the deletes, which take the writer's
	// connection, so a pool of one still works.
	conn, err := d.db.Conn(ctx)
	if err != nil {
		return st, d.wrap("session prune", err)
	}
	defer func() { _ = conn.Close() }()
	var cacheSize int64
	if err := conn.QueryRowContext(ctx, `PRAGMA cache_size`).Scan(&cacheSize); err != nil {
		return st, d.wrap("session prune: cache size", err)
	}
	if _, err := conn.ExecContext(ctx, `PRAGMA cache_size = -`+strconv.Itoa(pruneReadCacheKiB)); err != nil {
		return st, d.wrap("session prune: cache size", err)
	}
	restored := false
	restore := func() error {
		if restored {
			return nil
		}
		restored = true
		_, err := conn.ExecContext(ctx, `PRAGMA cache_size = `+strconv.FormatInt(cacheSize, 10))
		return err
	}
	defer func() { _ = restore() }()
	var q rowQuerier = conn
	refs := store.NewSessionRefs()
	ar, err := q.QueryContext(ctx, `SELECT DISTINCT `+actorRefs("actor")+` FROM sc_timeline_rows WHERE org_id = ?`, org)
	if err != nil {
		return st, d.wrap("session prune: change references", err)
	}
	if err := addRefs(ar, refs); err != nil {
		return st, d.wrap("session prune: change references", err)
	}
	st.Timing.ReadChanges = time.Since(readStart)
	t := time.Now()
	seeds, covered, recent, err := d.recentSessionRefs(ctx, q, orgID, old)
	if err != nil {
		return st, d.wrap("session prune: recent sessions", err)
	}
	st.KeptRecent = recent
	st.Timing.ReadRecent = time.Since(t)
	t = time.Now()
	var nOld int
	if err := q.QueryRowContext(ctx, `SELECT count(*) FROM sc_sessions WHERE org = ? AND `+old, orgID).Scan(&nOld); err != nil {
		return st, d.wrap("session prune: old sessions", err)
	}
	st.Before = st.KeptRecent + nOld
	kept, nCands, err := d.planKept(ctx, q, orgID, old, refs, seeds, covered, &st)
	if err != nil {
		return st, d.wrap("session prune: candidates", err)
	}
	st.Timing.ReadCandidates, st.Timing.Candidates = time.Since(t), nCands
	if err := restore(); err != nil {
		return st, d.wrap("session prune: cache size", err)
	}
	_ = conn.Close()
	st.Pruned = nOld - len(kept)
	st.Timing.Read = time.Since(readStart)
	if o.DryRun {
		return st, nil
	}
	deleteStart := time.Now()
	st.Timing.Path, st.Timing.PathRetained, err = d.prunePath(ctx, st.Before, st.Pruned)
	if err != nil {
		return st, d.wrap("session prune: rows left", err)
	}
	if pruneForcePath != "" {
		st.Timing.Path = pruneForcePath
	}
	var (
		pruned   int
		batches  int
		reopened int
	)
	if st.Timing.Path == prunePathSwap {
		pruned, reopened, batches, err = d.swapOld(ctx, org, orgID, old, kept, gen, staged, st.Before, newest.UnixNano(), st.Pruned)
		if d.tel != nil && reopened > 0 {
			d.tel.AnswerReopens.Add(uint64(reopened))
		}
	} else {
		pruned, batches, err = d.deleteOld(ctx, org, orgID, old, oldNoIndex, kept, gen, staged, st.Before, newest.UnixNano())
	}
	st.Timing.Delete, st.Timing.Batches = time.Since(deleteStart), batches
	if errors.Is(err, errPruneInterrupted) {
		st.Pruned, st.Interrupted = pruned, true
		n, err := d.countInterrupted(ctx, org, newest.UnixNano())
		st.ConsecutiveInterrupted = n
		return st, err
	}
	if err != nil {
		return st, err
	}
	if pruned != st.Pruned {
		// No other writer changed the org (its generation held), so this
		// is a bug, not a race.
		return st, fmt.Errorf("sqlitestore: session prune removed %d sessions, planned %d", pruned, st.Pruned)
	}
	return st, nil
}

// prunePath picks how the full pass removes removed of the org's before
// sessions, and returns the rows left in sc_sessions that the choice was
// made on. A swap copies every row left, the org's and any other org's,
// so it only wins when the removed sessions are a large enough share of
// them (swapCheaper). The org's own kept sessions are a lower bound of those rows, so when
// they already rule the swap out the table is not counted; otherwise one
// count(*) of sc_sessions (an index scan, no row read) gives every org's.
func (d *DB) prunePath(ctx context.Context, before, removed int) (string, int, error) {
	retained := before - removed
	if !swapCheaper(removed, retained) {
		return prunePathDelete, retained, nil
	}
	var rows int
	if err := d.db.QueryRowContext(ctx, `SELECT count(*) FROM sc_sessions`).Scan(&rows); err != nil {
		return "", 0, err
	}
	retained = max(rows-removed, retained)
	if !swapCheaper(removed, retained) {
		return prunePathDelete, retained, nil
	}
	return prunePathSwap, retained, nil
}

// swapCheaper reports whether copying retained rows into a new table costs
// less than deleting removed sessions in batches, by the path harness's
// measurements (pruneSwapRatio, pruneSwapMinSessions).
func swapCheaper(removed, retained int) bool {
	return removed >= pruneSwapMinSessions && float64(removed) >= pruneSwapRatio*float64(retained)
}

// recentSessionRefs reads the org's recent sessions (not old): their
// count, the role keys they cover, and what their callers point at (the
// planner's seeds). Seeds only matter where they reach an old session (the
// planner follows them to old sessions and nowhere else), so of the
// chained callers, inline text unique to each session, only the access
// keys and session ARNs that some old session carries are returned; the
// rest, nearly all of them, stay in SQLite. Dictionary callers, a few
// strings, are decoded whole.
func (d *DB) recentSessionRefs(ctx context.Context, q rowQuerier, orgID int64, old string) (store.SessionRefs, map[[3]string]bool, int, error) {
	seeds := store.NewSessionRefs()
	covered := map[[3]string]bool{}
	// Grouped here, on the stored string ids, rather than with GROUP BY:
	// there are a few hundred groups, and SQLite groups by sorting every
	// recent session (millions on a large store), which took most of
	// this read; a map of the groups costs a scan.
	type group struct{ caller, kind, role, provider int64 }
	groups := map[group]int{}
	rows, err := q.QueryContext(ctx, `SELECT CASE WHEN typeof(caller) = 'integer' THEN caller ELSE 0 END, kind, role, provider
FROM sc_sessions WHERE org = ? AND NOT (`+old+`)`, orgID)
	if err != nil {
		return seeds, nil, 0, err
	}
	defer func() { _ = rows.Close() }()
	var n int
	for rows.Next() {
		var g group
		if err := rows.Scan(&g.caller, &g.kind, &g.role, &g.provider); err != nil {
			return seeds, nil, 0, err
		}
		groups[g]++
		n++
	}
	if err := rows.Err(); err != nil {
		return seeds, nil, 0, err
	}
	_ = rows.Close()
	want := map[int64]bool{}
	for g := range groups {
		want[g.kind], want[g.role], want[g.provider] = true, true, true
	}
	ids := make([]int64, 0, len(want))
	for id := range want {
		ids = append(ids, id)
	}
	names := map[int64]string{}
	ij, err := json.Marshal(ids)
	if err != nil {
		return seeds, nil, 0, err
	}
	ns, err := q.QueryContext(ctx, `SELECT id, value FROM sc_session_strings WHERE id IN (SELECT value FROM json_each(?))`, string(ij))
	if err != nil {
		return seeds, nil, 0, err
	}
	for ns.Next() {
		var id int64
		var v string
		if err := ns.Scan(&id, &v); err != nil {
			_ = ns.Close()
			return seeds, nil, 0, err
		}
		names[id] = v
	}
	if err := ns.Err(); err != nil {
		_ = ns.Close()
		return seeds, nil, 0, err
	}
	_ = ns.Close()
	var dict []int64
	seen := map[int64]bool{}
	for g := range groups {
		for _, id := range []int64{g.kind, g.role, g.provider} {
			if _, ok := names[id]; !ok {
				return seeds, nil, 0, fmt.Errorf("session string %d missing", id)
			}
		}
		s := timeline.Session{Kind: names[g.kind], RoleARN: names[g.role], Provider: names[g.provider]}
		if k, ok := store.SessionRoleKey(&s); ok {
			covered[k] = true
		}
		if g.caller != 0 && !seen[g.caller] {
			seen[g.caller] = true
			dict = append(dict, g.caller)
		}
	}
	_ = rows.Close()
	addJSON := func(query string, args ...any) error {
		rs, err := q.QueryContext(ctx, query, args...)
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
	rs, err := q.QueryContext(ctx, chainedRefs(old), orgID)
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

// swapOld removes the org's old sessions that are not in kept by copying
// every row of sc_sessions except those into a new table with the same
// columns, constraints and rowids, building its indexes, and swapping it
// in, all in one transaction. It is used when removing the sessions in
// batches would touch most of the table: deleting a large share of the
// rows and keeping the rest rewrites the table's pages and every index
// page row by row, while the copy writes the kept rows once in table
// order. The generation and staging high-water checks run first in the
// transaction, as in deleteOld; a failure rolls back every change.
func (d *DB) swapOld(ctx context.Context, org string, orgID int64, old string, kept map[int64]bool, gen, staged int64, before int, newest int64, planned int) (pruned, reopened, batches int, err error) {
	if testHookBeforeDelete != nil {
		testHookBeforeDelete(0)
	}
	err = d.write(ctx, "session prune: swap", func(tx *sql.Tx) error {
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
		var oldCount int
		if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM sc_sessions WHERE org = ? AND `+old, orgID).Scan(&oldCount); err != nil {
			return err
		}
		if oldCount-len(kept) != planned {
			return fmt.Errorf("session prune: swap found %d old sessions, planned %d kept and %d removed", oldCount, len(kept), planned)
		}
		// Stored answers record deletion links for the sessions that go
		// (ADR-0022 section 4), as the delete path does per batch. The
		// old table is still in place here.
		reopened = 0
		hasAns, err := hasAnswers(ctx, tx, org)
		if err != nil {
			return err
		}
		if hasAns {
			var last int64 = -1
			for {
				rows, err := tx.QueryContext(ctx, `SELECT rowid FROM sc_sessions WHERE org = ? AND `+old+` AND rowid > ? ORDER BY rowid LIMIT 20000`, orgID, last)
				if err != nil {
					return err
				}
				var chunk []int64
				n := 0
				for rows.Next() {
					var sid int64
					if err := rows.Scan(&sid); err != nil {
						_ = rows.Close()
						return err
					}
					last = sid
					n++
					if !kept[sid] {
						chunk = append(chunk, sid)
					}
				}
				if err := rows.Err(); err != nil {
					_ = rows.Close()
					return err
				}
				_ = rows.Close()
				if len(chunk) > 0 {
					ids, err := json.Marshal(chunk)
					if err != nil {
						return err
					}
					hits, err := cleanupReopens(stm, org, string(ids))
					if err != nil {
						return err
					}
					reopened += hits
				}
				if n < 20000 {
					break
				}
			}
		}
		// The kept old sessions' rowids go into a temp table, so the copy
		// predicate checks membership once per old row instead of carrying
		// a large JSON array.
		if _, err := tx.ExecContext(ctx, `DROP TABLE IF EXISTS temp.sc_sessions_keep`); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `CREATE TEMP TABLE sc_sessions_keep (id INTEGER PRIMARY KEY) STRICT`); err != nil {
			return err
		}
		if len(kept) > 0 {
			ids := make([]int64, 0, len(kept))
			for sid := range kept {
				ids = append(ids, sid)
			}
			for i := 0; i < len(ids); i += 10000 {
				chunk := ids[i:min(i+10000, len(ids))]
				js, err := json.Marshal(chunk)
				if err != nil {
					return err
				}
				if _, err := tx.ExecContext(ctx, `INSERT INTO temp.sc_sessions_keep (id) SELECT value FROM json_each(?)`, string(js)); err != nil {
					return err
				}
			}
		}
		var tableSQL sql.NullString
		if err := tx.QueryRowContext(ctx, `SELECT sql FROM sqlite_schema WHERE type = 'table' AND name = 'sc_sessions'`).Scan(&tableSQL); err != nil {
			return err
		}
		if !tableSQL.Valid {
			return errors.New("session prune: sc_sessions table not found")
		}
		const oldName = "sc_sessions"
		i := strings.Index(tableSQL.String, oldName)
		if i < 0 {
			return errors.New("session prune: sc_sessions schema has no table name")
		}
		newSQL := tableSQL.String[:i] + "sc_sessions_new" + tableSQL.String[i+len(oldName):]
		if _, err := tx.ExecContext(ctx, newSQL); err != nil {
			return err
		}
		cols, err := sessionTableColumns(ctx, tx)
		if err != nil {
			return err
		}
		quoted := make([]string, len(cols))
		for j, c := range cols {
			quoted[j] = `"` + strings.ReplaceAll(c, `"`, `""`) + `"`
		}
		colList := strings.Join(quoted, ", ")
		copySQL := `INSERT INTO sc_sessions_new (rowid, ` + colList + `) SELECT rowid, ` + colList + ` FROM sc_sessions
WHERE NOT (org = ?1 AND ` + old + ` AND rowid NOT IN (SELECT id FROM temp.sc_sessions_keep))`
		if _, err := tx.ExecContext(ctx, copySQL, orgID); err != nil {
			return err
		}
		// Keep the indexes and triggers of sc_sessions; CREATE TABLE above
		// recreated the UNIQUE constraint and its autoindex.
		rows, err := tx.QueryContext(ctx, `SELECT sql FROM sqlite_schema WHERE tbl_name = 'sc_sessions' AND type IN ('index', 'trigger') AND sql IS NOT NULL
ORDER BY CASE type WHEN 'index' THEN 0 ELSE 1 END, name`)
		if err != nil {
			return err
		}
		var deps []string
		for rows.Next() {
			var q string
			if err := rows.Scan(&q); err != nil {
				_ = rows.Close()
				return err
			}
			deps = append(deps, q)
		}
		if err := rows.Err(); err != nil {
			_ = rows.Close()
			return err
		}
		_ = rows.Close()
		// Swap the names: legacy_alter_table keeps SQLite from rewriting the
		// view and other references to sc_sessions to the temporary old
		// name. The old table and its indexes exist until the drop below,
		// so the deps are recreated afterwards.
		var legacy int
		if err := tx.QueryRowContext(ctx, `PRAGMA legacy_alter_table`).Scan(&legacy); err != nil {
			return err
		}
		if legacy == 0 {
			if _, err := tx.ExecContext(ctx, `PRAGMA legacy_alter_table = ON`); err != nil {
				return err
			}
		}
		defer func() {
			if legacy == 0 {
				_, _ = tx.ExecContext(ctx, `PRAGMA legacy_alter_table = OFF`)
			}
		}()
		if _, err := tx.ExecContext(ctx, `ALTER TABLE sc_sessions RENAME TO sc_sessions_old`); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `ALTER TABLE sc_sessions_new RENAME TO sc_sessions`); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `DROP TABLE sc_sessions_old`); err != nil {
			return err
		}
		for _, q := range deps {
			if _, err := tx.ExecContext(ctx, q); err != nil {
				return err
			}
		}
		if _, err := tx.ExecContext(ctx, `DROP TABLE temp.sc_sessions_keep`); err != nil {
			return err
		}
		var keptTotal int
		if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM sc_sessions WHERE org = ?`, orgID).Scan(&keptTotal); err != nil {
			return err
		}
		if keptTotal != before-planned {
			return fmt.Errorf("session prune: swap kept %d sessions, planned %d", keptTotal, before-planned)
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO sc_session_prune (org_id, rowid_mark, kept, newest, kept_old)
VALUES (?, (SELECT coalesce(max(rowid), 0) FROM sc_sessions), ?, ?, ?)
ON CONFLICT (org_id) DO UPDATE SET rowid_mark = excluded.rowid_mark, kept = excluded.kept, newest = excluded.newest,
  kept_old = excluded.kept_old, interrupted = 0`,
			org, before-planned, newest, len(kept)); err != nil {
			return err
		}
		if _, err := d.bumpTx(stm, org); err != nil {
			return err
		}
		if err := stm.finishSeq(); err != nil {
			return err
		}
		return nil
	})
	if err != nil {
		return 0, 0, 0, err
	}
	return planned, reopened, 1, nil
}

// sessionTableColumns lists sc_sessions's columns in schema order.
func sessionTableColumns(ctx context.Context, tx *sql.Tx) ([]string, error) {
	rows, err := tx.QueryContext(ctx, `SELECT name FROM pragma_table_info('sc_sessions') ORDER BY cid`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var cols []string
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			return nil, err
		}
		cols = append(cols, name)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return cols, nil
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
		var reopened int
		err = d.write(ctx, "session prune", func(tx *sql.Tx) error {
			n, reopened = 0, 0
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
				// The stored answers' check (ADR-0022 section 4), before
				// the rows go: expected to write nothing.
				hits, err := cleanupReopens(stm, org, string(ids))
				if err != nil {
					return err
				}
				reopened = hits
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
				if _, err := stm.exec(`INSERT INTO sc_session_prune (org_id, rowid_mark, kept, newest, kept_old)
VALUES (?, (SELECT coalesce(max(rowid), 0) FROM sc_sessions), ?, ?, ?)
ON CONFLICT (org_id) DO UPDATE SET rowid_mark = excluded.rowid_mark, kept = excluded.kept, newest = excluded.newest,
  kept_old = excluded.kept_old, interrupted = 0`,
					org, before-pruned-int(n), newest, len(kept)); err != nil {
					return err
				}
			}
			gen = g
			return stm.finishSeq()
		})
		if err != nil {
			return pruned, batches, err
		}
		if d.tel != nil {
			d.tel.AnswerReopens.Add(uint64(reopened))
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

// planKept decides which old sessions the full pass keeps, as
// store.PlanSessionPrune would on every old session, and returns their
// rowids and how many old sessions it read. It reads only the old sessions
// the planner could keep: every one reachable from refs and seeds by
// access key or session ARN, following callers until nothing new is found
// (rules 1 and 2), and the newest old session of each role (rule 4).
//
// Everything reachable is kept, so the closure is the planner's rules 1
// and 2 already: a session is counted as referenced (or as an Identity
// Center sign-in) when a stored change names it, as chain otherwise. Rule
// 4 keeps a role's newest old session when no recent or kept session
// covers the role. Nothing is held per session but its rowid: the
// sessions stored changes use grow with the database, so holding each one
// whole (as timeline.Session, caller decoded) made the pass's memory grow
// with it. The callers are reduced to the fields SessionRefs.AddActor
// reads in SQL (actorRefs), decoded and dropped row by row.
func (d *DB) planKept(ctx context.Context, q rowQuerier, orgID int64, old string, refs, seeds store.SessionRefs,
	covered map[[3]string]bool, st *store.SessionPruneStats) (map[int64]bool, int, error) {
	kept := map[int64]bool{}
	have := map[[3]string]bool{}
	for k := range covered {
		have[k] = true
	}
	read := 0
	next := store.NewSessionRefs()
	add := func(rows *sql.Rows) error {
		defer func() { _ = rows.Close() }()
		for rows.Next() {
			var sid int64
			var s timeline.Session
			var raw string
			if err := rows.Scan(&sid, &s.Kind, &s.AccessKeyID, &s.SessionARN, &s.RoleARN, &s.Provider, &raw); err != nil {
				return err
			}
			read++
			if kept[sid] {
				continue
			}
			kept[sid] = true
			switch {
			case !refs.Keys[s.AccessKeyID] && (s.SessionARN == "" || !refs.ARNs[s.SessionARN]):
				st.KeptChain++
			case s.Kind == timeline.SessionSSOFederate || s.Kind == timeline.SessionSSORoleCredentials:
				st.KeptSSO++
			default:
				st.KeptReferenced++
			}
			if k, ok := store.SessionRoleKey(&s); ok && !have[k] {
				have[[3]string{unique.Make(k[0]).Value(), unique.Make(k[1]).Value(), unique.Make(k[2]).Value()}] = true
			}
			var a timeline.Actor
			if err := json.Unmarshal([]byte(raw), &a); err != nil {
				return fmt.Errorf("caller: %w", err)
			}
			next.AddActor(&a)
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
			return nil, 0, err
		}
		// A session ARN is matched by its two stored parts, so the ARN
		// index serves it (sessiondict.go).
		pairs := make([][2]string, len(arns))
		for i, a := range arns {
			pairs[i][0], pairs[i][1] = splitARN(a)
		}
		aj, err := json.Marshal(pairs)
		if err != nil {
			return nil, 0, err
		}
		next = store.NewSessionRefs()
		rows, err := q.QueryContext(ctx, candidateCols+candidatesByKey(old), orgID, string(kj))
		if err != nil {
			return nil, 0, err
		}
		if err := add(rows); err != nil {
			return nil, 0, err
		}
		rows, err = q.QueryContext(ctx, candidatesByARN(candidateCols, old), string(aj), orgID)
		if err != nil {
			return nil, 0, err
		}
		if err := add(rows); err != nil {
			return nil, 0, err
		}
		frontier = next
	}
	// Rule 4: the newest old session of each role that no recent or kept
	// session covers. One row per role, so no comparison is needed here.
	rows, err := q.QueryContext(ctx, `SELECT sid, kind, role_arn, provider FROM (
  SELECT sid, kind, role_arn, provider, row_number() OVER (PARTITION BY kind, role_arn, provider
    ORDER BY issued_at DESC, source_event_id COLLATE BINARY DESC, source_tenant COLLATE BINARY DESC) AS rn
  FROM sc_sts_sessions WHERE org_ref = ? AND role_arn <> '' AND `+old+`)
WHERE rn = 1`, orgID)
	if err != nil {
		return nil, 0, err
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var sid int64
		var k [3]string
		if err := rows.Scan(&sid, &k[0], &k[1], &k[2]); err != nil {
			return nil, 0, err
		}
		read++
		if kept[sid] || have[k] {
			continue
		}
		kept[sid] = true
		st.KeptRoles++
	}
	return kept, read, rows.Err()
}

// candidateCols selects, for planKept, a session's rowid, the fields the
// planner tests and its caller reduced to what SessionRefs.AddActor reads.
var candidateCols = `SELECT sid, kind, access_key_id, session_arn, role_arn, provider, ` + actorRefs("caller") + ` FROM `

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
