package pgstore

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strconv"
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

// oldSession is the SQL form of "not store.SessionRecent" for the cutoff
// $2: issued and expired before it. The issue-time bound lets the
// (org_id, issued_at) index and the monthly partitions find these rows
// without reading the recent ones.
const oldSession = `issued_at < $2 AND ` + sessionExpiry + ` < $2`

// pruneBatch is about how many old sessions one delete transaction looks
// at, so a writer waiting for the org lock waits for one batch, not the
// whole prune. Tests lower it.
var pruneBatch = 2000

// testHookBeforeDelete, when set by a test, runs before each delete
// transaction with the slice's number (0 first).
var testHookBeforeDelete func(batch int)

// errPruneInterrupted ends the deletes when another writer changed the
// org's data after the prune read it.
var errPruneInterrupted = errors.New("the org changed during the session prune")

// PruneSessions implements store.SessionPruner with the rules of
// store.PlanSessionPrune, in the steps the SQLite store takes:
//
//  1. Cheap checks first, on the (org_id, issued_at) and (org_id,
//     occurred_at) indexes: the newest event, then whether any session was
//     issued and expired more than the grace before it. If none was,
//     nothing can be deleted. With o.Growth set, the prune also returns
//     while the org has fewer than (1 + o.Growth) times the sessions the
//     last full pass kept (sc_session_prune).
//  2. Reads, in one read-only REPEATABLE READ transaction that takes no
//     lock: the timeline rows' and the recent sessions' distinct
//     references, then of the old sessions only those the planner could
//     keep. The generation read in the same snapshot says what the plan
//     is valid for.
//  3. Deletes, in short transactions under the org's advisory lock (the
//     one write batches take), each covering a slice of about pruneBatch
//     old sessions in issue-time order. Each first checks the org's
//     generation is still the one the reads saw: every batch that stores
//     a change or a session bumps it, so an unchanged generation means
//     every planned session is still unused. A changed generation stops
//     the deletes (Interrupted); the next run plans again.
func (d *DB) PruneSessions(ctx context.Context, org string, o store.SessionPruneOptions) (store.SessionPruneStats, error) {
	if o.Grace <= 0 {
		o.Grace = store.DefaultSessionGrace
	}
	var st store.SessionPruneStats
	var newest *time.Time
	if err := d.pool.QueryRow(ctx, `SELECT greatest(
  (SELECT max(issued_at) FROM sc_sessions WHERE org_id = $1),
  (SELECT max(occurred_at) FROM sc_timeline_rows WHERE org_id = $1))`, org).Scan(&newest); err != nil {
		return st, d.wrap("newest event", err)
	}
	if newest == nil {
		return st, nil
	}
	st.Newest = newest.UTC()
	cutoff := st.Newest.Add(-o.Grace)
	var expired bool
	if err := d.pool.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM sc_sessions WHERE org_id = $1 AND `+oldSession+`)`, org, cutoff).Scan(&expired); err != nil {
		return st, d.wrap("expired sessions", err)
	}
	if !expired {
		st.Skipped = store.PruneSkippedNothingExpired
		return st, nil
	}
	if o.Growth > 0 {
		var kept, now int64
		err := d.pool.QueryRow(ctx, `SELECT p.kept, (SELECT count(*) FROM sc_sessions WHERE org_id = $1)
FROM sc_session_prune p WHERE p.org_id = $1`, org).Scan(&kept, &now)
		switch {
		case errors.Is(err, pgx.ErrNoRows): // no full pass yet
		case err != nil:
			return st, d.wrap("last session prune", err)
		case now < kept:
			// Sessions were deleted since by something other than a
			// session prune (db prune resets the state): what was added is
			// unknown, so run the full pass.
		case float64(now-kept) < o.Growth*float64(kept):
			st.Skipped = store.PruneSkippedTooSoon
			return st, nil
		}
	}
	if o.MinExpired > 0 {
		// Both counts are answered from the (org_id, issued_at) index. No
		// row, or one from an interrupted first pass, gives kept_old 0:
		// the estimate is only larger.
		var before, keptOld, total int64
		if err := d.pool.QueryRow(ctx, `SELECT
  (SELECT count(*) FROM sc_sessions WHERE org_id = $1 AND issued_at < $2),
  coalesce((SELECT kept_old FROM sc_session_prune WHERE org_id = $1), 0),
  (SELECT count(*) FROM sc_sessions WHERE org_id = $1)`, org, cutoff).Scan(&before, &keptOld, &total); err != nil {
			return st, d.wrap("expired estimate", err)
		}
		st.ExpiredEstimate = int(max(before-keptOld, 0))
		if store.ExpiredEstimate(before, keptOld, total, o.MinExpired) {
			st.Skipped = store.PruneSkippedFewExpired
			return st, nil
		}
	}
	readStart := time.Now()
	p, err := d.planPrune(ctx, org, cutoff, &st)
	if err != nil {
		return store.SessionPruneStats{}, err
	}
	st.Timing.Read = time.Since(readStart)
	if o.DryRun {
		return st, nil
	}
	deleteStart := time.Now()
	pruned, err := d.deleteOld(ctx, org, cutoff, p, st.Before, st.Newest, &st.Timing.Batches)
	st.Timing.Delete = time.Since(deleteStart)
	if errors.Is(err, errPruneInterrupted) {
		st.Pruned, st.Interrupted = pruned, true
		// One more full pass stopped by another writer, in its own
		// statement. A first pass leaves a row with a zero count, which
		// never holds the gate shut; a finished pass sets the count back
		// to zero.
		if err := d.pool.QueryRow(ctx, `INSERT INTO sc_session_prune (org_id, kept, newest, interrupted) VALUES ($1, 0, $2, 1)
ON CONFLICT (org_id) DO UPDATE SET interrupted = sc_session_prune.interrupted + 1 RETURNING interrupted`, org, st.Newest).Scan(&st.ConsecutiveInterrupted); err != nil {
			return st, d.wrap("record interrupted session prune", err)
		}
		return st, nil
	}
	if err != nil {
		return store.SessionPruneStats{}, err
	}
	if pruned != st.Pruned {
		// No other writer changed the org (its generation held), so this
		// is a bug, not a race.
		return store.SessionPruneStats{}, d.wrap("delete sessions", fmt.Errorf("deleted %d sessions, planned %d", pruned, st.Pruned))
	}
	return st, nil
}

// prunePlan is what the reads decided: the old sessions to keep, in the
// stored key form, and the generation the reads saw.
type prunePlan struct {
	gen  int64
	kept []keptSession
}

type keptSession struct {
	tenant string
	event  []byte
	issued time.Time
}

// planPrune runs the reads of step 2 and fills st's counts.
func (d *DB) planPrune(ctx context.Context, org string, cutoff time.Time, st *store.SessionPruneStats) (prunePlan, error) {
	var p prunePlan
	tx, err := d.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		return p, d.wrap("begin session prune", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if p.gen, err = d.GenerationTx(ctx, tx, org); err != nil {
		return p, err
	}
	refs := store.NewSessionRefs()
	if err := addRefs(ctx, tx, refs, `SELECT DISTINCT `+sprintfRefs("actor")+` FROM sc_timeline_rows WHERE org_id = $1`, org); err != nil {
		return p, d.wrap("change references", err)
	}
	seeds, covered, recent, err := recentSessionRefs(ctx, tx, org, cutoff)
	if err != nil {
		return p, d.wrap("recent sessions", err)
	}
	st.KeptRecent = recent
	var old int
	if err := tx.QueryRow(ctx, `SELECT count(*) FROM sc_sessions WHERE org_id = $1 AND `+oldSession, org, cutoff).Scan(&old); err != nil {
		return p, d.wrap("old sessions", err)
	}
	st.Before = st.KeptRecent + old
	// Only the old sessions the planner could keep are read: the ones
	// reachable from the changes' and the recent sessions' references, then
	// from their own callers, and the newest one per role. The rest, nearly
	// all of them, are deleted by the server without being sent here.
	cands, err := d.pruneCandidates(ctx, tx, org, cutoff, refs, seeds)
	if err != nil {
		return p, err
	}
	keep := store.PlanSessionPrune(cands, refs, seeds, covered, st)
	for i, k := range keep {
		if k {
			p.kept = append(p.kept, keptSession{cands[i].Tenant, eventKey(cands[i].EventID), cands[i].IssuedAt})
		}
	}
	st.Pruned = old - len(p.kept)
	return p, nil
}

// recentSessionRefs reads the org's recent sessions (not old): their
// count, the role keys they cover, and what their callers point at (the
// planner's seeds). Seeds only matter where they reach an old session (the
// planner follows them to old sessions and nowhere else), so of the
// chained callers, inline text unique to each session, only the access
// keys and session ARNs that some old session carries are returned; the
// rest, nearly all of them, stay on the server. Dictionary callers, a few
// strings, are decoded whole.
func recentSessionRefs(ctx context.Context, tx Querier, org string, cutoff time.Time) (store.SessionRefs, map[[3]string]bool, int, error) {
	seeds := store.NewSessionRefs()
	covered := map[[3]string]bool{}
	// Grouped on the stored ids first, then decoded once per group.
	rows, err := tx.Query(ctx, `SELECT CASE WHEN g.caller_ref = 0 THEN NULL ELSE `+stringSQL("g.caller_ref")+` END,
  `+kindSQL("g.kind")+`, `+stringSQL("g.role")+`, `+stringSQL("g.provider")+`, g.n
FROM (SELECT caller_ref, kind, role, provider, count(*) AS n FROM sc_sessions
  WHERE org_id = $1 AND NOT (`+oldSession+`) GROUP BY 1, 2, 3, 4) g`, org, cutoff)
	if err != nil {
		return seeds, nil, 0, err
	}
	n := 0
	for rows.Next() {
		var caller *string
		var s timeline.Session
		var c int
		if err := rows.Scan(&caller, &s.Kind, &s.RoleARN, &s.Provider, &c); err != nil {
			rows.Close()
			return seeds, nil, 0, err
		}
		n += c
		if k, ok := store.SessionRoleKey(&s); ok {
			covered[k] = true
		}
		if caller != nil {
			var a timeline.Actor
			if err := json.Unmarshal([]byte(*caller), &a); err != nil {
				rows.Close()
				return seeds, nil, 0, fmt.Errorf("caller: %w", err)
			}
			seeds.AddActor(&a)
		}
	}
	if err := rows.Err(); err != nil {
		return seeds, nil, 0, err
	}
	// Chained callers. The few that carry an Identity Center sign-in are
	// decoded whole (store.SessionRefs.AddActor derives the sign-in key);
	// of the rest, the access keys and session ARNs an old session has.
	// The ARN is split as sessiondict.go stores it, so the ARN index
	// serves the lookup.
	const recentChained = `FROM sc_sessions WHERE org_id = $1 AND caller_ref = 0 AND NOT (` + oldSession + `)`
	if err := addRefs(ctx, tx, seeds, `SELECT caller::jsonb `+recentChained+` AND caller::jsonb ? 'on_behalf_of_user_id'`, org, cutoff); err != nil {
		return seeds, nil, 0, err
	}
	strs := func(q string, into map[string]bool) error {
		rs, err := tx.Query(ctx, q, org, cutoff)
		if err != nil {
			return err
		}
		defer rs.Close()
		for rs.Next() {
			var v string
			if err := rs.Scan(&v); err != nil {
				return err
			}
			into[v] = true
		}
		return rs.Err()
	}
	if err := strs(`SELECT DISTINCT r.k FROM (SELECT caller::jsonb ->> 'access_key_id' AS k `+recentChained+`) r
WHERE r.k <> '' AND EXISTS (SELECT 1 FROM sc_sessions o WHERE o.org_id = $1 AND o.access_key_id = r.k
  AND o.issued_at < $2 AND `+sessionExpirySQL("o")+` < $2)`, seeds.Keys); err != nil {
		return seeds, nil, 0, err
	}
	if err := strs(`SELECT DISTINCT r.si FROM (
  SELECT si, CASE WHEN strpos(si, '/') > 0 AND right(si, 1) <> '/'
    THEN left(si, length(si) - strpos(reverse(si), '/') + 1) ELSE '' END AS prefix
  FROM (SELECT caller::jsonb ->> 'source_identity' AS si `+recentChained+`) x WHERE si <> '') r
WHERE EXISTS (SELECT 1 FROM sc_sessions o WHERE o.org_id = $1 AND o.arn_tail <> '' AND o.arn_tail = substr(r.si, length(r.prefix) + 1)
  AND o.arn_prefix = `+arnPrefixID("$1", "r.prefix")+` AND o.issued_at < $2 AND `+sessionExpirySQL("o")+` < $2)`, seeds.ARNs); err != nil {
		return seeds, nil, 0, err
	}
	return seeds, covered, n, nil
}

// deleteOld deletes the org's old sessions that the plan does not keep,
// one issue-time slice of about pruneBatch sessions per transaction, and
// records the full pass in sc_session_prune with the last slice. It
// returns how many sessions it deleted.
func (d *DB) deleteOld(ctx context.Context, org string, cutoff time.Time, p prunePlan, before int, newest time.Time, batches *int) (int, error) {
	sort.Slice(p.kept, func(i, j int) bool { return p.kept[i].issued.Before(p.kept[j].issued) })
	pruned := 0
	gen := p.gen
	var lo *time.Time // nil: from the first old session
	for batch := 0; ; batch++ {
		// The slice ends where the pruneBatch-th old session after lo
		// starts; the last one runs to the cutoff.
		var hi *time.Time
		if err := d.pool.QueryRow(ctx, `SELECT issued_at FROM sc_sessions WHERE org_id = $1 AND `+oldSession+`
AND ($3::timestamptz IS NULL OR issued_at >= $3)
ORDER BY issued_at OFFSET `+strconv.Itoa(pruneBatch)+` LIMIT 1`, org, cutoff, lo).Scan(&hi); err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return pruned, d.wrap("old sessions", err)
		}
		if hi != nil && lo != nil && hi.Equal(*lo) {
			// More than a batch share one issue time: the slice is all of
			// them.
			hi = nil
			if err := d.pool.QueryRow(ctx, `SELECT min(issued_at) FROM sc_sessions WHERE org_id = $1 AND `+oldSession+`
AND issued_at > $3`, org, cutoff, lo).Scan(&hi); err != nil {
				return pruned, d.wrap("old sessions", err)
			}
		}
		end := cutoff
		if hi != nil {
			end = *hi
		}
		var keep []keptSession
		for _, k := range p.kept {
			if (lo == nil || !k.issued.Before(*lo)) && k.issued.Before(end) {
				keep = append(keep, k)
			}
		}
		if testHookBeforeDelete != nil {
			testHookBeforeDelete(batch)
		}
		n, err := d.deleteSlice(ctx, org, cutoff, lo, end, keep, &gen, hi == nil, before-pruned, newest, len(p.kept))
		pruned += n
		if err == nil {
			*batches++
		}
		if err != nil || hi == nil {
			return pruned, err
		}
		lo = hi
	}
}

// deleteSlice deletes, in one transaction under the org lock, the old
// sessions issued in [lo, end) (from the first when lo is nil) except the
// kept ones, after checking the generation is still *gen. With last it
// also records the full pass; count is the org's sessions before this
// slice, and keptOld the old sessions the whole pass keeps.
func (d *DB) deleteSlice(ctx context.Context, org string, cutoff time.Time, lo *time.Time, end time.Time,
	keep []keptSession, gen *int64, last bool, count int, newest time.Time, keptOld int) (int, error) {
	tx, err := d.pool.Begin(ctx)
	if err != nil {
		return 0, d.wrap("begin session prune", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1, 0))`, "sc_org:"+org); err != nil {
		return 0, d.wrap("lock org", err)
	}
	g, err := d.GenerationTx(ctx, tx, org)
	if err != nil {
		return 0, err
	}
	if g != *gen {
		return 0, errPruneInterrupted
	}
	tenants := make([]string, len(keep))
	events := make([][]byte, len(keep))
	issued := make([]time.Time, len(keep))
	for i, k := range keep {
		tenants[i], events[i], issued[i] = k.tenant, k.event, k.issued
	}
	// The kept sessions' keys, encoded as sc_sessions stores them: the
	// tenant's id (0 for none) and the event key. Still old: the cutoff
	// only moves forward, so a session old when read is old now.
	args := []any{org, cutoff, tenants, events, issued, lo, end}
	// The stored answers' check (ADR-0022 section 4), before the rows go:
	// every deleted session's key and ARN that a stored answer recorded
	// becomes a deletion record. Expected to write nothing.
	hits, err := cleanupReopensTx(ctx, tx, org, deleteSliceWhere, args...)
	if err != nil {
		return 0, d.wrap("delete sessions answers", err)
	}
	tag, err := tx.Exec(ctx, `DELETE FROM sc_sessions s WHERE `+deleteSliceWhere, args...)
	if err != nil {
		return 0, d.wrap("delete sessions", err)
	}
	n := int(tag.RowsAffected())
	written := 0
	if n > 0 && len(hits) > 0 {
		var seq int64
		if err := tx.QueryRow(ctx, `SELECT nextval('sc_ingest_seq')`).Scan(&seq); err != nil {
			return 0, d.wrap("delete sessions sequence", err)
		}
		if err := putReopensTx(ctx, tx, org, seq, hits); err != nil {
			return 0, d.wrap("delete sessions answers", err)
		}
		written = len(hits)
	}
	if n > 0 {
		// Attribution reads sessions, so a served page built before the
		// prune is rebuilt; the rules keep every session a stored change
		// reaches, so the rebuilt page is the same.
		if *gen, err = d.BumpGenerationTx(ctx, tx, org); err != nil {
			return 0, err
		}
	}
	if last {
		if _, err := tx.Exec(ctx, `INSERT INTO sc_session_prune (org_id, kept, newest, kept_old) VALUES ($1, $2, $3, $4)
ON CONFLICT (org_id) DO UPDATE SET kept = excluded.kept, newest = excluded.newest, kept_old = excluded.kept_old, interrupted = 0`,
			org, count-n, newest, keptOld); err != nil {
			return 0, d.wrap("record session prune", err)
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return 0, d.wrap("commit session prune", err)
	}
	if d.tel != nil && written > 0 {
		d.tel.AnswerReopens.Add(uint64(written))
	}
	return n, nil
}

// deleteSliceWhere is the predicate of one delete slice: the old sessions
// issued in [lo, end) except the kept ones. It is used both to read the
// sessions about to go (for their links) and to delete them, under the
// org lock.
var deleteSliceWhere = `s.org_id = $1 AND ($6::timestamptz IS NULL OR s.issued_at >= $6)
AND s.issued_at < $7 AND s.issued_at < $2 AND ` + sessionExpirySQL("s") + ` < $2
AND NOT EXISTS (SELECT 1 FROM unnest($3::text[], $4::bytea[], $5::timestamptz[]) AS k(t, e, i)
  LEFT JOIN sc_session_strings ts ON ts.org_id = $1 AND ts.value = k.t
  WHERE s.tenant = coalesce(ts.id, 0) AND s.event_key = k.e AND s.issued_at = k.i)`

// pruneCandidates reads the old sessions (expired before cutoff) that
// store.PlanSessionPrune could keep: every one reachable from refs and
// seeds by access key or session ARN, following callers until nothing new
// is found (rules 1 and 2), and the newest old session of each role
// (rule 4). The planner gives the same answer on this subset as on all old
// sessions, since every session it can keep is in it.
func (d *DB) pruneCandidates(ctx context.Context, tx Querier, org string, cutoff time.Time, refs, seeds store.SessionRefs) ([]*timeline.Session, error) {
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
		rows, err := tx.Query(ctx, sessionSelect+`WHERE org_id = $1 AND `+oldSession+`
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
  WHERE org_id = $1 AND role <> 0 AND `+oldSession+` GROUP BY 1, 2, 3) m
  ON kind_ref = m_kind AND role_ref = m_role AND provider_ref = m_provider AND issued_at = m_at
WHERE org_id = $1 AND `+oldSession+`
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
func addRefs(ctx context.Context, tx Querier, refs store.SessionRefs, query string, args ...any) error {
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
