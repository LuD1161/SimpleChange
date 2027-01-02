package store

import (
	"context"
	"time"

	"github.com/LuD1161/SimpleChange/internal/timeline"
)

// Session pruning (docs/adr/0015-prune-unused-sessions.md). A backfill
// stores a session for every STS call it reads, and nearly all of them are
// never joined to a change: services assume roles all day just to read, so
// sessions can outnumber changes by thousands to one. At the end of each
// ingest or backfill run, a stored session is kept when any of these holds:
//
//  1. a stored change refers to it: the change was signed with its access
//     key, names its Identity Center sign-in key, or names its exact
//     session ARN (the fallback join of ADR-0013 needs every session of an
//     ARN to tell one candidate from several, so all are kept);
//  2. it issued a kept session, directly or up the role chain;
//  3. it is recent: it had not expired more than the grace window before
//     the newest event the store holds, so a change still to come (a file
//     delivered late, or the next forward run) finds it;
//  4. it is the newest session of a (kind, role, provider) that no other
//     kept session names, so the roles attribution lists
//     (Store.SessionRoles, which marks CI roles) stay the same.
//
// Everything else is deleted. A session with no recorded expiry is taken
// to expire MaxSessionLifetime after it was issued, the longest STS allows.

// DefaultSessionGrace is SessionPruneOptions.Grace's default.
const DefaultSessionGrace = 24 * time.Hour

// DefaultSessionPruneGrowth is the SessionPruneOptions.Growth that ingest
// and backfill use: a full pass runs once the org has gained a quarter as
// many sessions as the last full pass left, so its cost is spread over the
// sessions added since, and the session table stays within about a quarter
// of its pruned size (docs/adr/0015-prune-unused-sessions.md, "Cost").
const DefaultSessionPruneGrowth = 0.25

// DefaultSessionPruneMinExpired is the SessionPruneOptions.MinExpired that
// ingest and backfill use. A full pass reads every stored change's
// references and every recent session whatever it ends up deleting, so a
// pass that can delete only a sliver costs nearly as much as one that
// halves the table: it should wait until about a tenth of the org's
// sessions can go (docs/adr/0015-prune-unused-sessions.md, "Few expired").
const DefaultSessionPruneMinExpired = 0.10

// Why a prune returned without reading the org's changes and sessions
// (SessionPruneStats.Skipped).
const (
	// PruneSkippedNothingExpired: no session expired more than the grace
	// before the newest event, so no session can be deleted.
	PruneSkippedNothingExpired = "nothing_expired"
	// PruneSkippedTooSoon: the org gained fewer sessions since the last
	// full pass than SessionPruneOptions.Growth asks for.
	PruneSkippedTooSoon = "too_soon"
	// PruneSkippedFewExpired: fewer of the org's sessions could be deleted
	// than SessionPruneOptions.MinExpired asks for.
	PruneSkippedFewExpired = "few_expired"
)

// SessionPruneOptions tunes PruneSessions.
type SessionPruneOptions struct {
	// Grace is how long after a session expired, measured back from the
	// newest event the store holds, it is kept without a change that uses
	// it. A change whose record arrives later than that loses the link to
	// its session and stays unattributed, its caller ARN still shown.
	Grace time.Duration
	// DryRun counts without deleting.
	DryRun bool
	// Growth, when positive, skips the full pass until the org has gained
	// at least Growth times as many sessions as the last full pass left
	// (the first pass always runs). Deleting later never deletes anything
	// the rules keep: an unused session only stays longer. Zero runs the
	// full pass every time.
	Growth float64
	// MinExpired, when positive, also skips the full pass until the
	// sessions that could be deleted are at least MinExpired of the org's
	// sessions. They are counted from the issue-time index, without
	// reading a session: the sessions issued more than the grace before
	// the newest event, less the old sessions the last full pass kept
	// (ExpiredEstimate). It counts sessions issued before the cutoff that
	// have not expired yet, which only brings the pass sooner; it can
	// undercount only by old sessions the last pass kept as their role's
	// newest (rule 4, at most one per role) that a newer one has since
	// replaced. Like Growth it only postpones deletes.
	MinExpired float64
}

// ExpiredEstimate is what SessionPruneOptions.MinExpired compares: of the
// org's total sessions, issuedBefore were issued before the grace cutoff,
// and the last full pass kept keptOld old sessions (all still stored and
// still old, as the cutoff only moves forward). It reports whether the
// difference is too small a share for a full pass.
func ExpiredEstimate(issuedBefore, keptOld, total int64, minExpired float64) (few bool) {
	if minExpired <= 0 || total <= 0 {
		return false
	}
	return float64(max(issuedBefore-keptOld, 0)) < minExpired*float64(total)
}

// SessionPruneStats counts what PruneSessions kept and deleted. Each kept
// session is counted once, under the first rule that kept it, in the order
// recent, referenced (sso for an Identity Center sign-in), chain, roles.
type SessionPruneStats struct {
	Before         int       `json:"before"`          // the org's sessions before the prune
	Pruned         int       `json:"pruned"`          // deleted (or, on a dry run, that would be)
	KeptRecent     int       `json:"kept_recent"`     // rule 3
	KeptReferenced int       `json:"kept_referenced"` // rule 1, by access key or session ARN
	KeptSSO        int       `json:"kept_sso"`        // rule 1, Identity Center sign-ins
	KeptChain      int       `json:"kept_chain"`      // rule 2
	KeptRoles      int       `json:"kept_roles"`      // rule 4
	Newest         time.Time `json:"newest"`          // the newest event time the grace is measured from
	// ExpiredEstimate is, when MinExpired was checked, the count it
	// compared: sessions issued before the cutoff less the old ones the
	// last full pass kept.
	ExpiredEstimate int `json:"expired_estimate,omitempty"`
	// Skipped is set (PruneSkippedNothingExpired, PruneSkippedTooSoon,
	// PruneSkippedFewExpired) when
	// the prune returned before its full pass; the counts are then zero.
	Skipped string `json:"skipped,omitempty"`
	// Interrupted is set when another writer changed the org's data while
	// the prune deleted; Pruned then counts what was deleted before it
	// stopped, and the next prune plans again.
	Interrupted bool `json:"interrupted,omitempty"`
	// ConsecutiveInterrupted is, when Interrupted, how many full passes in
	// a row (this one included) another writer has stopped; a SQL store
	// keeps the count, and a finished pass sets it back to zero.
	ConsecutiveInterrupted int `json:"consecutive_interrupted,omitempty"`
	// Timing is where a SQL store's full pass spent its time; zero for the
	// in-memory store and for a skipped prune.
	Timing PruneTiming `json:"timing"`
}

// PruneTiming splits a full pass: the reads that plan it, outside any
// write transaction, and the delete transactions.
type PruneTiming struct {
	Read   time.Duration `json:"read"`
	Delete time.Duration `json:"delete"`
	// Path is how a SQLite full pass removed sessions: "delete" for the
	// batched delete transactions, or "swap" when it copied the kept
	// sessions into a new table and swapped it in instead. Empty when
	// skipped, a dry run, or another store.
	Path string `json:"path,omitempty"`
	// PathRetained is the number of rows left in the sessions table that
	// the SQLite store chose Path on: every org's when it counted the
	// table, or the org's own kept sessions when those alone ruled the
	// swap out. Compared with the sessions removed (the stats' Pruned).
	PathRetained int `json:"path_retained,omitempty"`
	Batches      int `json:"batches"` // delete transactions committed (1 for a swap)
	// The reads, split: the stored changes' references, the recent
	// sessions, and the old sessions the planner could keep (Candidates
	// of them). Their sum is about Read.
	ReadChanges    time.Duration `json:"read_changes"`
	ReadRecent     time.Duration `json:"read_recent"`
	ReadCandidates time.Duration `json:"read_candidates"`
	Candidates     int           `json:"candidates"`
}

// Kept is the number of sessions left.
func (s SessionPruneStats) Kept() int { return s.Before - s.Pruned }

// SessionPruner is implemented by the stores that can prune unused
// sessions (Memory and the Postgres store). It is not part of Store, so a
// read-only wrapper need not implement it.
type SessionPruner interface {
	PruneSessions(ctx context.Context, org string, o SessionPruneOptions) (SessionPruneStats, error)
}

// SessionRefs is what stored changes, and kept sessions' callers, point at:
// access keys (and Identity Center sign-in keys, stored as access keys) and
// session ARNs.
type SessionRefs struct {
	Keys map[string]bool
	ARNs map[string]bool
}

// NewSessionRefs returns empty refs.
func NewSessionRefs() SessionRefs {
	return SessionRefs{Keys: map[string]bool{}, ARNs: map[string]bool{}}
}

// AddActor adds what attribution may look up for a call by a: the key that
// signed it, its Identity Center sign-in key, and its source identity,
// which for a role session is the session ARN the fallback join uses.
func (r SessionRefs) AddActor(a *timeline.Actor) {
	if a.AccessKeyID != "" {
		r.Keys[a.AccessKeyID] = true
	}
	if k := timeline.SSOSignInKeyOf(a); k != "" {
		r.Keys[k] = true
	}
	if a.SourceIdentity != "" {
		r.ARNs[a.SourceIdentity] = true
	}
}

// SessionExpiry is when a session's credentials stop working: its recorded
// expiry, else MaxSessionLifetime after it was issued.
func SessionExpiry(s *timeline.Session) time.Time {
	if !s.Expires.IsZero() {
		return s.Expires
	}
	return s.IssuedAt.Add(MaxSessionLifetime)
}

// SessionRecent reports whether s is kept by rule 3 for the newest event
// time and grace: it did not both start and expire more than the grace
// before the newest event. Credentials cannot expire before they were
// issued, so this is the expiry test alone; also asking for the issue time
// lets the stores find the sessions that are not recent through their
// issue-time index.
func SessionRecent(s *timeline.Session, newest time.Time, grace time.Duration) bool {
	cutoff := newest.Add(-grace)
	return !s.IssuedAt.Before(cutoff) || !SessionExpiry(s).Before(cutoff)
}

// SessionRoleKey names the (kind, role, provider) a session counts toward
// in SessionRoles; ok is false for a session that names no role.
func SessionRoleKey(s *timeline.Session) (k [3]string, ok bool) {
	return [3]string{s.Kind, s.RoleARN, s.Provider}, s.RoleARN != ""
}

// PlanSessionPrune decides which of the candidate sessions (the ones not
// recent) to keep. refs holds what stored changes point at; seeds what the
// callers of the sessions kept anyway (the recent ones) point at, whose
// sessions are kept as chain; covered the role keys of those kept sessions.
// It returns, per candidate, whether it is kept, and adds the counts to st
// (all but KeptRecent, Before and Newest, which the caller knows).
func PlanSessionPrune(cands []*timeline.Session, refs, seeds SessionRefs, covered map[[3]string]bool, st *SessionPruneStats) []bool {
	keep := make([]bool, len(cands))
	byKey := map[string][]int{}
	byARN := map[string][]int{}
	for i := range cands {
		byKey[cands[i].AccessKeyID] = append(byKey[cands[i].AccessKeyID], i)
		if cands[i].SessionARN != "" {
			byARN[cands[i].SessionARN] = append(byARN[cands[i].SessionARN], i)
		}
	}
	var queue []int
	mark := func(i int, count *int) {
		if !keep[i] {
			keep[i] = true
			*count++
			queue = append(queue, i)
		}
	}
	// Rule 1.
	for i := range cands {
		c := cands[i]
		if refs.Keys[c.AccessKeyID] || (c.SessionARN != "" && refs.ARNs[c.SessionARN]) {
			if c.Kind == timeline.SessionSSOFederate || c.Kind == timeline.SessionSSORoleCredentials {
				mark(i, &st.KeptSSO)
			} else {
				mark(i, &st.KeptReferenced)
			}
		}
	}
	// Rule 2: the callers of the sessions kept anyway, then of every
	// session kept here, until nothing new is kept.
	follow := func(r SessionRefs) {
		for k := range r.Keys {
			for _, i := range byKey[k] {
				mark(i, &st.KeptChain)
			}
		}
		for a := range r.ARNs {
			for _, i := range byARN[a] {
				mark(i, &st.KeptChain)
			}
		}
	}
	follow(seeds)
	for len(queue) > 0 {
		i := queue[0]
		queue = queue[1:]
		r := NewSessionRefs()
		r.AddActor(&cands[i].Caller)
		follow(r)
	}
	// Rule 4.
	have := map[[3]string]bool{}
	for k := range covered {
		have[k] = true
	}
	for i := range cands {
		if k, ok := SessionRoleKey(cands[i]); ok && keep[i] {
			have[k] = true
		}
	}
	newest := map[[3]string]int{}
	for i := range cands {
		k, ok := SessionRoleKey(cands[i])
		if !ok || have[k] {
			continue
		}
		if j, seen := newest[k]; !seen || compareSessions(*cands[j], *cands[i]) < 0 {
			newest[k] = i
		}
	}
	for _, i := range newest {
		keep[i] = true
		st.KeptRoles++
	}
	for i := range keep {
		if !keep[i] {
			st.Pruned++
		}
	}
	return keep
}

// PruneSessions implements SessionPruner.
func (m *Memory) PruneSessions(_ context.Context, org string, o SessionPruneOptions) (SessionPruneStats, error) {
	if o.Grace <= 0 {
		o.Grace = DefaultSessionGrace
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	t := m.sessions[org]
	var st SessionPruneStats
	if t == nil {
		return st, nil
	}
	for _, r := range m.rows {
		if r.OrgID == org && r.OccurredAt.After(st.Newest) {
			st.Newest = r.OccurredAt
		}
	}
	for _, s := range t.byEvent {
		if s.IssuedAt.After(st.Newest) {
			st.Newest = s.IssuedAt
		}
	}
	// The same early returns as the SQL stores: nothing old enough to
	// delete, or too few sessions added since the last full pass.
	anyOld := false
	for _, s := range t.byEvent {
		// Not recent: what the SQL stores' early check finds by issue time.
		if !SessionRecent(s, st.Newest, o.Grace) {
			anyOld = true
			break
		}
	}
	if !anyOld {
		st.Skipped = PruneSkippedNothingExpired
		return st, nil
	}
	if o.Growth > 0 && t.pruned && float64(len(t.byEvent)-t.keptAtPrune) < o.Growth*float64(t.keptAtPrune) {
		st.Skipped = PruneSkippedTooSoon
		return st, nil
	}
	if o.MinExpired > 0 {
		cutoff := st.Newest.Add(-o.Grace)
		var before int64
		for _, s := range t.byEvent {
			if s.IssuedAt.Before(cutoff) {
				before++
			}
		}
		keptOld := int64(0)
		if t.pruned {
			keptOld = int64(t.oldKeptAtPrune)
		}
		st.ExpiredEstimate = int(max(before-keptOld, 0))
		if ExpiredEstimate(before, keptOld, int64(len(t.byEvent)), o.MinExpired) {
			st.Skipped = PruneSkippedFewExpired
			return st, nil
		}
	}
	st.Before = len(t.byEvent)
	refs := NewSessionRefs()
	for _, r := range m.rows {
		if r.OrgID == org {
			refs.AddActor(&r.Actor)
		}
	}
	seeds := NewSessionRefs()
	covered := map[[3]string]bool{}
	var cands []*timeline.Session
	for _, s := range t.sortedLocked() {
		if SessionRecent(s, st.Newest, o.Grace) {
			st.KeptRecent++
			seeds.AddActor(&s.Caller)
			if k, ok := SessionRoleKey(s); ok {
				covered[k] = true
			}
			continue
		}
		cands = append(cands, s)
	}
	keep := PlanSessionPrune(cands, refs, seeds, covered, &st)
	if o.DryRun {
		return st, nil
	}
	for i, k := range keep {
		if !k {
			s := cands[i]
			t.unindex(s)
			delete(t.byEvent, sessionKey{s.Tenant, s.EventID})
		}
	}
	t.pruned, t.keptAtPrune = true, len(t.byEvent)
	t.oldKeptAtPrune = len(cands) - st.Pruned
	return st, nil
}
