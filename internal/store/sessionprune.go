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

// SessionPruneOptions tunes PruneSessions.
type SessionPruneOptions struct {
	// Grace is how long after a session expired, measured back from the
	// newest event the store holds, it is kept without a change that uses
	// it. A change whose record arrives later than that loses the link to
	// its session and stays unattributed, its caller ARN still shown.
	Grace time.Duration
	// DryRun counts without deleting.
	DryRun bool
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
// time and grace.
func SessionRecent(s *timeline.Session, newest time.Time, grace time.Duration) bool {
	return !SessionExpiry(s).Before(newest.Add(-grace))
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
	st.Before = len(t.byEvent)
	refs := NewSessionRefs()
	for _, r := range m.rows {
		if r.OrgID != org {
			continue
		}
		refs.AddActor(&r.Actor)
		if r.OccurredAt.After(st.Newest) {
			st.Newest = r.OccurredAt
		}
	}
	for _, s := range t.byEvent {
		if s.IssuedAt.After(st.Newest) {
			st.Newest = s.IssuedAt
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
	return st, nil
}
