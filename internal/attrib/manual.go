package attrib

import (
	"cmp"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	"github.com/LuD1161/SimpleChange/internal/entitykey"
	"github.com/LuD1161/SimpleChange/internal/store"
	"github.com/LuD1161/SimpleChange/internal/timeline"
)

// RuleManual is the rule of a result a manual row decided (ADR-0022
// section 5): a person stated who the principal was, over a time range.
const RuleManual = "manual"

// Principal kinds a manual row can name, most specific first: the order
// decides which row wins when several match one change.
const (
	PrincipalAccessKey  = "access_key"
	PrincipalSessionARN = "session_arn"
	PrincipalIAMUser    = "iam_user"
	PrincipalRole       = "role"
	PrincipalAccount    = "account"
)

var principalRank = map[string]int{PrincipalAccessKey: 0, PrincipalSessionARN: 1, PrincipalIAMUser: 2, PrincipalRole: 3, PrincipalAccount: 4}

var (
	accessKeyRE = regexp.MustCompile(`^(AKIA|ASIA)[A-Z0-9]{12,124}$`)
	accountRE   = regexp.MustCompile(`^[0-9]{12}$`)
)

// ClassifyPrincipal says what kind of principal p is and returns it in the
// form rows are matched in: an access key ID or account ID as given, an IAM
// user ARN without its path (as the timeline keys users), a role ARN or a
// session ARN as given. It fails for anything else.
func ClassifyPrincipal(p string) (kind, norm string, err error) {
	p = strings.TrimSpace(p)
	switch {
	case accessKeyRE.MatchString(p):
		return PrincipalAccessKey, p, nil
	case accountRE.MatchString(p):
		return PrincipalAccount, p, nil
	case strings.HasPrefix(p, "arn:") && strings.Contains(p, ":sts::") && strings.Contains(p, ":assumed-role/"):
		return PrincipalSessionARN, p, nil
	case strings.HasPrefix(p, "arn:") && strings.Contains(p, ":iam::") && strings.Contains(p, ":user/"):
		n, _, _ := entitykey.SplitIAMPath(p)
		return PrincipalIAMUser, n, nil
	case strings.HasPrefix(p, "arn:") && strings.Contains(p, ":iam::") && strings.Contains(p, ":role/"):
		return PrincipalRole, p, nil
	}
	return "", "", fmt.Errorf("principal %q is not an access key ID, account ID, IAM user ARN, role ARN or session ARN", p)
}

// ParseManualActor reads a --actor value, kind:id: person, repo, or
// automation (service is accepted for automation).
func ParseManualActor(s string) (ActorKind, string, error) {
	k, id, ok := strings.Cut(s, ":")
	if !ok || id == "" {
		return "", "", fmt.Errorf("actor %q: want kind:id, such as person:carol@example.com", s)
	}
	switch k {
	case string(KindPerson):
		return KindPerson, id, nil
	case string(KindRepo):
		return KindRepo, id, nil
	case string(KindAutomation), "service":
		return KindAutomation, id, nil
	}
	return "", "", fmt.Errorf("actor %q: kind %q is not person, repo or automation", s, k)
}

// ManualTelemetry counts manual row matches by principal kind.
type ManualTelemetry struct {
	Matches [5]atomic.Uint64 // by principalRank
}

// Snapshot is the counters by principal kind; nil for a nil receiver.
func (t *ManualTelemetry) Snapshot() map[string]uint64 {
	if t == nil {
		return nil
	}
	out := map[string]uint64{}
	for k, i := range principalRank {
		out[k] = t.Matches[i].Load()
	}
	return out
}

// ManualRows are the manual rows in force for one run, read once (they are
// few). A nil *ManualRows matches nothing.
type ManualRows struct {
	rows []store.ManualActor
	tel  *ManualTelemetry
}

// NewManualRows keeps the rows not revoked, ordered so the first match is
// the winner: the most specific principal kind, then the newest set at,
// then the higher id.
func NewManualRows(rows []store.ManualActor, tel *ManualTelemetry) *ManualRows {
	m := &ManualRows{tel: tel}
	for _, r := range rows {
		if r.RevokedBy != "" {
			continue
		}
		if _, ok := principalRank[r.PrincipalKind]; !ok {
			continue
		}
		m.rows = append(m.rows, r)
	}
	slices.SortStableFunc(m.rows, func(a, b store.ManualActor) int {
		return cmp.Or(cmp.Compare(principalRank[a.PrincipalKind], principalRank[b.PrincipalKind]),
			b.SetAt.Compare(a.SetAt), cmp.Compare(b.ID, a.ID))
	})
	return m
}

// Len is the number of rows in force.
func (m *ManualRows) Len() int {
	if m == nil {
		return 0
	}
	return len(m.rows)
}

// Match returns the winning row for a change: the principals in its own
// record (access key, session ARN, IAM user, issuing role, account) and the
// IAM users a role chain behind it started at (originUsers, name-only ARNs
// from the answer's links), at its time (From inclusive, To exclusive, a
// zero bound open).
func (m *ManualRows) Match(a *timeline.Actor, at time.Time, originUsers []string) (store.ManualActor, bool) {
	if m == nil || len(m.rows) == 0 {
		return store.ManualActor{}, false
	}
	p := recordPrincipals(a, originUsers)
	for _, r := range m.rows {
		if (!r.From.IsZero() && at.Before(r.From)) || (!r.To.IsZero() && !at.Before(r.To)) {
			continue
		}
		if p.matches(r) {
			if m.tel != nil {
				m.tel.Matches[principalRank[r.PrincipalKind]].Add(1)
			}
			return r, true
		}
	}
	return store.ManualActor{}, false
}

type principals struct {
	key, sessionARN string
	users           []string
	role, account   string
}

func recordPrincipals(a *timeline.Actor, originUsers []string) principals {
	p := principals{key: a.AccessKeyID, role: a.IssuerARN}
	id := a.SourceIdentity
	switch {
	case strings.Contains(id, ":sts::") && strings.Contains(id, ":assumed-role/"):
		p.sessionARN = id
	case strings.Contains(id, ":iam::") && strings.Contains(id, ":user/"):
		n, _, _ := entitykey.SplitIAMPath(id)
		p.users = append(p.users, n)
	}
	for _, u := range originUsers {
		n, _, _ := entitykey.SplitIAMPath(u)
		p.users = append(p.users, n)
	}
	if parts := strings.SplitN(id, ":", 6); len(parts) == 6 && parts[0] == "arn" && accountRE.MatchString(parts[4]) {
		p.account = parts[4]
	} else if accountRE.MatchString(id) {
		p.account = id
	}
	return p
}

func (p *principals) matches(r store.ManualActor) bool {
	switch r.PrincipalKind {
	case PrincipalAccessKey:
		return p.key != "" && p.key == r.Principal
	case PrincipalSessionARN:
		return p.sessionARN != "" && p.sessionARN == r.Principal
	case PrincipalIAMUser:
		return slices.Contains(p.users, r.Principal)
	case PrincipalRole:
		return p.role != "" && sameRole(r.Principal, p.role)
	case PrincipalAccount:
		return p.account != "" && p.account == r.Principal
	}
	return false
}

// applyManual puts a manual row over an actor part (the stored answer, or
// the engine's): the actor comes from the row, the rule becomes manual and
// the confidence high, the unattributed reason and the role walk are
// cleared, and the evidence starts with who set the row. It returns the
// sentence that keeps what the records alone said, to append after the
// flags' sentences (ADR-0022 section 5, evidence order).
func applyManual(r Result, row store.ManualActor) (Result, string) {
	recordsSaid := fmt.Sprintf("the records alone said: actor %s %s, rule %s, confidence %s", r.ActorKind, r.Actor(), r.Rule, r.Confidence)
	if r.Unattributed != "" {
		recordsSaid += ", unattributed (" + r.Unattributed + ")"
	}
	if len(r.Evidence) > 0 {
		recordsSaid += ": " + strings.Join(r.Evidence, "; ")
	}
	out := Result{
		ActorKind: ActorKind(row.ActorKind), ActorID: row.ActorID, Confidence: High, Rule: RuleManual,
		InvokedBy: r.InvokedBy, ActorIsPlatform: false,
	}
	line := fmt.Sprintf("manual row %d set by %s at %s: %s was %s %s", row.ID, row.SetBy, row.SetAt.UTC().Format(time.RFC3339), row.Principal, row.ActorKind, row.ActorID)
	switch {
	case !row.From.IsZero() && !row.To.IsZero():
		line += fmt.Sprintf(" from %s to %s", row.From.UTC().Format(time.RFC3339), row.To.UTC().Format(time.RFC3339))
	case !row.From.IsZero():
		line += " from " + row.From.UTC().Format(time.RFC3339)
	case !row.To.IsZero():
		line += " until " + row.To.UTC().Format(time.RFC3339)
	}
	if row.Reason != "" {
		line += " (" + row.Reason + ")"
	}
	out.Evidence = []string{line}
	return out, recordsSaid
}

// AttributeManual attributes one input like Attribute, then puts the
// winning manual row, if any, over the engine's actor part before the flags
// are worked out, so path, ClickOps and planned in code follow the manual
// actor exactly as they would an engine actor (a manual repo counts as CI;
// a manual person over a CI role's call does not). originUsers are the IAM
// users a role chain behind the change started at, when known.
func (e *Engine) AttributeManual(in Input, m *ManualRows, originUsers []string) Result {
	r, si := e.actorPart(&in)
	return e.finishManual(r, &in, si, m, originUsers)
}

// finishManual is finish with the manual rows applied first: the step the
// stored-answer read runs on a decoded actor part.
func (e *Engine) finishManual(r Result, in *Input, si signIn, m *ManualRows, originUsers []string) Result {
	row, ok := m.Match(&in.Actor, in.OccurredAt, originUsers)
	if !ok {
		return e.finish(r, in, si)
	}
	r, said := applyManual(r, row)
	r = e.finish(r, in, si)
	r.Evidence = append(r.Evidence, said)
	return r
}
