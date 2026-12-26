package unexplained

import (
	"cmp"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/LuD1161/SimpleChange/internal/entitykey"
	"github.com/LuD1161/SimpleChange/internal/identity"
	"github.com/LuD1161/SimpleChange/internal/rules"
	"github.com/LuD1161/SimpleChange/internal/store"
	"github.com/LuD1161/SimpleChange/internal/timeline"
)

// Change is one successful change with its attribution and the plain-language
// text the page shows. Failed calls are not changes and never appear.
type Change struct {
	ID      string `json:"id"` // the source event id: GET /sec/change/events/{id}
	Subject string `json:"subject"`
	// ResourceARN is the changed resource's ARN, the source of truth for
	// what changed: the subject with its IAM path when the record gave one.
	// Empty when the resource has no AWS ARN (an access key, or a call with
	// no rule that names no resource).
	ResourceARN  string      `json:"resource_arn,omitempty"`
	EntityKey    string      `json:"entity_key"`
	EntityType   string      `json:"entity_type"`
	Account      string      `json:"account"`
	Region       string      `json:"region,omitempty"`
	OccurredAt   time.Time   `json:"occurred_at"`
	Action       string      `json:"action"`
	SourceAction string      `json:"source_action"`
	Paths        []string    `json:"paths,omitempty"`
	Actor        Actor       `json:"actor"`
	Attribution  Attribution `json:"attribution"`
	// Path is the attribution's path, or one derived from the row when the
	// attributor leaves it empty.
	Path    string   `json:"path"`
	Reasons []Reason `json:"reasons"`
	Text    Text     `json:"text"`
}

// Actor is the identity the record names, as the source states it.
type Actor struct {
	SourceIdentity   string `json:"source_identity"`
	Type             string `json:"type,omitempty"`
	AssertedIdentity string `json:"asserted_identity,omitempty"`
	IssuerARN        string `json:"issuer_arn,omitempty"`
	// InvokedBy is the AWS service that sent the call (userIdentity.invokedBy);
	// AccountID the account of an AWSAccount identity, which has no ARN.
	InvokedBy string `json:"invoked_by,omitempty"`
	AccountID string `json:"account_id,omitempty"`
	// CallerARN is the caller's ARN exactly as the record gives it: for a
	// role session, the session ARN. RoleARN is the role a session came
	// from; RolePathUnknown says its IAM path was not in the record, so
	// the ARN is name-only. Identity is the key every change by the same
	// principal shares (package identity), and IdentityKind what kind of
	// principal it is. These are read from the record, never from
	// attribution.
	CallerARN       string `json:"caller_arn,omitempty"`
	RoleARN         string `json:"role_arn,omitempty"`
	RolePathUnknown bool   `json:"role_path_unknown,omitempty"`
	Identity        string `json:"identity,omitempty"`
	IdentityKind    string `json:"identity_kind"`
}

// Index holds one org's changes, newest first. It is built from a store
// snapshot and is read-only afterwards, so it is safe for concurrent use.
type Index struct {
	Org string
	// MinConfidence is the lowest confidence that counts as explained.
	MinConfidence string
	changes       []Change // every successful change, newest first
	byEvent       map[string][]int
	byIdentity    map[string][]int // Actor.Identity and Actor.CallerARN to changes, newest first
	byEntity      map[string][]int // entity key to changes, newest first
	unexplained   int
	noRule        int
	noRuleUnexpl  int
	unredacted    int
}

// Build reads every row of org from st and attributes the successful ones.
func Build(ctx context.Context, st store.Timeline, rs *rules.Set, org string, at Attributor, minConfidence string) (*Index, error) {
	if !ValidConfidence(minConfidence) || minConfidence == ConfidenceNone {
		return nil, fmt.Errorf("unexplained: min confidence must be low, medium or high, not %q", minConfidence)
	}
	ix := &Index{Org: org, MinConfidence: minConfidence, byEvent: map[string][]int{},
		byIdentity: map[string][]int{}, byEntity: map[string][]int{}}
	in := interner{}
	// One walk over the store in event order: a page of rows at a time,
	// not one query per subject.
	err := st.EventRows(ctx, org, func(rows []timeline.Row) error {
		for i := range rows {
			r := &rows[i]
			if !r.Succeeded() {
				continue
			}
			a, err := at.Attribute(ctx, r)
			if err != nil {
				return fmt.Errorf("attributing %s: %w", r.SourceEventID, err)
			}
			c := newChange(r, &a, minConfidence, rs)
			in.change(&c)
			ix.changes = append(ix.changes, c)
			if r.Unredacted {
				ix.unredacted++
			}
		}
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("unexplained: %w", err)
	}
	slices.SortFunc(ix.changes, func(a, b Change) int {
		return cmp.Or(b.OccurredAt.Compare(a.OccurredAt), cmp.Compare(a.ID, b.ID), cmp.Compare(a.Subject, b.Subject))
	})
	for i := range ix.changes {
		c := &ix.changes[i]
		ix.byEvent[c.ID] = append(ix.byEvent[c.ID], i)
		ix.byEntity[c.EntityKey] = append(ix.byEntity[c.EntityKey], i)
		if k := c.Actor.Identity; k != "" {
			ix.byIdentity[k] = append(ix.byIdentity[k], i)
		}
		if k := c.Actor.CallerARN; k != "" && k != c.Actor.Identity {
			ix.byIdentity[k] = append(ix.byIdentity[k], i)
		}
		unexpl := len(ix.changes[i].Reasons) > 0
		if unexpl {
			ix.unexplained++
		}
		if ix.changes[i].EntityType == rules.NoRuleEntityType {
			ix.noRule++
			if unexpl {
				ix.noRuleUnexpl++
			}
		}
	}
	return ix, nil
}

func newChange(r *timeline.Row, a *Attribution, minConfidence string, rs *rules.Set) Change {
	id := identity.Of(&r.Actor, partitionOf(r), r.SourceTenant)
	c := Change{
		ID: r.SourceEventID, Subject: r.Subject, ResourceARN: resourceARN(r), EntityKey: r.EntityKey, EntityType: r.EntityType,
		Account: r.SourceTenant, Region: r.SourceRegion, OccurredAt: r.OccurredAt.UTC(),
		Action: r.Action, SourceAction: r.SourceAction,
		Actor: Actor{SourceIdentity: r.Actor.SourceIdentity, Type: r.Actor.Type,
			AssertedIdentity: r.Actor.AssertedIdentity, IssuerARN: r.Actor.IssuerARN,
			InvokedBy: r.Actor.InvokedBy, AccountID: r.Actor.AccountID,
			CallerARN: id.CallerARN, RoleARN: id.RoleARN, RolePathUnknown: id.RoleARN != "" && !id.RolePathKnown,
			Identity: id.Key, IdentityKind: id.Kind},
		Attribution: *a,
	}
	if c.Attribution.Evidence == nil {
		c.Attribution.Evidence = []string{}
	}
	for _, ch := range r.Changed {
		if ch.Path != timeline.AnyPath {
			c.Paths = append(c.Paths, ch.Path)
		}
	}
	c.Path = a.Path
	switch {
	case c.Path != "":
	case a.ClickOps:
		c.Path = PathConsole
	case a.ActorKind == ActorRepo:
		c.Path = PathCI
	case a.ActorKind == ActorAutomation:
		c.Path = PathAWSService
	default:
		c.Path = PathAPI
	}
	c.Reasons = ReasonsOf(a, minConfidence)
	if c.Reasons == nil {
		c.Reasons = []Reason{}
	}
	c.Text = Describe(&c, rs)
	return c
}

// partitionOf is the partition of the call: the caller's ARN's, else the
// subject's; "" (the default partition) when neither is an ARN.
func partitionOf(r *timeline.Row) string {
	if p := identity.PartitionOf(r.Actor.SourceIdentity); p != "" {
		return p
	}
	return identity.PartitionOf(r.Subject)
}

// resourceARN is the row's subject as an ARN, with the IAM path the record
// gave, or "" when the subject is not an AWS resource ARN: an access key id,
// or the account-scoped subject of a no-rule call that names no resource
// (arn:...:simplechange:..., not an AWS service).
func resourceARN(r *timeline.Row) string {
	p := strings.SplitN(r.Subject, ":", 6)
	if len(p) != 6 || p[0] != "arn" || p[2] == rules.NoRuleNamespace {
		return ""
	}
	return entitykey.WithIAMPath(r.Subject, r.SubjectPath)
}

// Counts are the headline numbers of an org.
type Counts struct {
	Changes     int `json:"changes"`
	Unexplained int `json:"unexplained"`
	// UnexplainedShare is unexplained / changes, or null with no changes.
	UnexplainedShare *float64 `json:"unexplained_share"`
	// NoRule is how many of Changes are writes kept without a detailed
	// rule (entity type no_rule, ADR-0011): the time, caller and call are
	// known, what changed is not. NoRuleUnexplained is how many of those
	// are also unexplained.
	NoRule            int `json:"no_rule"`
	NoRuleUnexplained int `json:"no_rule_unexplained"`
	// Unredacted is how many of Changes were stored with redaction off
	// (ingest --no-redact): their values, and their raw records, are as
	// logged, secrets included. Absent when none were.
	Unredacted int `json:"unredacted,omitempty"`
}

// Counts returns the org's totals, unfiltered.
func (ix *Index) Counts() Counts {
	c := Counts{Changes: len(ix.changes), Unexplained: ix.unexplained, NoRule: ix.noRule, NoRuleUnexplained: ix.noRuleUnexpl,
		Unredacted: ix.unredacted}
	if c.Changes > 0 {
		s := float64(c.Unexplained) / float64(c.Changes)
		c.UnexplainedShare = &s
	}
	return c
}

// Event returns every change of one source event, or nil when the org has
// none: another org's event id is not found, exactly like a made-up one.
func (ix *Index) Event(id string) []Change {
	idx := ix.byEvent[id]
	out := make([]Change, 0, len(idx))
	for _, i := range idx {
		out = append(out, ix.changes[i])
	}
	return out
}

// Query selects unexplained changes.
type Query struct {
	From, To time.Time // occurred_at in [From, To); zero means open
	Account  string    // source tenant (AWS account id)
	Resource string    // subject, exactly as the source names it
	// Reasons keeps changes with any of these reasons; empty means any.
	Reasons []Reason
	// ManagedInCode keeps changes whose resource has this status (yes, no,
	// unknown); empty means any. "no" is the "not in code" filter.
	ManagedInCode string
	// Limit is the number of groups per page; PerGroup caps the changes
	// listed in each group (Group.Count still counts them all).
	Limit, PerGroup int
	Cursor          string
}

// Query limits.
const (
	DefaultLimit    = 50
	MaxLimit        = 200
	DefaultPerGroup = 20
	MaxPerGroup     = 500
)

// Group is one resource and its unexplained changes, newest first.
type Group struct {
	EntityKey  string    `json:"entity_key"`
	Subject    string    `json:"subject"`
	EntityType string    `json:"entity_type"`
	Title      string    `json:"title"`
	Account    string    `json:"account"`
	Region     string    `json:"region,omitempty"`
	Newest     time.Time `json:"newest_at"`
	Count      int       `json:"count"`
	Changes    []Change  `json:"changes"`
	Truncated  bool      `json:"truncated"`
}

// Page is one page of groups, newest group first.
type Page struct {
	Groups []Group `json:"groups"`
	// Matched counts every change the filters keep, over all pages.
	Matched    int    `json:"matched"`
	NextCursor string `json:"next_cursor,omitempty"`
}

// ErrBadCursor is returned for a cursor this server did not write.
var ErrBadCursor = errors.New("unexplained: bad cursor")

type cursor struct {
	Newest    int64  `json:"n"`
	EntityKey string `json:"k"`
}

func encodeCursor(g *Group) string {
	b, _ := json.Marshal(cursor{Newest: g.Newest.UnixNano(), EntityKey: g.EntityKey})
	return base64.RawURLEncoding.EncodeToString(b)
}

func decodeCursor(s string) (cursor, error) {
	var c cursor
	b, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil || json.Unmarshal(b, &c) != nil || c.EntityKey == "" {
		return c, ErrBadCursor
	}
	return c, nil
}

func (q *Query) keeps(c *Change) bool {
	if len(c.Reasons) == 0 {
		return false
	}
	switch {
	case !q.From.IsZero() && c.OccurredAt.Before(q.From),
		!q.To.IsZero() && !c.OccurredAt.Before(q.To),
		q.Account != "" && c.Account != q.Account,
		q.Resource != "" && c.Subject != q.Resource,
		q.ManagedInCode != "" && c.Attribution.ManagedInCode != q.ManagedInCode:
		return false
	}
	if len(q.Reasons) == 0 {
		return true
	}
	for _, r := range c.Reasons {
		if slices.Contains(q.Reasons, r) {
			return true
		}
	}
	return false
}

// Query returns one page of groups. Groups are ordered by their newest
// matching change, newest first, then by entity key; the cursor is the last
// group of the previous page, so a page never repeats a group even while a
// backfill adds older rows.
func (ix *Index) Query(q Query) (Page, error) {
	limit := clamp(q.Limit, DefaultLimit, MaxLimit)
	per := clamp(q.PerGroup, DefaultPerGroup, MaxPerGroup)
	var after *cursor
	if q.Cursor != "" {
		c, err := decodeCursor(q.Cursor)
		if err != nil {
			return Page{}, err
		}
		after = &c
	}
	var groups []*Group
	byKey := map[string]*Group{}
	page := Page{Groups: []Group{}}
	for i := range ix.changes {
		c := &ix.changes[i]
		if !q.keeps(c) {
			continue
		}
		page.Matched++
		g := byKey[c.EntityKey]
		if g == nil {
			// Changes are newest first, so the first change seen is the
			// group's newest.
			g = &Group{EntityKey: c.EntityKey, Subject: c.Subject, EntityType: c.EntityType, Title: c.Text.Resource,
				Account: c.Account, Region: c.Region, Newest: c.OccurredAt, Changes: []Change{}}
			byKey[c.EntityKey] = g
			groups = append(groups, g)
		}
		g.Count++
		if len(g.Changes) < per {
			g.Changes = append(g.Changes, *c)
		} else {
			g.Truncated = true
		}
	}
	slices.SortStableFunc(groups, func(a, b *Group) int {
		return cmp.Or(b.Newest.Compare(a.Newest), cmp.Compare(a.EntityKey, b.EntityKey))
	})
	start := 0
	if after != nil {
		start = len(groups)
		for i, g := range groups {
			n := g.Newest.UnixNano()
			if n < after.Newest || (n == after.Newest && g.EntityKey > after.EntityKey) {
				start = i
				break
			}
		}
	}
	end := min(start+limit, len(groups))
	for _, g := range groups[start:end] {
		page.Groups = append(page.Groups, *g)
	}
	if end < len(groups) {
		page.NextCursor = encodeCursor(groups[end-1])
	}
	return page, nil
}

func clamp(v, def, maxV int) int {
	if v <= 0 {
		return def
	}
	return min(v, maxV)
}

// ChangeQuery selects changes, explained or not, by who made them or what
// they changed: the activity of one identity, or the timeline of one
// resource.
type ChangeQuery struct {
	// Identity is an identity key (Actor.Identity), a caller ARN as the
	// record gives it, or any ARN of the principal: a role or user ARN with
	// or without its path, or a role session ARN, which then selects that
	// one session.
	Identity string
	// Resource is a resource ARN (with or without its IAM path), a subject
	// exactly as the source names it, or an entity key.
	Resource string
	Account  string    // source tenant (AWS account id)
	From, To time.Time // occurred_at in [From, To); zero means open
	Limit    int
	Cursor   string
}

// ChangeQuery limits.
const (
	DefaultChangeLimit = 100
	MaxChangeLimit     = 500
)

// ChangePage is one page of changes, newest first.
type ChangePage struct {
	Changes []Change `json:"changes"`
	// Matched counts every change the filters keep, over all pages.
	Matched    int    `json:"matched"`
	NextCursor string `json:"next_cursor,omitempty"`
}

type changeCursor struct {
	At      int64  `json:"t"`
	ID      string `json:"i"`
	Subject string `json:"s"`
}

// changeOrder compares a cursor position with c in the index order (newest
// first, then id, then subject): zero or more means c is at or before the
// cursor, so a previous page already listed it.
func changeOrder(at int64, id, subject string, c *Change) int {
	return cmp.Or(cmp.Compare(c.OccurredAt.UnixNano(), at), cmp.Compare(id, c.ID), cmp.Compare(subject, c.Subject))
}

// identityCandidates returns the index positions an identity filter can
// match, newest first; nil when it matches none.
func (ix *Index) identityCandidates(v string) []int {
	if v == "" {
		return nil
	}
	if idx, ok := ix.byIdentity[v]; ok {
		return idx
	}
	if strings.HasPrefix(v, "arn:") {
		// A role or user ARN with its path, or a session ARN never seen
		// as a caller: match the principal's key.
		return ix.byIdentity[identity.KeyOfARN(v)]
	}
	return nil
}

func (ix *Index) resourceCandidates(v string) []int {
	if idx, ok := ix.byEntity[v]; ok {
		return idx
	}
	if strings.HasPrefix(v, "arn:") {
		nameOnly, _, _ := entitykey.SplitIAMPath(v)
		if k, err := entitykey.AWS(nameOnly); err == nil {
			return ix.byEntity[k]
		}
	}
	// A subject spelled as the source names it, which may not be an ARN.
	var out []int
	for i := range ix.changes {
		if ix.changes[i].Subject == v {
			out = append(out, i)
		}
	}
	return out
}

// Changes returns one page of changes, explained or not, newest first. With
// neither Identity nor Resource it lists every change.
func (ix *Index) Changes(q ChangeQuery) (ChangePage, error) {
	limit := clamp(q.Limit, DefaultChangeLimit, MaxChangeLimit)
	var after *changeCursor
	if q.Cursor != "" {
		var c changeCursor
		b, err := base64.RawURLEncoding.DecodeString(q.Cursor)
		if err != nil || json.Unmarshal(b, &c) != nil || c.ID == "" {
			return ChangePage{}, ErrBadCursor
		}
		after = &c
	}
	var cand []int
	switch {
	case q.Identity != "":
		cand = ix.identityCandidates(q.Identity)
	case q.Resource != "":
		cand = ix.resourceCandidates(q.Resource)
	default:
		cand = make([]int, len(ix.changes))
		for i := range cand {
			cand[i] = i
		}
	}
	var resKeep map[int]bool
	if q.Identity != "" && q.Resource != "" {
		resKeep = map[int]bool{}
		for _, i := range ix.resourceCandidates(q.Resource) {
			resKeep[i] = true
		}
	}
	page := ChangePage{Changes: []Change{}}
	var last *Change
	for _, i := range cand {
		c := &ix.changes[i]
		switch {
		case resKeep != nil && !resKeep[i],
			q.Account != "" && c.Account != q.Account,
			!q.From.IsZero() && c.OccurredAt.Before(q.From),
			!q.To.IsZero() && !c.OccurredAt.Before(q.To):
			continue
		}
		page.Matched++
		if after != nil && changeOrder(after.At, after.ID, after.Subject, c) >= 0 {
			continue
		}
		if len(page.Changes) < limit {
			page.Changes = append(page.Changes, *c)
			last = c
		} else if page.NextCursor == "" {
			b, _ := json.Marshal(changeCursor{At: last.OccurredAt.UnixNano(), ID: last.ID, Subject: last.Subject})
			page.NextCursor = base64.RawURLEncoding.EncodeToString(b)
		}
	}
	return page, nil
}

// interner shares the copies of a string that many changes repeat (an
// account, a region, an actor, a sentence fragment): every row read from
// the store brings its own copy, and the index keeps hundreds of
// thousands of changes. Only the memory changes, never a value.
type interner map[string]string

func (in interner) s(p *string) {
	if *p == "" {
		return
	}
	if v, ok := in[*p]; ok {
		*p = v
		return
	}
	in[*p] = *p
}

func (in interner) all(v []string) {
	for i := range v {
		in.s(&v[i])
	}
}

// change shares c's repeated strings. ID, times and the full sentence are
// left alone: they are different for nearly every change.
func (in interner) change(c *Change) {
	for _, p := range []*string{&c.Subject, &c.ResourceARN, &c.EntityKey, &c.EntityType, &c.Account, &c.Region, &c.Action, &c.SourceAction, &c.Path,
		&c.Actor.SourceIdentity, &c.Actor.Type, &c.Actor.AssertedIdentity, &c.Actor.IssuerARN, &c.Actor.InvokedBy, &c.Actor.AccountID,
		&c.Actor.CallerARN, &c.Actor.RoleARN, &c.Actor.Identity, &c.Actor.IdentityKind,
		&c.Attribution.ActorKind, &c.Attribution.ActorID, &c.Attribution.Ref, &c.Attribution.PersonKey, &c.Attribution.Confidence,
		&c.Attribution.Rule, &c.Attribution.Path, &c.Attribution.InvokedBy, &c.Attribution.UnattributedReason,
		&c.Attribution.ManagedInCode, &c.Attribution.PlannedInCode, &c.Attribution.CodeAddress,
		&c.Text.Resource, &c.Text.Who, &c.Text.What, &c.Text.How} {
		in.s(p)
	}
	in.all(c.Paths)
	in.all(c.Attribution.Via)
	in.all(c.Attribution.Evidence)
	in.all(c.Text.Why)
}
