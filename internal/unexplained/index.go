package unexplained

import (
	"cmp"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/LuD1161/SimpleChange/internal/rules"
	"github.com/LuD1161/SimpleChange/internal/store"
	"github.com/LuD1161/SimpleChange/internal/timeline"
)

// Change is one successful change with its attribution and the plain-language
// text the page shows. Failed calls are not changes and never appear.
type Change struct {
	ID           string      `json:"id"` // the source event id: GET /sec/change/events/{id}
	Subject      string      `json:"subject"`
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
}

// Index holds one org's changes, newest first. It is built from a store
// snapshot and is read-only afterwards, so it is safe for concurrent use.
type Index struct {
	Org string
	// MinConfidence is the lowest confidence that counts as explained.
	MinConfidence string
	changes       []Change // every successful change, newest first
	byEvent       map[string][]int
	unexplained   int
	noRule        int
	noRuleUnexpl  int
}

// Build reads every row of org from st and attributes the successful ones.
func Build(ctx context.Context, st store.Store, rs *rules.Set, org string, at Attributor, minConfidence string) (*Index, error) {
	if !ValidConfidence(minConfidence) || minConfidence == ConfidenceNone {
		return nil, fmt.Errorf("unexplained: min confidence must be low, medium or high, not %q", minConfidence)
	}
	subjects, err := st.Subjects(ctx, org)
	if err != nil {
		return nil, fmt.Errorf("unexplained: %w", err)
	}
	ix := &Index{Org: org, MinConfidence: minConfidence, byEvent: map[string][]int{}}
	for _, s := range subjects {
		rows, err := st.EntityRows(ctx, org, s)
		if err != nil {
			return nil, fmt.Errorf("unexplained: %w", err)
		}
		for i := range rows {
			r := &rows[i]
			if !r.Succeeded() {
				continue
			}
			a, err := at.Attribute(ctx, r)
			if err != nil {
				return nil, fmt.Errorf("unexplained: attributing %s: %w", r.SourceEventID, err)
			}
			ix.changes = append(ix.changes, newChange(r, &a, minConfidence, rs))
		}
	}
	slices.SortFunc(ix.changes, func(a, b Change) int {
		return cmp.Or(b.OccurredAt.Compare(a.OccurredAt), cmp.Compare(a.ID, b.ID), cmp.Compare(a.Subject, b.Subject))
	})
	for i := range ix.changes {
		ix.byEvent[ix.changes[i].ID] = append(ix.byEvent[ix.changes[i].ID], i)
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
	c := Change{
		ID: r.SourceEventID, Subject: r.Subject, EntityKey: r.EntityKey, EntityType: r.EntityType,
		Account: r.SourceTenant, Region: r.SourceRegion, OccurredAt: r.OccurredAt.UTC(),
		Action: r.Action, SourceAction: r.SourceAction,
		Actor: Actor{SourceIdentity: r.Actor.SourceIdentity, Type: r.Actor.Type,
			AssertedIdentity: r.Actor.AssertedIdentity, IssuerARN: r.Actor.IssuerARN,
			InvokedBy: r.Actor.InvokedBy, AccountID: r.Actor.AccountID},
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
}

// Counts returns the org's totals, unfiltered.
func (ix *Index) Counts() Counts {
	c := Counts{Changes: len(ix.changes), Unexplained: ix.unexplained, NoRule: ix.noRule, NoRuleUnexplained: ix.noRuleUnexpl}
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
