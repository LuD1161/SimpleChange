package server

import (
	"cmp"
	"encoding/base64"
	"slices"
	"strings"
	"time"

	"github.com/LuD1161/SimpleChange/internal/rules"
	"github.com/LuD1161/SimpleChange/internal/unexplained"
)

// Who kinds: who made a change, as the web UI filters it. The engine's
// platform and AWS-service actors count as automation; a change nobody is
// linked to, or linked to the shared root user, counts as nobody.
const (
	WhoPerson     = "person"
	WhoAutomation = "automation"
	WhoRepo       = "repo"
	WhoNobody     = "nobody"
)

// WhoKinds lists the who kinds in display order.
var WhoKinds = []string{WhoPerson, WhoAutomation, WhoRepo, WhoNobody}

// whoLabels are the who kinds in words.
var whoLabels = map[string]string{
	WhoPerson:     "Person",
	WhoAutomation: "Automation",
	WhoRepo:       "Repository",
	WhoNobody:     "Nobody linked",
}

// noRuleTypePrefix starts the web type of a no-rule row that names a
// resource: no_rule:<service>:<resource type>.
const noRuleTypePrefix = rules.NoRuleEntityType + ":"

// webResource is one resource of the web UI: every change to one entity key.
type webResource struct {
	ID          string
	Key         string
	Subject     string
	ARN         string
	Name        string
	Type        string
	TypeLabel   string
	Account     string
	Region      string
	FirstSeen   time.Time
	LastChanged time.Time
	LastAction  string
	Deleted     bool
	// Listed is false for the calls with no rule that name no resource: they
	// are kept out of the default list and counted instead.
	Listed      bool
	Changes     []int // indexes into webIndex.changes, newest first
	Unexplained int
	ClickOps    int
	whoKinds    map[string]bool
}

// webIndex is the web UI's view of one org's changes, built once per store
// generation from the unexplained index.
type webIndex struct {
	changes   []unexplained.Change
	who       []string // who kind of each change
	resources []*webResource
	byID      map[string]*webResource
	// typeLabels names every resource type seen, for labels of selected
	// values that the other filters leave with no resources.
	typeLabels map[string]string
}

// resourceID is the URL id of an entity key.
func resourceID(key string) string { return base64.RawURLEncoding.EncodeToString([]byte(key)) }

// whoKind is the who kind of one change.
func whoKind(c *unexplained.Change) string {
	a := &c.Attribution
	if a.Confidence == unexplained.ConfidenceNone || a.Confidence == "" {
		return WhoNobody
	}
	switch a.ActorKind {
	case unexplained.ActorPerson:
		return WhoPerson
	case unexplained.ActorRepo:
		return WhoRepo
	case unexplained.ActorAutomation, unexplained.ActorPlatform:
		return WhoAutomation
	}
	return WhoNobody
}

// whoLabel is a short name for who made a change: the person, the
// repository, the service, or "Nobody linked".
func whoLabel(c *unexplained.Change) string {
	a := &c.Attribution
	switch whoKind(c) {
	case WhoPerson, WhoAutomation:
		if a.ActorID != "" {
			return a.ActorID
		}
	case WhoRepo:
		if a.Ref != "" && !strings.Contains(a.ActorID, "@") {
			return a.ActorID + "@" + a.Ref
		}
		return a.ActorID
	}
	return whoLabels[WhoNobody]
}

// webType is a change's resource type for the web UI and its label. A no-rule
// row that names a resource takes its type from the ARN, so an IAM role
// changed by a call with no rule is still listed as an IAM role kind of
// thing, marked as having no detailed rule.
func webType(c *unexplained.Change, rs *rules.Set) (string, string) {
	if c.EntityType != rules.NoRuleEntityType {
		return c.EntityType, unexplained.TypeLabel(rs, c.EntityType)
	}
	p := strings.SplitN(c.ResourceARN, ":", 6)
	if len(p) == 6 {
		res := p[5]
		if i := strings.IndexAny(res, "/:"); i >= 0 {
			res = res[:i]
		}
		return noRuleTypePrefix + p[2] + ":" + res, p[2] + " " + res + " (no detailed rule)"
	}
	return rules.NoRuleEntityType, "Call that names no resource"
}

func buildWebIndex(ix *unexplained.Index, rs *rules.Set) *webIndex {
	w := &webIndex{changes: ix.All(), byID: map[string]*webResource{}}
	w.who = make([]string, len(w.changes))
	byKey := map[string]*webResource{}
	for i := range w.changes {
		c := &w.changes[i]
		w.who[i] = whoKind(c)
		r := byKey[c.EntityKey]
		if r == nil {
			typ, label := webType(c, rs)
			r = &webResource{ID: resourceID(c.EntityKey), Key: c.EntityKey, Subject: c.Subject, ARN: c.ResourceARN,
				Name: unexplained.ShortName(c.Subject), Type: typ, TypeLabel: label, Account: c.Account, Region: c.Region,
				LastChanged: c.OccurredAt, LastAction: c.Action, Deleted: c.Action == "delete",
				Listed: c.ResourceARN != "" || c.EntityType != rules.NoRuleEntityType, whoKinds: map[string]bool{}}
			if !r.Listed {
				r.Name = c.SourceAction
			}
			byKey[c.EntityKey] = r
			w.resources = append(w.resources, r)
		}
		// Changes are newest first, so the last one seen is the first.
		r.FirstSeen = c.OccurredAt
		if r.ARN == "" {
			r.ARN = c.ResourceARN
		}
		if r.Region == "" {
			r.Region = c.Region
		}
		// A resource first named by a no-rule call takes its real type
		// from any row with a rule.
		if strings.HasPrefix(r.Type, rules.NoRuleEntityType) && c.EntityType != rules.NoRuleEntityType {
			r.Type, r.TypeLabel = webType(c, rs)
		}
		r.Changes = append(r.Changes, i)
		if len(c.Reasons) > 0 {
			r.Unexplained++
		}
		if c.Attribution.ClickOps {
			r.ClickOps++
		}
		r.whoKinds[w.who[i]] = true
	}
	w.typeLabels = map[string]string{}
	for _, r := range w.resources {
		w.byID[r.ID] = r
		w.typeLabels[r.Type] = r.TypeLabel
	}
	return w
}

// webFilter selects resources and changes. Resource-level fields pick the
// resources; Who and Console also pick which of their changes count.
type webFilter struct {
	Types    []string
	Accounts []string // any of these; empty means any
	Who      []string // any of these who kinds; empty means any
	Console  bool
	Unlisted bool // only the calls that name no resource, instead of only resources
	Query    string
}

func (f *webFilter) keepsChange(w *webIndex, i int) bool {
	if len(f.Who) > 0 && !slices.Contains(f.Who, w.who[i]) {
		return false
	}
	if f.Console && !w.changes[i].Attribution.ClickOps {
		return false
	}
	return true
}

// keepsResource applies every filter but the one named by skip ("type",
// "account", "who", "console"), so facet counts can say what each choice
// would give.
func (f *webFilter) keepsResource(r *webResource, skip string) bool {
	if r.Listed == f.Unlisted {
		return false
	}
	if skip != "type" && len(f.Types) > 0 && !slices.Contains(f.Types, r.Type) {
		return false
	}
	if skip != "account" && len(f.Accounts) > 0 && !slices.Contains(f.Accounts, r.Account) {
		return false
	}
	if q := strings.ToLower(f.Query); q != "" && !strings.Contains(strings.ToLower(r.Name), q) &&
		!strings.Contains(strings.ToLower(r.ARN), q) && !strings.Contains(strings.ToLower(r.Subject), q) &&
		!strings.Contains(strings.ToLower(r.TypeLabel), q) {
		return false
	}
	if skip != "who" && len(f.Who) > 0 && !slices.ContainsFunc(f.Who, func(k string) bool { return r.whoKinds[k] }) {
		return false
	}
	if skip != "console" && f.Console && r.ClickOps == 0 {
		return false
	}
	return true
}

// Sort keys of the resource list.
var resourceSorts = map[string]func(a, b *webResource) int{
	"last":        func(a, b *webResource) int { return a.LastChanged.Compare(b.LastChanged) },
	"name":        func(a, b *webResource) int { return cmp.Compare(strings.ToLower(a.Name), strings.ToLower(b.Name)) },
	"type":        func(a, b *webResource) int { return cmp.Compare(a.TypeLabel, b.TypeLabel) },
	"account":     func(a, b *webResource) int { return cmp.Compare(a.Account, b.Account) },
	"region":      func(a, b *webResource) int { return cmp.Compare(a.Region, b.Region) },
	"changes":     func(a, b *webResource) int { return cmp.Compare(len(a.Changes), len(b.Changes)) },
	"unexplained": func(a, b *webResource) int { return cmp.Compare(a.Unexplained, b.Unexplained) },
}
