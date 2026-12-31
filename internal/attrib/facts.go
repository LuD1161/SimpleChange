package attrib

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/LuD1161/SimpleChange/internal/entitykey"
	"github.com/LuD1161/SimpleChange/internal/store"
)

// FactsVersion is the version of the Facts encoding kept in the meta row's
// state. A stored state of another version is treated as no state: the run
// rebuilds every answer, as for an engine version change.
const FactsVersion = 1

// Facts are the inputs of the stored answers that are not rows or sessions
// read by key (ADR-0022 sections 3 and 4): the configuration a run was given
// and the role and owner facts it derived from the whole store. They are
// kept between runs in the meta row's state, so a run diffs them against
// the new ones and reopens only the answers that read a fact that moved
// (triggers 5, 6, 7 and 10), instead of rebuilding.
type Facts struct {
	// PlatformRoles are the --platform-role ARNs, as PlatformRoleKey keys
	// them, sorted.
	PlatformRoles []string `json:"platform_roles"`
	// OwnersFile is the --owners file, keyed by name-only IAM user ARN.
	OwnersFile map[string]string `json:"owners_file"`
	// TimelineOwners are the owner tags read from the stored IAM user rows
	// (OwnersFromTimeline), keyed by the user's timeline subject.
	TimelineOwners map[string]string `json:"timeline_owners"`
	// WebRoles are the roles assumed with web identity (GitHub OIDC makes a
	// CI role, a cluster's OIDC a pod role), sorted by role then provider.
	WebRoles []store.SessionRole `json:"web_roles"`
}

type factsJSON struct {
	V int `json:"v"`
	Facts
}

// Encode returns f in the form kept in the meta row's state. The encoding
// is deterministic (sorted lists, maps sorted by encoding/json), so equal
// facts give equal bytes and store.SameMeta compares them.
func (f *Facts) Encode() ([]byte, error) {
	c := f.normalized()
	b, err := json.Marshal(factsJSON{V: FactsVersion, Facts: c})
	if err != nil {
		return nil, fmt.Errorf("attrib: facts: %w", err)
	}
	return b, nil
}

// DecodeFacts reads a meta row's state. ok is false when the state is empty
// or of another version: the caller has no facts to diff against and
// rebuilds.
func DecodeFacts(b []byte) (f Facts, ok bool, err error) {
	if len(b) == 0 {
		return Facts{}, false, nil
	}
	var j factsJSON
	if err := json.Unmarshal(b, &j); err != nil {
		return Facts{}, false, fmt.Errorf("attrib: facts: %w", err)
	}
	if j.V != FactsVersion {
		return Facts{}, false, nil
	}
	return j.normalized(), true, nil
}

// normalized returns a copy with sorted, de-duplicated lists and non-nil
// maps.
func (f *Facts) normalized() Facts {
	c := Facts{
		PlatformRoles:  slices.Clone(f.PlatformRoles),
		OwnersFile:     maps.Clone(f.OwnersFile),
		TimelineOwners: maps.Clone(f.TimelineOwners),
		WebRoles:       slices.Clone(f.WebRoles),
	}
	if c.OwnersFile == nil {
		c.OwnersFile = map[string]string{}
	}
	if c.TimelineOwners == nil {
		c.TimelineOwners = map[string]string{}
	}
	if c.PlatformRoles == nil {
		c.PlatformRoles = []string{}
	}
	if c.WebRoles == nil {
		c.WebRoles = []store.SessionRole{}
	}
	slices.Sort(c.PlatformRoles)
	c.PlatformRoles = slices.Compact(c.PlatformRoles)
	slices.SortFunc(c.WebRoles, compareSessionRole)
	c.WebRoles = slices.Compact(c.WebRoles)
	return c
}

func compareSessionRole(a, b store.SessionRole) int {
	return cmp.Or(cmp.Compare(a.RoleARN, b.RoleARN), cmp.Compare(a.Provider, b.Provider))
}

// ConfigVersion names a configuration (the platform roles and the --owners
// file) for the meta row's config column: a hash of its canonical form, so
// a command can tell whether the stored answers were computed under its own
// flags without reading the state. Owner tags and web identity roles are
// not configuration: they come from the store.
func ConfigVersion(platformRoles []string, ownersFile map[string]string) string {
	f := Facts{PlatformRoles: platformRoles, OwnersFile: ownersFile}
	c := f.normalized()
	b, _ := json.Marshal(struct {
		P []string          `json:"p"`
		O map[string]string `json:"o"`
	}{c.PlatformRoles, c.OwnersFile})
	sum := sha256.Sum256(b)
	return "c1:" + hex.EncodeToString(sum[:12])
}

// ConfigFacts builds the configuration part of Facts from a run's flags:
// each platform role keyed as the engine matches it (PlatformRoleKey; an
// invalid one is skipped, as New skips it) and the owners file with
// name-only keys (as LoadOwners keys it).
func ConfigFacts(platformRoleARNs []string, ownersFile map[string]string) Facts {
	var f Facts
	for _, arn := range platformRoleARNs {
		if k, err := PlatformRoleKey(arn); err == nil {
			f.PlatformRoles = append(f.PlatformRoles, k)
		}
	}
	f.OwnersFile = map[string]string{}
	for k, v := range ownersFile {
		if v == "" {
			continue
		}
		if nameOnly, _, iam := entitykey.SplitIAMPath(k); iam {
			k = nameOnly
		}
		f.OwnersFile[k] = v
	}
	return f.normalized()
}

// Owners is the owner map the engine reads: the timeline's owner tags, then
// the --owners file for users the timeline names no owner for (the
// timeline is newer), as NewForStore merges them.
func (f *Facts) Owners() OwnerMap {
	out := OwnerMap{}
	for k, v := range f.OwnersFile {
		out[k] = v
	}
	for k, v := range f.TimelineOwners {
		out[k] = v
	}
	return out
}

// RoleLink is the link a stored answer records for a role (session issuer)
// ARN it read a fact of: the ARN as entitykey.AWS keys it (the key
// PlatformRoleKey and isPlatform compare), or the ARN as given when it does
// not parse. The engine records every role link through this function and
// FactLinks reopens through it, so both sides spell a role the same way.
func RoleLink(arn string) store.Link {
	if k, err := entitykey.AWS(arn); err == nil {
		return store.Link{Kind: store.LinkRole, Value: k}
	}
	return store.Link{Kind: store.LinkRole, Value: arn}
}

// UserLink is the link a stored answer records for an IAM user whose owner
// it read: the name-only user ARN, as the timeline and OwnerMap key users.
func UserLink(arn string) store.Link {
	if n, _, ok := entitykey.SplitIAMPath(arn); ok {
		arn = n
	}
	return store.Link{Kind: store.LinkIAMUser, Value: arn}
}

// FactLinks returns the links whose facts differ between two runs' facts,
// sorted and without duplicates (ADR-0022 triggers 5, 6, 7 and 10):
//
//   - a platform role added or removed (trigger 10);
//   - a role whose set of web identity providers changed: its first
//     session made it a CI or pod role, or its last one is gone (5, 6). A
//     further session of a role already in the set changes no fact;
//   - an IAM user whose owner, as the engine reads it (Owners), changed,
//     whether through an owner tag added, replaced or removed, the user
//     deleted, or the --owners file (7, 10).
func FactLinks(old, cur *Facts) []store.Link {
	o, n := old.normalized(), cur.normalized()
	set := map[store.Link]struct{}{}
	for _, k := range symmetricDiff(o.PlatformRoles, n.PlatformRoles) {
		// k is already an entitykey.AWS key.
		set[store.Link{Kind: store.LinkRole, Value: k}] = struct{}{}
	}
	providers := func(rs []store.SessionRole) map[string]string {
		m := map[string]string{}
		for _, r := range rs {
			if r.RoleARN != "" {
				m[r.RoleARN] += r.Provider + "\x00"
			}
		}
		return m
	}
	op, np := providers(o.WebRoles), providers(n.WebRoles)
	for role, p := range op {
		if np[role] != p {
			set[RoleLink(role)] = struct{}{}
		}
	}
	for role := range np {
		if _, ok := op[role]; !ok {
			set[RoleLink(role)] = struct{}{}
		}
	}
	oo, no := o.Owners(), n.Owners()
	for u, p := range oo {
		if no[u] != p {
			set[UserLink(u)] = struct{}{}
		}
	}
	for u := range no {
		if _, ok := oo[u]; !ok {
			set[UserLink(u)] = struct{}{}
		}
	}
	out := slices.Collect(maps.Keys(set))
	slices.SortFunc(out, func(a, b store.Link) int {
		return cmp.Or(cmp.Compare(a.Kind, b.Kind), cmp.Compare(a.Value, b.Value))
	})
	return out
}

func symmetricDiff(a, b []string) []string {
	var out []string
	for _, x := range a {
		if _, ok := slices.BinarySearch(b, x); !ok {
			out = append(out, x)
		}
	}
	for _, x := range b {
		if _, ok := slices.BinarySearch(a, x); !ok {
			out = append(out, x)
		}
	}
	return out
}

// IsIAMUserSubject reports whether a timeline subject is an IAM user, whose
// rows can carry its owner tag.
func IsIAMUserSubject(s string) bool { return strings.Contains(s, ":user/") }

// UpdateTimelineOwners returns prev with the owners of subjects read again
// from the store, by the same rule as OwnersFromTimeline: the user's rows in
// time order, a tags change setting or clearing the owner and a delete
// clearing it. A run passes the IAM user subjects of the rows written since
// its mark (store.Answers.ChangedRows), so the owner map is kept up to date
// with one entity read per changed user instead of a read of every user.
// prev is not modified.
func UpdateTimelineOwners(ctx context.Context, st store.Timeline, org string, prev map[string]string, subjects []string) (map[string]string, error) {
	out := maps.Clone(prev)
	if out == nil {
		out = map[string]string{}
	}
	seen := map[string]bool{}
	for _, s := range subjects {
		if !IsIAMUserSubject(s) || seen[s] {
			continue
		}
		seen[s] = true
		rows, err := st.EntityRows(ctx, org, s)
		if err != nil {
			return nil, fmt.Errorf("attrib: owners of %s: %w", s, err)
		}
		delete(out, s)
		for i := range rows {
			r := &rows[i]
			if !r.Succeeded() {
				continue
			}
			if r.Action == "delete" {
				delete(out, s)
			}
			for _, c := range r.Changed {
				if c.Path != "tags" || !c.AfterKnown {
					continue
				}
				if p, ok := ownerOf(c.After); ok {
					out[s] = p
				} else {
					delete(out, s)
				}
			}
		}
	}
	return out, nil
}
