package attrib

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"strings"

	"github.com/LuD1161/SimpleChange/internal/entitykey"
	"github.com/LuD1161/SimpleChange/internal/store"
)

// OwnerTagKeys are the IAM user tag keys read as naming the user's owner,
// most specific first. Other tags (a display name, a team) are never read
// as a person: two users whose display names fit one person stay
// unattributed rather than guessed.
var OwnerTagKeys = []string{"owner", "Owner", "owner_email", "email", "Email"}

// OwnerMap maps IAM user ARNs to the person their tags name. Keys are
// name-only user ARNs (user/<name>), as the timeline keys IAM users: an IAM
// user is one entity per name per account, whatever its path.
type OwnerMap map[string]string

// Owner implements Owners. A caller's ARN carries the user's path
// (user/eng/dave), so the lookup drops it, as the timeline's key does.
func (m OwnerMap) Owner(arn string) (string, string, bool) {
	p, ok := m[arn]
	if !ok {
		if nameOnly, _, iam := entitykey.SplitIAMPath(arn); iam {
			p, ok = m[nameOnly]
		}
	}
	return p, "owner", ok && p != ""
}

// ownerOf picks the owner from a tag list in the CloudTrail form
// [{"key": ..., "value": ...}].
func ownerOf(raw json.RawMessage) (string, bool) {
	var tags []struct {
		Key   string `json:"key"`
		Value string `json:"value"`
	}
	if json.Unmarshal(raw, &tags) != nil {
		return "", false
	}
	for _, k := range OwnerTagKeys {
		for _, t := range tags {
			if t.Key == k && t.Value != "" {
				return t.Value, true
			}
		}
	}
	return "", false
}

// OwnersFromTimeline reads owner tags from the IAM users created in the
// timeline (CreateUser carries the user's tags). A user created before the
// window read has no row; give its owner with LoadOwners.
func OwnersFromTimeline(ctx context.Context, st store.Timeline, org string) (OwnerMap, error) {
	out := OwnerMap{}
	subjects, err := st.Subjects(ctx, org)
	if err != nil {
		return nil, fmt.Errorf("attrib: owners: %w", err)
	}
	for _, s := range subjects {
		if !strings.Contains(s, ":user/") {
			continue
		}
		rows, err := st.EntityRows(ctx, org, s)
		if err != nil {
			return nil, fmt.Errorf("attrib: owners: %w", err)
		}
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

// LoadOwners reads a JSON object of IAM user ARN to person, such as an
// export of the owner tags from an IAM inventory, and adds it to m. Entries
// already in m (from the timeline, so newer) win.
func (m OwnerMap) LoadOwners(path string) error {
	b, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("attrib: owners: %w", err)
	}
	var in map[string]string
	if err := json.Unmarshal(b, &in); err != nil {
		return fmt.Errorf("attrib: owners %s: %w", path, err)
	}
	for k, v := range in {
		if nameOnly, _, iam := entitykey.SplitIAMPath(k); iam {
			k = nameOnly
		}
		if _, ok := m[k]; !ok && v != "" {
			m[k] = v
		}
	}
	return nil
}
