package unexplained

import (
	"strconv"
	"strings"
	"time"

	"github.com/LuD1161/SimpleChange/internal/rules"
)

// Text is a change told in plain words, for a security engineer who has never
// seen this product: who did it, what they changed, when, how, and why it is
// on the list.
type Text struct {
	Resource string   `json:"resource"` // "S3 bucket example-prod-data"
	Who      string   `json:"who"`
	What     string   `json:"what"`
	When     string   `json:"when"`
	How      string   `json:"how"`
	Why      []string `json:"why"`
	Sentence string   `json:"sentence"`
}

// TimeLayout is how the page writes times: UTC, to the second.
const TimeLayout = "2006-01-02 15:04:05 UTC"

var verbs = map[string]string{
	"create": "created", "update": "changed", "delete": "deleted", "grant": "granted access on",
	"revoke": "revoked access on", "add_member": "added a member to", "remove_member": "removed a member from",
	"enable": "enabled", "disable": "disabled", "rename": "renamed",
}

// Describe writes the plain-language text of a change.
func Describe(c *Change, rs *rules.Set) Text {
	t := Text{Resource: resourceName(c.EntityType, c.Subject, rs)}
	t.Who = who(c)
	verb := verbs[c.Action]
	if verb == "" {
		verb = "changed"
	}
	t.What = verb + " " + t.Resource
	if len(c.Paths) > 0 {
		t.What += " (" + strings.Join(c.Paths, ", ") + ")"
	}
	t.What += " with the " + c.SourceAction + " call"
	t.When = c.OccurredAt.UTC().Format(TimeLayout)
	t.How = pathText(c.Path)
	t.Why = make([]string, 0, len(c.Reasons))
	for _, r := range c.Reasons {
		t.Why = append(t.Why, whyText(r, c))
	}
	t.Sentence = upperFirst(t.Who) + " " + t.What + " on " + t.When + ", " + t.How + "."
	return t
}

func who(c *Change) string {
	a := &c.Attribution
	id := identityText(&c.Actor)
	switch {
	case a.ActorKind == ActorPerson && confidenceRank(a.Confidence) >= confidenceRank(ConfidenceMedium):
		s := a.ActorID + " (" + a.Confidence + " confidence, acting as " + id
		if len(a.Via) > 0 {
			s += " through " + strings.Join(a.Via, ", then ")
		}
		return s + ")"
	case a.ActorKind == ActorPerson && a.ActorID == c.Actor.AssertedIdentity:
		return "a session of role " + shortName(c.Actor.IssuerARN) + " that the caller named " + a.ActorID + " (" + a.Confidence + " confidence it was them)"
	case a.ActorKind == ActorPerson:
		return id + " (possibly " + a.ActorID + ", " + a.Confidence + " confidence)"
	case a.ActorKind == ActorRepo:
		repo := a.ActorID
		if a.Ref != "" && !strings.Contains(repo, "@") {
			repo += "@" + a.Ref
		}
		return "the repository " + repo + " (" + a.Confidence + " confidence, acting as " + id + ")"
	case a.ActorKind == ActorAutomation:
		return "the AWS service " + a.ActorID
	case a.ActorKind == ActorRoot:
		return "the root user of account " + c.Account + " (shared, not tied to one person)"
	}
	return id + " (not linked to any person or repository)"
}

// identityText names the AWS identity a record shows, in words.
func identityText(a *Actor) string {
	name := shortName(a.SourceIdentity)
	switch a.Type {
	case "Root":
		return "the root user of account " + accountOf(a.SourceIdentity)
	case "IAMUser":
		return "IAM user " + name
	case "AssumedRole":
		s := "a session of role " + shortName(a.IssuerARN)
		if a.AssertedIdentity != "" {
			s += " named " + a.AssertedIdentity
		}
		return s
	case "AWSService":
		return "an AWS service"
	}
	if a.SourceIdentity == "" {
		return "an unnamed identity"
	}
	return "identity " + a.SourceIdentity
}

func pathText(p string) string {
	switch p {
	case PathConsole:
		return "by hand in the AWS console"
	case PathCI:
		return "from a CI pipeline"
	case PathAWSService:
		return "by an AWS service acting for the account"
	}
	return "through the AWS API (a CLI, SDK or script)"
}

func whyText(r Reason, c *Change) string {
	switch r {
	case ReasonClickOps:
		s := "Made by hand in the AWS console, not through code"
		if c.Attribution.ManagedInCode == Yes {
			s += ", on a resource that is managed in code: the code no longer matches"
		}
		return s + "."
	case ReasonUnattributed:
		s := "Nobody could be linked to it: the record does not prove which person or repository acted"
		if c.Attribution.UnattributedReason != "" {
			s += " (" + c.Attribution.UnattributedReason + ")"
		}
		return s + "."
	case ReasonLowConfidence:
		return "The link to a person is weak (" + c.Attribution.Confidence + " confidence): it rests on a name the caller chose, not on proof."
	}
	return string(r)
}

// resourceName is the entity type in words and the resource's short name.
func resourceName(entityType, subject string, rs *rules.Set) string {
	noun := entityType
	if rs != nil {
		if et, ok := rs.EntityTypes[entityType]; ok && et.Summary != "" {
			noun, _, _ = strings.Cut(et.Summary, ",")
		}
	}
	return noun + " " + shortName(subject)
}

// shortName is the last part of an ARN ("example-bucket" from
// arn:aws:s3:::example-bucket, "deploy" from ...:role/deploy); anything else
// is returned as is.
func shortName(s string) string {
	if !strings.HasPrefix(s, "arn:") {
		return s
	}
	parts := strings.SplitN(s, ":", 6)
	if len(parts) < 6 {
		return s
	}
	res := parts[5]
	// "role/name", "parameter/app/url", "function:name": drop the resource
	// type and keep the rest, path included.
	if i := strings.IndexAny(res, "/:"); i >= 0 && i < len(res)-1 {
		return res[i+1:]
	}
	return res
}

// accountOf is the account id field of an ARN, or "" for anything else.
func accountOf(arn string) string {
	parts := strings.SplitN(arn, ":", 6)
	if len(parts) < 6 || parts[0] != "arn" {
		return ""
	}
	return parts[4]
}

func upperFirst(s string) string {
	if s == "" {
		return s
	}
	return strings.ToUpper(s[:1]) + s[1:]
}

// Ago is a short relative time for the page ("3 hours ago").
func Ago(now, t time.Time) string {
	d := now.Sub(t)
	switch {
	case d < 0:
		return "in the future"
	case d < time.Minute:
		return "just now"
	case d < time.Hour:
		return plural(int(d/time.Minute), "minute") + " ago"
	case d < 48*time.Hour:
		return plural(int(d/time.Hour), "hour") + " ago"
	}
	return plural(int(d/(24*time.Hour)), "day") + " ago"
}

func plural(n int, unit string) string {
	s := strconv.Itoa(n) + " " + unit
	if n != 1 {
		s += "s"
	}
	return s
}
