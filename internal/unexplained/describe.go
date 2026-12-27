package unexplained

import (
	"strconv"
	"strings"
	"time"

	"github.com/LuD1161/SimpleChange/internal/attrib"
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

// verbs are the sentence verbs of the three row actions. What an update
// changed is said by its paths, which follow the verb.
var verbs = map[string]string{"create": "created", "update": "changed", "delete": "deleted"}

// Describe writes the plain-language text of a change.
func Describe(c *Change, rs *rules.Set) Text {
	t := Text{Resource: resourceName(c.EntityType, c.Subject, rs)}
	t.Who = who(c)
	verb := verbs[c.Action]
	if verb == "" {
		verb = "changed"
	}
	switch {
	case c.EntityType == rules.NoRuleEntityType && strings.HasPrefix(c.Subject, "arn:") && strings.SplitN(c.Subject, ":", 4)[2] == rules.NoRuleNamespace:
		t.Resource = "the " + c.SourceAction + " call"
		t.What = "made the " + c.SourceAction + " call, which names no resource (SimpleChange has no detailed rule for it, so what it changed is not known)"
	case c.EntityType == rules.NoRuleEntityType:
		if p := strings.SplitN(c.Subject, ":", 6); len(p) == 6 {
			t.Resource = p[2] + " " + p[5] // "iam role/app": the type matters when no rule gives one
		} else {
			t.Resource = c.Subject
		}
		t.What = verb + " " + t.Resource + " with the " + c.SourceAction + " call (SimpleChange has no detailed rule for it, so what changed is not known)"
	default:
		t.What = verb + " " + t.Resource
		if len(c.Paths) > 0 {
			t.What += " (" + strings.Join(c.Paths, ", ") + ")"
		}
		t.What += " with the " + c.SourceAction + " call"
	}
	t.When = c.OccurredAt.UTC().Format(TimeLayout)
	t.How = pathText(c.Path)
	if svc := c.Attribution.InvokedBy; svc != "" && c.Path == PathAWSService {
		t.How = "through " + attrib.ServiceName(svc) + " (" + svc + "), which made the call with that identity's credentials"
	}
	t.Why = make([]string, 0, len(c.Reasons))
	for _, r := range c.Reasons {
		t.Why = append(t.Why, whyText(r, c))
	}
	// The sentence starts with the time so that it never has to capitalize
	// a name or an email address.
	t.Sentence = "On " + t.When + ", " + t.Who + " " + t.What + ", " + t.How + "."
	return t
}

func who(c *Change) string {
	a := &c.Attribution
	id := identityText(&c.Actor)
	switch {
	case a.ActorKind == ActorPerson && confidenceRank(a.Confidence) >= confidenceRank(ConfidenceMedium):
		if a.ActorID == c.Actor.AssertedIdentity && c.Actor.IssuerARN != "" {
			// The session is named after the person: say the role once.
			id = "role " + roleName(c.Actor.IssuerARN)
		}
		s := a.ActorID + " (" + a.Confidence + " confidence, acting as " + id
		if len(a.Via) > 0 {
			s += " through " + strings.Join(a.Via, ", then ")
		}
		return s + ")"
	case a.ActorKind == ActorPerson && a.ActorID == c.Actor.AssertedIdentity:
		return "a session of role " + roleName(c.Actor.IssuerARN) + " that the caller named " + a.ActorID + " (" + a.Confidence + " confidence it was them)"
	case a.ActorKind == ActorPerson:
		return id + " (possibly " + a.ActorID + ", " + a.Confidence + " confidence)"
	case a.ActorKind == ActorRepo:
		repo := a.ActorID
		if a.Ref != "" && !strings.Contains(repo, "@") {
			repo += "@" + a.Ref
		}
		return "the repository " + repo + " (" + a.Confidence + " confidence, acting as " + id + ")"
	case a.ActorKind == ActorAutomation && len(a.Via) > 0 && strings.HasSuffix(a.ActorID, ".amazonaws.com"):
		names := make([]string, len(a.Via))
		for i, v := range a.Via {
			names[i] = roleName(v)
		}
		return "the AWS service " + a.ActorID + " (acting as role " + strings.Join(names, ", then ") + ")"
	case a.ActorKind == ActorAutomation:
		return "the AWS service " + a.ActorID
	case a.ActorKind == ActorPlatform:
		return "your own remediation automation's role " + a.ActorID
	case a.ActorKind == ActorRoot:
		return "the root user of account " + c.Account + " (shared, not tied to one person)"
	}
	// The reasons say that nobody is linked; the sentence does not repeat it.
	return id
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
		s := "a session of role " + roleName(a.IssuerARN)
		if a.AssertedIdentity != "" {
			s += " named " + a.AssertedIdentity
		}
		return s
	case "AWSService":
		return "an AWS service"
	case "AWSAccount":
		acct := "an account the record does not name"
		if a.AccountID != "" {
			acct = "account " + a.AccountID
		}
		if a.InvokedBy != "" {
			return "the AWS service " + a.InvokedBy + " acting for " + acct
		}
		return "another AWS account (" + strings.TrimPrefix(acct, "account ") + ")"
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
		if c.Attribution.ClickOpsConfidence == "medium" {
			s = "Probably made by hand in the AWS console, not through code (medium confidence: an IAM Identity Center session calling from a browser, on a record without the console flag)"
		}
		if c.Attribution.ManagedInCode == Yes {
			s += ", on a resource that is managed in code: the code no longer matches"
		}
		return s + "."
	case ReasonUnattributed:
		r := c.Attribution.UnattributedReason
		if w, ok := unattributedWords[r]; ok {
			r = w
		}
		if r == "" {
			r = "the record does not prove which person or repository acted"
		}
		return "Nobody linked: " + r + "."
	case ReasonLowConfidence:
		// Only a person link is a link to a person; a service, repository or
		// automation link is a link to whatever made the call.
		who := "the caller"
		if c.Attribution.ActorKind == ActorPerson {
			who = "a person"
		}
		return "The link to " + who + " is weak (" + c.Attribution.Confidence + " confidence): it rests on a name the caller chose, not on proof."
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

// roleName is a role's name without its path: "deploy" from
// arn:aws:iam::111111111111:role/some/path/deploy.
func roleName(arn string) string {
	n := shortName(arn)
	if i := strings.LastIndex(n, "/"); i >= 0 {
		return n[i+1:]
	}
	return n
}

// unattributedWords says the engine's unattributed reasons in words.
var unattributedWords = map[string]string{
	attrib.ReasonSelfAssertedSession: "the only name on the session is one the caller chose",
	attrib.ReasonIAMUserNoOwner:      "it is an IAM user with no owner tag naming a person",
	attrib.ReasonCrossAccount:        "the caller is in another AWS account, whose records are not read here",
	attrib.ReasonServiceForAccount:   "an AWS service made the call for an account, and the record does not say who started that service's operation",
	attrib.ReasonChainUnattributed:   "the chain of role sessions leads back to a caller nobody is linked to",
	attrib.ReasonChainTooDeep:        "the chain of role sessions is longer than attribution follows",
	attrib.ReasonNoIdentity:          "the record carries no usable identity",
	attrib.ReasonAmbiguousSessionARN: "no record of the session's own key was read, and several sessions share its name without leading to the same actor, so it is linked to none of them",
	attrib.ReasonNoRule:              "no attribution rule covers this kind of identity",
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
