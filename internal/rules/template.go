package rules

import (
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"github.com/LuD1161/SimpleChange/internal/cloudtrail"
	"github.com/LuD1161/SimpleChange/internal/secret"
	"github.com/LuD1161/SimpleChange/internal/timeline"
)

// Path is a field reference into a CloudTrail record, such as
// requestParameters.bucketName or responseElements.instancesSet.items[].instanceId.
// A "[]" step fans out over every element of a list; a value that is not a
// list is one element.
type Path struct {
	text  string
	root  string
	steps []step
}

type step struct {
	key    string
	fanOut bool // key[]: the value is a list; continue with each element
}

// scalarRoots are the top-level record fields a path may name directly.
var scalarRoots = map[string]bool{"partition": true, "recipientAccountId": true, "awsRegion": true, "userIdentity.arn": true}

// mapRoots are the record's free-form bodies.
// serviceEventDetails is the body of an AwsServiceEvent, a change AWS made itself (such as
// AutomatedDefaultVpcCreation).
var mapRoots = map[string]bool{"requestParameters": true, "responseElements": true, "additionalEventData": true, "serviceEventDetails": true}

// resourcesRoot is the record's top-level resources list, named as
// resources[].ARN, resources[].type or resources[].accountId. It always fans
// out: a call can name several resources. Some calls name their subject
// only there (KMS RetireGrant logs requestParameters as null and the key's
// ARN in resources).
const resourcesRoot = "resources[]"

// ParsePath parses a field reference.
func ParsePath(s string) (*Path, error) {
	if scalarRoots[s] {
		return &Path{text: s, root: s}, nil
	}
	parts := strings.Split(s, ".")
	if len(parts) == 2 && parts[0] == resourcesRoot {
		switch parts[1] {
		case "ARN", "type", "accountId":
			return &Path{text: s, root: resourcesRoot, steps: []step{{key: parts[1]}}}, nil
		}
		return nil, fmt.Errorf("path %q: a resources entry has only ARN, type and accountId", s)
	}
	if len(parts) < 2 || !mapRoots[parts[0]] {
		return nil, fmt.Errorf("path %q must be one of %v, a resources[] field, or start with requestParameters, responseElements, additionalEventData or serviceEventDetails", s, keys(scalarRoots))
	}
	p := &Path{text: s, root: parts[0]}
	for _, part := range parts[1:] {
		st := step{key: part}
		if k, ok := strings.CutSuffix(part, "[]"); ok {
			st = step{key: k, fanOut: true}
		}
		if st.key == "" || strings.ContainsAny(st.key, "[]{}|") {
			return nil, fmt.Errorf("path %q has an empty or malformed step", s)
		}
		p.steps = append(p.steps, st)
	}
	return p, nil
}

func keys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out
}

// FansOut reports whether the path can yield several values.
func (p *Path) FansOut() bool {
	if p.root == resourcesRoot {
		return true
	}
	for _, s := range p.steps {
		if s.fanOut {
			return true
		}
	}
	return false
}

// Values returns the values the path selects; none when a step is missing or
// null.
func (p *Path) Values(rec *cloudtrail.Record) []any {
	switch p.root {
	case "partition":
		return nonEmpty(rec.Partition())
	case "recipientAccountId":
		return nonEmpty(rec.RecipientAccountID)
	case "awsRegion":
		return nonEmpty(rec.AWSRegion)
	case "userIdentity.arn":
		return nonEmpty(rec.UserIdentity.ARN)
	case resourcesRoot:
		var out []any
		for _, r := range rec.Resources {
			v := map[string]string{"ARN": r.ARN, "type": r.Type, "accountId": r.AccountID}[p.steps[0].key]
			if v != "" {
				out = append(out, v)
			}
		}
		return out
	}
	var m map[string]any
	switch p.root {
	case "requestParameters":
		m = rec.RequestParameters
	case "responseElements":
		m = rec.ResponseElements
	case "serviceEventDetails":
		m = rec.ServiceEventDetails
	default:
		m = rec.AdditionalEventData
	}
	if m == nil {
		return nil
	}
	cur := []any{m}
	for _, st := range p.steps {
		var next []any
		for _, v := range cur {
			obj, ok := v.(map[string]any)
			if !ok {
				continue
			}
			x, ok := obj[st.key]
			if !ok || x == nil {
				continue
			}
			if st.fanOut {
				// Bodies converted from XML (EC2's CreateFlowLogs, say) give
				// a one-element list as the bare element: fan out over it
				// as a list of one.
				list, ok := x.([]any)
				if !ok {
					list = []any{x}
				}
				for _, e := range list {
					if e != nil {
						next = append(next, e)
					}
				}
				continue
			}
			next = append(next, x)
		}
		cur = next
	}
	return cur
}

func nonEmpty(s string) []any {
	if s == "" {
		return nil
	}
	return []any{s}
}

// Template is text with {path|filter} placeholders.
type Template struct {
	text string
	segs []segment
	fan  string // text of the one fan-out path, if any
}

type segment struct {
	lit    string
	path   *Path
	filter string
}

// filters transform one placeholder value.
var filters = map[string]func(string) (string, error){
	// trimslash drops a leading "/": SSM parameter /app/x has ARN suffix parameter/app/x.
	"trimslash": func(s string) (string, error) { return strings.TrimPrefix(s, "/"), nil },
	// ec2resource turns an EC2 resource id into the ARN resource part.
	"ec2resource": ec2Resource,
	// sfnbase drops a version or alias qualifier from a Step Functions
	// state machine ARN (stateMachine:orders:3, stateMachine:orders:prod),
	// so a run started through either lands on its state machine.
	"sfnbase": sfnBase,
}

// ec2Types maps EC2 id prefixes to ARN resource types
// (https://docs.aws.amazon.com/service-authorization/latest/reference/list_amazonec2.html#amazonec2-resources-for-iam-policies).
var ec2Types = map[string]string{
	"i": "instance", "sg": "security-group", "vol": "volume", "vpc": "vpc", "subnet": "subnet",
	"eni": "network-interface", "snap": "snapshot", "igw": "internet-gateway", "rtb": "route-table",
	"acl": "network-acl", "nat": "natgateway", "eipalloc": "elastic-ip", "lt": "launch-template",
	"key": "key-pair", "fl": "vpc-flow-log", "vpce": "vpc-endpoint", "pcx": "vpc-peering-connection", "tgw": "transit-gateway",
}

func ec2Resource(id string) (string, error) {
	prefix, _, ok := strings.Cut(id, "-")
	if !ok {
		return "", fmt.Errorf("EC2 resource id %q has no type prefix", id)
	}
	t, ok := ec2Types[prefix]
	if !ok {
		return "", fmt.Errorf("EC2 resource id %q: unknown type prefix %q", id, prefix)
	}
	return t + "/" + id, nil
}

// ParseTemplate parses a template. At most one distinct fan-out path may
// appear; every placeholder naming it takes the same element.
func ParseTemplate(s string) (*Template, error) {
	t := &Template{text: s}
	rest := s
	for rest != "" {
		i := strings.IndexByte(rest, '{')
		if i < 0 {
			t.segs = append(t.segs, segment{lit: rest})
			break
		}
		if i > 0 {
			t.segs = append(t.segs, segment{lit: rest[:i]})
		}
		j := strings.IndexByte(rest[i:], '}')
		if j < 0 {
			return nil, fmt.Errorf("template %q: unclosed {", s)
		}
		expr := rest[i+1 : i+j]
		rest = rest[i+j+1:]
		ref, filter, _ := strings.Cut(expr, "|")
		if filter != "" && filters[filter] == nil {
			return nil, fmt.Errorf("template %q: unknown filter %q", s, filter)
		}
		p, err := ParsePath(ref)
		if err != nil {
			return nil, fmt.Errorf("template %q: %w", s, err)
		}
		if p.FansOut() {
			if t.fan != "" && t.fan != p.text {
				return nil, fmt.Errorf("template %q: two different fan-out paths", s)
			}
			t.fan = p.text
		}
		t.segs = append(t.segs, segment{path: p, filter: filter})
	}
	for _, sg := range t.segs {
		if strings.ContainsRune(sg.lit, '}') {
			return nil, fmt.Errorf("template %q: stray }", s)
		}
	}
	return t, nil
}

// FansOut reports whether the template can render several strings.
func (t *Template) FansOut() bool { return t.fan != "" }

// errMissing means a placeholder's field is absent from the record.
var errMissing = errors.New("field missing")

// Render fills the template from a record: one string, or one per element of
// the fan-out list.
func (t *Template) Render(rec *cloudtrail.Record) ([]string, error) {
	n := 1
	var fanVals []any
	if t.fan != "" {
		for _, s := range t.segs {
			if s.path != nil && s.path.text == t.fan {
				fanVals = s.path.Values(rec)
				break
			}
		}
		if len(fanVals) == 0 {
			return nil, fmt.Errorf("%s: %w", t.fan, errMissing)
		}
		n = len(fanVals)
	}
	out := make([]string, 0, n)
	for i := 0; i < n; i++ {
		var b strings.Builder
		for _, s := range t.segs {
			if s.path == nil {
				b.WriteString(s.lit)
				continue
			}
			var v any
			if s.path.text == t.fan {
				v = fanVals[i]
			} else {
				vals := s.path.Values(rec)
				if len(vals) == 0 {
					return nil, fmt.Errorf("%s: %w", s.path.text, errMissing)
				}
				v = vals[0]
			}
			str, ok := scalar(v)
			if !ok || str == "" {
				return nil, fmt.Errorf("%s: %w", s.path.text, errMissing)
			}
			if s.filter != "" {
				var err error
				if str, err = filters[s.filter](str); err != nil {
					return nil, err
				}
			}
			b.WriteString(str)
		}
		out = append(out, b.String())
	}
	return out, nil
}

// Match reports whether s is what the template would render from rec if
// every placeholder whose field rec lacks held some value. Literals and the
// placeholders rec fills must match exactly; a placeholder rec cannot fill
// matches one non-empty run with no ':' or '/', so it stands for one ARN
// field or name, never for several. A template that fans out, a missing
// placeholder behind a filter, or a template that is one missing
// placeholder (a whole ARN from a field) never matches: s alone would not
// say which kind of resource it is.
func (t *Template) Match(rec *cloudtrail.Record, s string) bool {
	if t.fan != "" || (len(t.segs) == 1 && t.segs[0].path != nil && len(t.segs[0].path.Values(rec)) == 0) {
		return false
	}
	rest := s
	for _, sg := range t.segs {
		if sg.path == nil {
			var ok bool
			if rest, ok = strings.CutPrefix(rest, sg.lit); !ok {
				return false
			}
			continue
		}
		if vals := sg.path.Values(rec); len(vals) > 0 {
			str, ok := scalar(vals[0])
			if !ok || str == "" {
				return false
			}
			if sg.filter != "" {
				var err error
				if str, err = filters[sg.filter](str); err != nil {
					return false
				}
			}
			if rest, ok = strings.CutPrefix(rest, str); !ok {
				return false
			}
			continue
		}
		if sg.filter != "" {
			return false
		}
		n := strings.IndexAny(rest, ":/")
		if n < 0 {
			n = len(rest)
		}
		if n == 0 {
			return false
		}
		rest = rest[n:]
	}
	return rest == ""
}

func scalar(v any) (string, bool) {
	switch x := v.(type) {
	case string:
		return x, true
	case float64:
		return strconv.FormatFloat(x, 'f', -1, 64), true
	case bool:
		return strconv.FormatBool(x), true
	}
	return "", false
}

// Built is one row's worth of facts the rules extracted from a record.
type Built struct {
	EntityType string
	Action     string // the event's action, or the row's override
	Subject    string
	// IAMPath is the subject's IAM path when the record gives it.
	IAMPath string
	Changes []timeline.Changed
	Related []string
}

// Build applies a change rule to a record. It returns one Built per subject,
// and an error for each row rule whose subject could not be filled (the
// caller counts these; nothing is guessed). h makes the hints stored for
// secret values; with a nil h a secret value is recorded as not in the log.
func (e *Event) Build(rec *cloudtrail.Record, h *secret.Hinter) ([]Built, []error) {
	var out []Built
	var errs []error
	for _, r := range e.Rows {
		if (r.When != nil && !r.When.matches(r.When.field.Values(rec))) || (r.FailedOnly && rec.ErrorCode == "") {
			continue
		}
		action := e.Action
		if r.Action != "" {
			action = r.Action
		}
		subjects, err := r.Subject.render(rec)
		if err != nil {
			errs = append(errs, fmt.Errorf("%s subject: %w", r.EntityType, err))
			continue
		}
		changes, err := r.changes(rec, e.set, h)
		if err != nil {
			errs = append(errs, fmt.Errorf("%s change: %w", r.EntityType, err))
			continue
		}
		var related []string
		for i := range r.Related {
			rel, err := r.Related[i].render(rec)
			if err == nil {
				related = append(related, rel...)
			}
		}
		for _, s := range subjects {
			et := r.EntityType
			if r.RefineEntityType {
				et = e.set.refine(s, et)
			}
			out = append(out, Built{EntityType: et, Action: action, Subject: s, Changes: changes, Related: related, IAMPath: r.Subject.path(rec)})
		}
	}
	return out, errs
}

// path reads the subject's IAM path from the record: a string that starts
// and ends with "/", or "".
func (sb *Subject) path(rec *cloudtrail.Record) string {
	if sb.iamPath == nil {
		return ""
	}
	vals := sb.iamPath.Values(rec)
	if len(vals) != 1 {
		return ""
	}
	p, ok := vals[0].(string)
	if !ok || !strings.HasPrefix(p, "/") || !strings.HasSuffix(p, "/") {
		return ""
	}
	return p
}

func (sb *Subject) render(rec *cloudtrail.Record) ([]string, error) {
	if sb.ArnField != "" {
		p, _ := ParsePath(sb.ArnField) // validated at load
		if vals := p.Values(rec); len(vals) == 1 {
			if s, ok := vals[0].(string); ok && strings.HasPrefix(s, "arn:") {
				return []string{s}, nil
			}
		}
	}
	out, err := sb.tmpl.Render(rec)
	if err != nil && sb.fallback != nil {
		return sb.fallback.Render(rec)
	}
	return out, err
}

// BuildForResource builds the rows of a failed call whose record cannot
// name its subject (AccessDenied records carry no requestParameters) for
// the one resource arn its error message names. Only a row rule whose
// subject template, filled from what the record does carry, fits arn gets
// a row (Template.Match); its changes are those whose path the record can
// still fill, with their values unknown. It returns nothing when no row
// rule fits.
func (e *Event) BuildForResource(rec *cloudtrail.Record, arn string, h *secret.Hinter) []Built {
	var out []Built
	for _, r := range e.Rows {
		if (r.When != nil && !r.When.matches(r.When.field.Values(rec))) || (r.FailedOnly && rec.ErrorCode == "") {
			continue
		}
		if !r.Subject.tmpl.Match(rec, arn) && (r.Subject.fallback == nil || !r.Subject.fallback.Match(rec, arn)) {
			continue
		}
		action := e.Action
		if r.Action != "" {
			action = r.Action
		}
		changes, _ := r.changesOf(rec, e.set, h, true) // lenient: never fails
		et := r.EntityType
		if r.RefineEntityType {
			et = e.set.refine(arn, et)
		}
		out = append(out, Built{EntityType: et, Action: action, Subject: arn, Changes: changes})
	}
	return out
}

func (r *Row) changes(rec *cloudtrail.Record, s *Set, h *secret.Hinter) ([]timeline.Changed, error) {
	return r.changesOf(rec, s, h, false)
}

// changesOf fills the row's changes. lenient skips a change whose path the
// record cannot fill, instead of failing the row.
func (r *Row) changesOf(rec *cloudtrail.Record, s *Set, h *secret.Hinter, lenient bool) ([]timeline.Changed, error) {
	p := s.SecretHint
	if len(r.Changes) == 0 {
		return nil, nil
	}
	if r.known != nil {
		for k := range rec.RequestParameters {
			if !r.known[k] {
				return nil, nil // a setting no change names: only "something changed"
			}
		}
	}
	out := make([]timeline.Changed, 0, len(r.Changes))
	for _, c := range r.Changes {
		if c.When != nil && !c.When.matches(c.When.field.Values(rec)) {
			continue
		}
		paths, err := c.path.Render(rec)
		if err != nil && lenient {
			continue
		}
		if err != nil {
			return nil, err
		}
		ch := timeline.Changed{Path: paths[0], Op: c.Op, Secret: c.secret}
		switch {
		case c.Cleared:
			ch.After, ch.AfterKnown = json.RawMessage("null"), true
		case c.Value != nil:
			ch.After, ch.AfterKnown = c.Value, true
		case c.after != nil:
			if vals := c.after.Values(rec); len(vals) > 0 {
				v := any(vals)
				if !c.after.FansOut() {
					v = vals[0]
				}
				b, err := json.Marshal(v)
				if err != nil {
					return nil, fmt.Errorf("after %s", c.After) // the value may be a secret: not in the error
				}
				switch {
				case h.Verbatim():
					// Redaction is off (ingest --no-redact): the value is
					// stored as the record carries it, and is not a hint.
					ch.Secret = false
				case c.secret:
					b = hint(b, p, h)
				case s.pathNamesSecret(ch.Path) && !isBool(b):
					// Only a string or a number is hinted; an object or
					// list is not recorded (a hint of its JSON could show
					// a nested secret's edges).
					ch.Secret = true
					if b[0] == '{' || b[0] == '[' {
						b = nil
					} else {
						b = hint(b, p, h)
					}
				case s.holdsSecret(v):
					// An object or list value with a secret field at
					// any depth (a response's
					// pendingModifiedValues.masterUserPassword) is not
					// recorded at all: a hint of its JSON could show
					// the secret's edges.
					ch.Secret, b = true, nil
				default:
					// The same redaction a record's stored copy gets:
					// fields named like secrets, name/value pairs with a
					// secret name (a tag named db_password), JSON inside
					// strings, and values shaped like secrets.
					b, _ = s.RedactValue(b, h)
				}
				ch.After, ch.AfterKnown = b, b != nil
			}
		}
		out = append(out, ch)
	}
	return out, nil
}

// isBool reports whether a JSON value is true or false: a flag such as
// passwordResetRequired is not a secret, whatever its name holds.
func isBool(b []byte) bool { return string(b) == "true" || string(b) == "false" }

// pathNamesSecret reports whether a change's path, as filled from the
// record, ends in a field the record redaction treats as secret (a path
// filled with a tag's key, tags.db_password).
func (s *Set) pathNamesSecret(path string) bool {
	if path == "" {
		return false
	}
	last := path
	if i := strings.LastIndexByte(path, '.'); i >= 0 {
		last = path[i+1:]
	}
	return s.keyKind(last) != keepField
}

// holdsSecret reports whether a value read from a record is an object, or a
// list holding one, with a key that names a secret field at any depth.
func (s *Set) holdsSecret(v any) bool {
	switch x := v.(type) {
	case map[string]any:
		for k, e := range x {
			if s.NamesSecret(k) || s.holdsSecret(e) {
				return true
			}
		}
	case []any:
		for _, e := range x {
			if s.holdsSecret(e) {
				return true
			}
		}
	}
	return false
}

// hint replaces a secret value (as JSON) with its stored hint, or returns
// nil when the value is not recorded: no hinter, or a placeholder the source
// wrote in place of a secret it withheld. A string is hinted as its text,
// anything else as its compact JSON.
func hint(raw json.RawMessage, p *secret.Policy, h *secret.Hinter) json.RawMessage {
	var v string
	if json.Unmarshal(raw, &v) != nil {
		v = string(raw)
	}
	if h == nil || p.Withheld(v) {
		return nil
	}
	b, _ := json.Marshal(h.Hint(v, p)) // a struct of strings and ints always marshals
	return b
}

// sfnBase returns a state machine ARN without its version or alias
// qualifier. Any other value is returned as is.
func sfnBase(arn string) (string, error) {
	parts := strings.Split(arn, ":")
	if len(parts) == 8 && parts[0] == "arn" && parts[2] == "states" && parts[5] == "stateMachine" {
		return strings.Join(parts[:7], ":"), nil
	}
	return arn, nil
}
