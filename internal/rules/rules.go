// Package rules holds the reviewed rule set that decides which CloudTrail
// calls are changes (docs/adr/0003-entity-change-timeline.md, "Which calls are changes"). The rules are data
// (aws_cloudtrail.json, reviewed like code); this package only loads,
// validates and evaluates them.
//
// For every eventSource and eventName the rule set says whether the call is a
// change, its normalized action, which record fields give the subject, the
// related entities and the new values, and so whether it starts or ends a
// lifetime (action create or delete). Calls the rule set does not list are
// not guessed at: the normalizer counts them as unclassified, and keeps a
// successful management write as a row of entity type NoRuleEntityType that
// says only who made which call on which resource (docs/adr/0011). Calls the
// reviewed ignore list names are counted and dropped.
package rules

import (
	"bytes"
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"regexp"
	"slices"
	"sort"
	"strings"
	"unicode"

	"github.com/LuD1161/SimpleChange/internal/entitykey"
	"github.com/LuD1161/SimpleChange/internal/secret"
	"github.com/LuD1161/SimpleChange/internal/timeline"
)

//go:embed aws_cloudtrail.json
var awsCloudTrail []byte

// Set is a loaded, validated rule set.
type Set struct {
	Source      string                `json:"source"`
	Version     int                   `json:"version"`
	EntityTypes map[string]EntityType `json:"entity_types"`
	Events      []*Event              `json:"events"`
	// VersionSuffix lets an event rule listed by its base name match the
	// names a service logs with an API version appended.
	VersionSuffix *VersionSuffix `json:"event_name_version_suffix,omitempty"`
	// ReadOnlyPrefixes name reads, for records that lack the readOnly flag
	// (older CloudTrail records): an unlisted call whose name starts with
	// one of them is counted as a read, not as an unclassified write.
	ReadOnlyPrefixes []string `json:"read_only_name_prefixes,omitempty"`
	// ReadNamePrefixes name reads whatever the readOnly flag says: an
	// unlisted call whose name starts with one of them is counted as a
	// read even when its record says readOnly false. AWS marks a few such
	// calls (List..., Describe...) as writes although they change nothing;
	// by AWS's own naming rules a List or Describe call never does.
	ReadNamePrefixes []string `json:"read_name_prefixes,omitempty"`
	// Ignored are writes with no rule that are known noise: agent heartbeats
	// and inventory reports that change no configuration and arrive in
	// volume. They are counted and never written, not even as a no-rule
	// row. Each entry is reviewed like a rule and says why.
	Ignored []*Ignore `json:"ignored_calls,omitempty"`
	// SecretFields are record field names whose values are secrets. A
	// change that takes its new value from such a field (or whose path
	// names one) stores a hint in place of the value (SecretHint); no
	// condition may test one. A row never holds the secret itself.
	SecretFields []string `json:"secret_fields"`
	// SecretHint says how much of a secret value a hint shows. Without it
	// a hint shows the length and fingerprint only.
	SecretHint *secret.Policy `json:"secret_hint,omitempty"`
	// RawRecord says how the copy of a record kept with its rows is redacted
	// and capped (Set.RawRecord). Without it the copy is still redacted
	// (secret fields) and capped at DefaultRawMaxBytes.
	RawPolicy *RawRecordPolicy `json:"raw_record,omitempty"`

	// NormalizerVersion is written on every row. It joins the declared
	// version with a hash of the rule file, so any edit to the rules changes
	// it even if nobody bumps the version number.
	NormalizerVersion string `json:"-"`

	byKey  map[[2]string]*Event
	ignore map[[2]string]int // index into Ignored
	suffix *regexp.Regexp
	// byArnResource maps "service:resource type" to the entity type that
	// declares it (EntityType.ArnResource).
	byArnResource map[string]string
}

// VersionSuffix is the API version some services append to event names
// (Lambda logs UpdateFunctionCode as UpdateFunctionCode20150331v2). Pattern
// matches the suffix; it is anchored at the end of the name.
type VersionSuffix struct {
	Sources []string `json:"sources"`
	Pattern string   `json:"pattern"`
}

// EntityType declares an entity type and every stream (event class) that can
// write any of its paths. Coverage for an entity counts only when all of its
// streams are covered.
type EntityType struct {
	Summary string   `json:"summary"`
	Streams []string `json:"streams"`
	// ArnResource, "service:resource type" (ec2:instance), names this type's
	// subjects. A row with refine_entity_type takes this type when its
	// subject has that service and resource type, so a call that names
	// resources of several types (CreateTags) agrees with the call that
	// created each one.
	ArnResource string `json:"arn_resource,omitempty"`
	// CreateDefaults describes, by path, the documented value the service
	// gives a path a create does not set, when that value is not "empty"
	// (a new S3 bucket's owner ACL). The before of the next change is still
	// known from the create, and shown as this default.
	CreateDefaults map[string]string `json:"create_defaults,omitempty"`
	// Key says what a subject of this type is, and so how its entity key is
	// built: an ARN (KeyARN, the default) or an IAM access key id
	// (KeyAccessKeyID), for a noun that has an ID and a lifetime of its own
	// but no ARN.
	Key string `json:"key,omitempty"`
}

// Ignore names one write that is dropped without a row (Set.Ignored).
type Ignore struct {
	EventSource string `json:"event_source"`
	EventName   string `json:"event_name"`
	Why         string `json:"why"`
	// User marks a call the deployment's config added (WithIgnored), not
	// the reviewed rule set.
	User bool `json:"-"`
}

// NoRuleEntityType is the entity type of a row the normalizer writes for a
// successful management write that has no rule: the row keeps the time,
// the caller, the call and any resource the record names, and says nothing
// about what changed. A rule set that does not declare it writes no such
// rows (KeepsNoRule).
const NoRuleEntityType = "no_rule"

// NoRuleNamespace is the ARN service of a no-rule row's subject when the
// record names no resource: arn:<partition>:simplechange:<region>:<account>:
// no-rule/<eventSource>/<eventName>. It is not an AWS service, so such a
// subject never shares a key with a real resource, and every unlisted call
// of one name in one account and region reads as one entity.
const NoRuleNamespace = "simplechange"

// KeepsNoRule reports whether the rule set declares NoRuleEntityType, and so
// whether a write with no rule is kept as a row.
func (s *Set) KeepsNoRule() bool {
	_, ok := s.EntityTypes[NoRuleEntityType]
	return ok
}

// Subject kinds (EntityType.Key).
const (
	KeyARN         = "arn"
	KeyAccessKeyID = "access_key_id"
)

// EntityKey builds the entity key of a subject of the given entity type.
func (s *Set) EntityKey(entityType, subject string) (string, error) {
	if s.EntityTypes[entityType].Key == KeyAccessKeyID {
		return entitykey.AccessKey(subject)
	}
	return entitykey.AWS(subject)
}

// Event is the rule for one API call.
type Event struct {
	EventSource string `json:"event_source"`
	EventName   string `json:"event_name"`
	Change      bool   `json:"change"`
	Action      string `json:"action,omitempty"`
	Why         string `json:"why,omitempty"`
	Rows        []*Row `json:"rows,omitempty"`
	// Ignorable lets a deployment's config add the call to its ignore list
	// although it has a rule (ignored_calls.add): a call that records runs
	// rather than configuration, such as starting a workflow, whose volume
	// can drown everything else.
	Ignorable bool `json:"ignorable,omitempty"`

	set *Set
}

// Row says how to build one timeline row (one subject, or one per element
// when the subject template fans out over a list).
type Row struct {
	EntityType string    `json:"entity_type"`
	Subject    Subject   `json:"subject"`
	Changes    []*Change `json:"changes,omitempty"`
	Related    []Subject `json:"related,omitempty"`
	// RefineEntityType picks the entity type from the subject's ARN when
	// an entity type declares it (EntityType.ArnResource).
	RefineEntityType bool `json:"refine_entity_type,omitempty"`
	// When, if set, limits the row to records that match; Action, if set,
	// replaces the event's action for this row (DeleteFunction with a
	// qualifier deletes one version, not the function).
	When   *When  `json:"when,omitempty"`
	Action string `json:"action,omitempty"`
	// FailedOnly limits the row to failed calls (the record has an
	// errorCode). A failed call changes nothing, so such a row only records
	// the attempt where the call's own noun cannot be named: a failed access
	// key call with no key id is recorded on the key's user.
	FailedOnly bool `json:"failed_only,omitempty"`
	// KnownRequestKeys, if set, makes the row's changes all or nothing.
	// It lists the top-level request parameters that are not settings (the
	// function's name, a revision id). Together with each top-level
	// requestParameters field a change's when names, they are every key
	// the changes account for. A record whose request holds any other key
	// changed a setting no change names: the row then gets no changes and
	// says only that the entity changed (timeline.AnyPath), so no earlier
	// value is wrongly kept as known.
	KnownRequestKeys []string `json:"known_request_keys,omitempty"`

	known map[string]bool
}

// Subject builds an ARN from a template. ArnField names a record field that
// may already hold a full ARN (Lambda function names, trail names); when it
// does, that ARN is used as is. Fallback is used when the template cannot be
// filled.
type Subject struct {
	Template string `json:"template"`
	ArnField string `json:"arn_field,omitempty"`
	Fallback string `json:"fallback,omitempty"`
	// IAMPath names a record field holding the IAM path of the subject
	// (a create response's role.path, user.path or group.path). The subject stays
	// name-only, as every later call names it; the path is kept on the row
	// so the reader can give the lifetime its full ARN.
	IAMPath string `json:"iam_path,omitempty"`

	tmpl, fallback *Template
	iamPath        *Path
}

// Change is one changed path. Exactly one of After (a record field holding
// the new value), Cleared (the call removes the value) or Value (a fixed new
// value, such as logging=false for StopLogging) gives the new value; with
// none of them the new value is not in the log (after_known=false).
type Change struct {
	Path    string          `json:"path"`
	Op      string          `json:"op,omitempty"`
	After   string          `json:"after,omitempty"`
	Cleared bool            `json:"cleared,omitempty"`
	Value   json.RawMessage `json:"value,omitempty"`
	// When, if set, limits the change to records where a field holds a
	// given value; other records of the event do not make this change.
	When *When `json:"when,omitempty"`
	// Secret marks the new value as a secret although no field it names is
	// in secret_fields (a map of environment variables, say): the row
	// stores a hint, as for a secret field.
	Secret bool `json:"secret,omitempty"`

	path  *Template
	after *Path
	// secret is Secret, or the path or the after field names a secret field.
	secret bool
}

// When is a condition on one record field: Field (a path such as
// requestParameters.setAsDefault) must hold exactly Equals, or, with
// Exists, must be present (true) or absent (false). A missing field does
// not match Equals.
type When struct {
	Field  string          `json:"field"`
	Equals json.RawMessage `json:"equals,omitempty"`
	Exists *bool           `json:"exists,omitempty"`

	field  *Path
	equals any
}

func (w *When) compile() error {
	var err error
	if w.field, err = ParsePath(w.Field); err != nil {
		return fmt.Errorf("when: %w", err)
	}
	if w.field.FansOut() {
		return errors.New("when: the field may not fan out")
	}
	if (w.Equals == nil) == (w.Exists == nil) {
		return errors.New("when: give exactly one of equals and exists")
	}
	if w.Exists != nil {
		return nil
	}
	return json.Unmarshal(w.Equals, &w.equals) // already checked to be JSON by the decoder
}

// matches reports whether the record's field holds the value, or is
// present or absent as the condition says.
func (w *When) matches(vals []any) bool {
	if w.Exists != nil {
		present := len(vals) > 0 && vals[0] != nil
		return present == *w.Exists
	}
	if len(vals) != 1 {
		return false
	}
	// Normalise numbers and nested values through JSON before comparing.
	b, err := json.Marshal(vals[0])
	if err != nil {
		return false
	}
	var got any
	if json.Unmarshal(b, &got) != nil {
		return false
	}
	return reflect.DeepEqual(got, w.equals)
}

// Default returns the AWS CloudTrail rule set built into the binary.
func Default() (*Set, error) { return Load(awsCloudTrail) }

// MustDefault is Default for callers that run after the rule set's own tests.
func MustDefault() *Set {
	s, err := Default()
	if err != nil {
		panic(err)
	}
	return s
}

// ErrInvalid wraps every validation error.
var ErrInvalid = errors.New("rules: invalid rule set")

// Load parses and validates a rule set.
func Load(data []byte) (*Set, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var s Set
	if err := dec.Decode(&s); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalid, err)
	}
	if err := s.compile(); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalid, err)
	}
	sum := sha256.Sum256(data)
	s.NormalizerVersion = fmt.Sprintf("%s/v%d+%s", s.Source, s.Version, hex.EncodeToString(sum[:])[:12])
	return &s, nil
}

func (s *Set) compile() error {
	if s.Source == "" || s.Version < 1 {
		return errors.New("source and version (>= 1) are required")
	}
	if len(s.SecretFields) == 0 {
		return errors.New("secret_fields is required: rules must not record secrets")
	}
	if s.SecretHint == nil {
		s.SecretHint = &secret.Policy{}
	}
	if err := s.SecretHint.Validate(); err != nil {
		return err
	}
	if s.RawPolicy == nil {
		s.RawPolicy = &RawRecordPolicy{}
	}
	if err := s.RawPolicy.validate(); err != nil {
		return err
	}
	s.byArnResource = map[string]string{}
	for name, et := range s.EntityTypes {
		if len(et.Streams) == 0 {
			return fmt.Errorf("entity type %s declares no streams", name)
		}
		switch et.Key {
		case "", KeyARN, KeyAccessKeyID:
		default:
			return fmt.Errorf("entity type %s: key %q is not %s or %s", name, et.Key, KeyARN, KeyAccessKeyID)
		}
		if et.ArnResource != "" {
			if prev, dup := s.byArnResource[et.ArnResource]; dup {
				return fmt.Errorf("entity types %s and %s both declare arn_resource %s", prev, name, et.ArnResource)
			}
			s.byArnResource[et.ArnResource] = name
		}
	}
	if v := s.VersionSuffix; v != nil {
		if len(v.Sources) == 0 || v.Pattern == "" {
			return errors.New("event_name_version_suffix: needs sources and a pattern")
		}
		re, err := regexp.Compile("^(.+?)(?:" + v.Pattern + ")$")
		if err != nil {
			return fmt.Errorf("event_name_version_suffix: %w", err)
		}
		s.suffix = re
	}
	s.ignore = make(map[[2]string]int, len(s.Ignored))
	for i, ig := range s.Ignored {
		k := [2]string{ig.EventSource, ig.EventName}
		if ig.EventSource == "" || ig.EventName == "" || ig.Why == "" {
			return errors.New("an ignored call needs event_source, event_name and why")
		}
		if _, dup := s.ignore[k]; dup {
			return fmt.Errorf("ignored call %s %s is listed twice", k[0], k[1])
		}
		s.ignore[k] = i
	}
	s.byKey = map[[2]string]*Event{}
	for _, e := range s.Events {
		k := [2]string{e.EventSource, e.EventName}
		if e.EventSource == "" || e.EventName == "" {
			return errors.New("an event rule lacks event_source or event_name")
		}
		if s.byKey[k] != nil {
			return fmt.Errorf("%s %s is listed twice", k[0], k[1])
		}
		if _, ign := s.ignore[k]; ign {
			return fmt.Errorf("%s %s has a rule and is ignored", k[0], k[1])
		}
		s.byKey[k] = e
		if err := e.compile(s); err != nil {
			return fmt.Errorf("%s %s: %w", k[0], k[1], err)
		}
	}
	return nil
}

func (e *Event) compile(s *Set) error {
	e.set = s
	if !e.Change {
		if e.Action != "" || len(e.Rows) > 0 {
			return errors.New("a non-change has no action or rows")
		}
		if e.Why == "" {
			return errors.New("a non-change needs a why")
		}
		return nil
	}
	if !slices.Contains(timeline.Actions, e.Action) {
		return fmt.Errorf("action %q is not one of %v", e.Action, timeline.Actions)
	}
	if len(e.Rows) == 0 {
		return errors.New("a change needs at least one row")
	}
	for _, r := range e.Rows {
		if _, ok := s.EntityTypes[r.EntityType]; !ok {
			return fmt.Errorf("entity type %q is not declared", r.EntityType)
		}
		if r.Action != "" && !slices.Contains(timeline.Actions, r.Action) {
			return fmt.Errorf("row action %q is not one of %v", r.Action, timeline.Actions)
		}
		if r.When != nil {
			if err := s.notSecret(r.When.Field); err != nil {
				return err
			}
			if err := r.When.compile(); err != nil {
				return fmt.Errorf("row: %w", err)
			}
		}
		if err := r.Subject.compile(); err != nil {
			return fmt.Errorf("subject: %w", err)
		}
		for i := range r.Related {
			if err := r.Related[i].compile(); err != nil {
				return fmt.Errorf("related: %w", err)
			}
		}
		if len(r.KnownRequestKeys) > 0 {
			r.known = map[string]bool{}
			for _, k := range r.KnownRequestKeys {
				r.known[k] = true
			}
			for _, c := range r.Changes {
				if c.When != nil {
					if k, ok := strings.CutPrefix(c.When.Field, "requestParameters."); ok && !strings.ContainsAny(k, ".[") {
						r.known[k] = true
					}
				}
			}
		}
		for _, c := range r.Changes {
			if err := c.compile(); err != nil {
				return fmt.Errorf("change %q: %w", c.Path, err)
			}
			c.secret = c.Secret || s.NamesSecret(c.After) || s.NamesSecret(c.Path)
			if c.When != nil {
				if err := s.notSecret(c.When.Field); err != nil {
					return fmt.Errorf("change %q: %w", c.Path, err)
				}
			}
		}
	}
	return nil
}

func (sb *Subject) compile() error {
	var err error
	if sb.tmpl, err = ParseTemplate(sb.Template); err != nil {
		return err
	}
	if sb.Fallback != "" {
		if sb.fallback, err = ParseTemplate(sb.Fallback); err != nil {
			return err
		}
	}
	if sb.ArnField != "" {
		if _, err := ParsePath(sb.ArnField); err != nil {
			return err
		}
	}
	if sb.IAMPath != "" {
		if sb.iamPath, err = ParsePath(sb.IAMPath); err != nil {
			return err
		}
	}
	return nil
}

func (c *Change) compile() error {
	var err error
	if c.path, err = ParseTemplate(c.Path); err != nil {
		return err
	}
	if c.path.FansOut() {
		return errors.New("a path may not fan out")
	}
	switch c.Op {
	case "", timeline.OpSet, timeline.OpAdd, timeline.OpRemove:
	default:
		return fmt.Errorf("op %q is not set, add or remove", c.Op)
	}
	n := 0
	if c.After != "" {
		n++
		if c.after, err = ParsePath(c.After); err != nil {
			return err
		}
	}
	if c.Cleared {
		n++
	}
	if c.Value != nil {
		n++ // the decoder has already checked it is JSON
	}
	if n > 1 {
		return errors.New("use at most one of after, cleared and value")
	}
	if c.When != nil {
		return c.When.compile()
	}
	return nil
}

// NamesSecret reports whether a path or field name names a secret field.
// Loading makes every change on such a field store a hint, not the value;
// readers use it as a second check before they print a stored value.
func (s *Set) NamesSecret(path string) bool { return s.notSecret(path) != nil }

// notSecret rejects a field path or template that names a secret field.
func (s *Set) notSecret(path string) error {
	for _, seg := range strings.FieldsFunc(path, func(r rune) bool {
		return r != '_' && !unicode.IsLetter(r) && !unicode.IsDigit(r)
	}) {
		ns := normKey(seg)
		for _, f := range s.SecretFields {
			if ns == normKey(f) {
				return fmt.Errorf("%q names the secret field %q: a condition may not test a secret", path, f)
			}
		}
	}
	return nil
}

// Lookup returns the rule for one call, or nil when the rule set does not
// list it. For a source with an API-version suffix, a name with the suffix
// finds the rule listed by its base name.
func (s *Set) Lookup(eventSource, eventName string) *Event {
	if e := s.byKey[[2]string{eventSource, eventName}]; e != nil {
		return e
	}
	if s.suffix == nil || !slices.Contains(s.VersionSuffix.Sources, eventSource) {
		return nil
	}
	if m := s.suffix.FindStringSubmatch(eventName); m != nil {
		return s.byKey[[2]string{eventSource, m[1]}]
	}
	return nil
}

// IsIgnored reports whether the call is on the ignore list.
func (s *Set) IsIgnored(eventSource, eventName string) bool {
	_, ok := s.ignore[[2]string{eventSource, eventName}]
	return ok
}

// IgnoredIndex returns the call's position in Ignored, so a caller can
// count ignored calls by name with a fixed array instead of a map.
func (s *Set) IgnoredIndex(eventSource, eventName string) (int, bool) {
	i, ok := s.ignore[[2]string{eventSource, eventName}]
	return i, ok
}

// IgnoredNames returns "eventSource/eventName" for each entry of Ignored,
// in order (IgnoredIndex).
func (s *Set) IgnoredNames() []string {
	names := make([]string, len(s.Ignored))
	for i, ig := range s.Ignored {
		names[i] = ig.EventSource + "/" + ig.EventName
	}
	return names
}

// Call names one CloudTrail call, for a deployment's changes to the ignore
// list (WithIgnored).
type Call struct {
	EventSource string `json:"event_source"`
	EventName   string `json:"event_name"`
	// Why is optional: it is shown with the call on the not-stored list.
	Why string `json:"why,omitempty"`
}

// UserIgnoreWhy is the reason shown for a call the deployment's config
// added to the ignore list without one.
const UserIgnoreWhy = "Ignored by this deployment's config file (ignored_calls.add)."

// WithIgnored returns a copy of the set whose ignore list has add appended
// and keep removed, for a deployment that wants more or less noise left
// out than the reviewed list. Calls that have a detailed rule cannot be
// added, unless the rule is Ignorable: ignoring them would hide changes the
// rule records. Adding a call
// already ignored, or keeping one that is not, changes nothing and is
// returned as a note, so a config written for another rule-set version
// still loads. The copy keeps NormalizerVersion: the rows of the calls it
// still writes are the same.
func (s *Set) WithIgnored(add, keep []Call) (*Set, []string, error) {
	if len(add) == 0 && len(keep) == 0 {
		return s, nil, nil
	}
	var notes []string
	drop := map[[2]string]bool{}
	for _, c := range keep {
		k := [2]string{c.EventSource, c.EventName}
		if _, ok := s.ignore[k]; !ok {
			notes = append(notes, fmt.Sprintf("ignored_calls.keep: %s %s is not ignored by the rule set", k[0], k[1]))
			continue
		}
		drop[k] = true
	}
	list := make([]*Ignore, 0, len(s.Ignored)+len(add))
	for _, ig := range s.Ignored {
		if !drop[[2]string{ig.EventSource, ig.EventName}] {
			list = append(list, ig)
		}
	}
	for _, c := range add {
		k := [2]string{c.EventSource, c.EventName}
		if r := s.byKey[k]; r != nil && !r.Ignorable {
			return nil, nil, fmt.Errorf("ignored_calls.add: %s %s has a detailed rule; ignoring it would hide the changes it records", k[0], k[1])
		}
		if _, ok := s.ignore[k]; ok && !drop[k] {
			notes = append(notes, fmt.Sprintf("ignored_calls.add: %s %s is already ignored by the rule set", k[0], k[1]))
			continue
		}
		why := c.Why
		if why == "" {
			why = UserIgnoreWhy
		}
		list = append(list, &Ignore{EventSource: k[0], EventName: k[1], Why: why, User: true})
	}
	c := *s
	c.Ignored = list
	c.ignore = make(map[[2]string]int, len(list))
	for i, ig := range list {
		c.ignore[[2]string{ig.EventSource, ig.EventName}] = i
	}
	return &c, notes, nil
}

// InferredRead reports whether a call with no readOnly flag is a read by
// its name (ReadOnlyPrefixes).
func (s *Set) InferredRead(eventName string) bool {
	for _, p := range s.ReadOnlyPrefixes {
		if strings.HasPrefix(eventName, p) {
			return true
		}
	}
	return false
}

// ReadByName reports whether an unlisted call is a read by its name alone,
// whatever its readOnly flag says (ReadNamePrefixes).
func (s *Set) ReadByName(eventName string) bool {
	for _, p := range s.ReadNamePrefixes {
		if strings.HasPrefix(eventName, p) {
			return true
		}
	}
	return false
}

// CreateDefault returns the documented value a create of the entity type
// gives a path it does not set, or "" when that value is empty.
func (s *Set) CreateDefault(entityType, path string) string {
	return s.EntityTypes[entityType].CreateDefaults[path]
}

// refine returns the entity type a subject ARN declares, or def.
func (s *Set) refine(subject, def string) string {
	parts := strings.SplitN(subject, ":", 6)
	if len(parts) < 6 {
		return def
	}
	typ, _, _ := strings.Cut(parts[5], "/")
	if t, ok := s.byArnResource[parts[2]+":"+typ]; ok {
		return t
	}
	return def
}

// Streams returns the event classes an entity type declares.
func (s *Set) Streams(entityType string) []string {
	return s.EntityTypes[entityType].Streams
}

// Sorted returns the event rules ordered by source and name, for docs.
func (s *Set) Sorted() []*Event {
	out := slices.Clone(s.Events)
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].EventSource != out[j].EventSource {
			return out[i].EventSource < out[j].EventSource
		}
		return out[i].EventName < out[j].EventName
	})
	return out
}
