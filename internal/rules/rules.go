// Package rules holds the reviewed rule set that decides which CloudTrail
// calls are changes (ADR-0002 "Which calls are changes"). The rules are data
// (aws_cloudtrail.json, reviewed like code); this package only loads,
// validates and evaluates them.
//
// For every eventSource and eventName the rule set says whether the call is a
// change, its normalized action, which record fields give the subject, the
// related entities and the new values, and so whether it starts or ends a
// lifetime (action create or delete). Calls the rule set does not list are
// not guessed at: the normalizer counts them as unclassified.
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
	"slices"
	"sort"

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

	// NormalizerVersion is written on every row. It joins the declared
	// version with a hash of the rule file, so any edit to the rules changes
	// it even if nobody bumps the version number.
	NormalizerVersion string `json:"-"`

	byKey map[[2]string]*Event
}

// EntityType declares an entity type and every stream (event class) that can
// write any of its paths. Coverage for an entity counts only when all of its
// streams are covered.
type EntityType struct {
	Summary string   `json:"summary"`
	Streams []string `json:"streams"`
}

// Event is the rule for one API call.
type Event struct {
	EventSource string `json:"event_source"`
	EventName   string `json:"event_name"`
	Change      bool   `json:"change"`
	Action      string `json:"action,omitempty"`
	Why         string `json:"why,omitempty"`
	Rows        []*Row `json:"rows,omitempty"`
}

// Row says how to build one timeline row (one subject, or one per element
// when the subject template fans out over a list).
type Row struct {
	EntityType string    `json:"entity_type"`
	Subject    Subject   `json:"subject"`
	Changes    []*Change `json:"changes,omitempty"`
	Related    []Subject `json:"related,omitempty"`
}

// Subject builds an ARN from a template. ArnField names a record field that
// may already hold a full ARN (Lambda function names, trail names); when it
// does, that ARN is used as is. Fallback is used when the template cannot be
// filled.
type Subject struct {
	Template string `json:"template"`
	ArnField string `json:"arn_field,omitempty"`
	Fallback string `json:"fallback,omitempty"`

	tmpl, fallback *Template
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

	path  *Template
	after *Path
}

// When is a condition on one record field: Field (a path such as
// requestParameters.setAsDefault) must hold exactly Equals. A missing field
// does not match.
type When struct {
	Field  string          `json:"field"`
	Equals json.RawMessage `json:"equals"`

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
	if w.Equals == nil {
		return errors.New("when: equals is required")
	}
	return json.Unmarshal(w.Equals, &w.equals) // already checked to be JSON by the decoder
}

// matches reports whether the record's field holds the value.
func (w *When) matches(vals []any) bool {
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
	for name, et := range s.EntityTypes {
		if len(et.Streams) == 0 {
			return fmt.Errorf("entity type %s declares no streams", name)
		}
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
		s.byKey[k] = e
		if err := e.compile(s); err != nil {
			return fmt.Errorf("%s %s: %w", k[0], k[1], err)
		}
	}
	return nil
}

func (e *Event) compile(s *Set) error {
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
		if err := r.Subject.compile(); err != nil {
			return fmt.Errorf("subject: %w", err)
		}
		for i := range r.Related {
			if err := r.Related[i].compile(); err != nil {
				return fmt.Errorf("related: %w", err)
			}
		}
		for _, c := range r.Changes {
			if err := c.compile(); err != nil {
				return fmt.Errorf("change %q: %w", c.Path, err)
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

// Lookup returns the rule for one call, or nil when the rule set does not
// list it.
func (s *Set) Lookup(eventSource, eventName string) *Event {
	return s.byKey[[2]string{eventSource, eventName}]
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
