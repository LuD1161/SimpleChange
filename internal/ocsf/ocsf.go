// Package ocsf turns a CloudTrail record into an OCSF API Activity (class
// 6003) object wrapped in the backbone envelope (envelope.v1.json). It is the
// normalize step of design-v1 §5: sources → ... → normalizer → sec.events.v1
// (OCSF, keyed by entity). It maps every API call, reads included, because the
// backbone carries all of them and Core's declarative filter decides later
// what to keep.
//
// The mapping writes facts the record states and nothing more: the operation,
// the caller as the record names it, the status, the resource. It does not
// resolve a person or a before value; attribution and the timeline do that
// downstream from these events.
package ocsf

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"
	"unicode"

	"github.com/LuD1161/SimpleChange/internal/cloudtrail"
	"github.com/LuD1161/SimpleChange/internal/entitykey"
	"github.com/LuD1161/SimpleChange/internal/envelope"
	"github.com/LuD1161/SimpleChange/internal/ids"
	"github.com/LuD1161/SimpleChange/internal/normalize"
)

// Constants of the envelope and the OCSF class this normalizer emits.
const (
	Source        = "aws.cloudtrail"
	EnvelopeType  = "ocsf.api_activity"
	SchemaVersion = "1.0.0" // payload (OCSF API Activity) schema version
	OCSFVersion   = "1.3.0" // OCSF schema the payload follows

	classUID    = 6003
	className   = "API Activity"
	categoryUID = 6
	categoryNm  = "Application Activity"
)

// Options carries what the record itself does not: the tenant, when the event
// was observed, and how to mint the envelope id. NewID defaults to a UUIDv7
// generator; tests inject a deterministic one so snapshots are stable.
type Options struct {
	OrgID      string
	ObservedAt time.Time
	NewID      func() string
}

func (o Options) newID() string {
	if o.NewID != nil {
		return o.NewID()
	}
	return ids.New()
}

// FromRecord builds the envelope for one CloudTrail record. It errors only
// when no entity key can be derived: without one the event has no partition
// key and cannot go on the backbone.
func FromRecord(rec *cloudtrail.Record, opts Options) (envelope.Envelope, error) {
	if rec == nil {
		return envelope.Envelope{}, fmt.Errorf("ocsf: nil record")
	}
	// Reject the inputs that would make an invalid envelope. These are exactly
	// the schema's required-nonempty fields for this source; with them present,
	// and id/entity_key minted by ids.New and entitykey.*, every envelope this
	// builds satisfies envelope.v1.json (a test asserts that). We check here
	// rather than calling env.Validate per record so a backfill of millions of
	// events does not marshal and schema-validate on the hot path.
	switch {
	case opts.OrgID == "" || strings.IndexFunc(opts.OrgID, unicode.IsSpace) >= 0:
		// The schema's org_id is ^\S+$: non-empty and no whitespace.
		return envelope.Envelope{}, fmt.Errorf("ocsf: event %s: org id must be non-empty and whitespace-free, got %q", rec.EventID, opts.OrgID)
	case rec.EventID == "":
		return envelope.Envelope{}, fmt.Errorf("ocsf: record has no eventID")
	case rec.RecipientAccountID == "":
		return envelope.Envelope{}, fmt.Errorf("ocsf: event %s: no recipientAccountId for source_context", rec.EventID)
	case rec.AWSRegion == "":
		return envelope.Envelope{}, fmt.Errorf("ocsf: event %s: no awsRegion for source_context", rec.EventID)
	case rec.EventTime.IsZero():
		return envelope.Envelope{}, fmt.Errorf("ocsf: event %s: zero eventTime", rec.EventID)
	}
	key, err := EntityKey(rec)
	if err != nil {
		return envelope.Envelope{}, err
	}
	payload, err := json.Marshal(apiActivity(rec))
	if err != nil {
		return envelope.Envelope{}, fmt.Errorf("ocsf: marshal payload: %w", err)
	}
	id := opts.newID()
	if !ids.IsV7(id) {
		// Default ids.New always returns a UUIDv7; an injected NewID might not,
		// and the schema's id/correlation_id require the v7 form.
		return envelope.Envelope{}, fmt.Errorf("ocsf: event %s: id %q is not a UUIDv7", rec.EventID, id)
	}
	return envelope.Envelope{
		ID:            id,
		OrgID:         opts.OrgID,
		SourceContext: envelope.SourceContext{AccountID: rec.RecipientAccountID, Region: rec.AWSRegion},
		Source:        Source,
		SourceEventID: rec.EventID,
		Type:          EnvelopeType,
		SchemaVersion: SchemaVersion,
		EntityKey:     key,
		OccurredAt:    rec.EventTime.UTC().Format(time.RFC3339Nano),
		ObservedAt:    opts.ObservedAt.UTC().Format(time.RFC3339Nano),
		CorrelationID: id, // an event taken straight from a source starts its own chain
		Hops:          0,
		Payload:       payload,
	}, nil
}

// --- OCSF API Activity (6003) payload ---------------------------------------

type apiActivityObj struct {
	ActivityID   int            `json:"activity_id"`
	ActivityName string         `json:"activity_name"`
	CategoryUID  int            `json:"category_uid"`
	CategoryName string         `json:"category_name"`
	ClassUID     int            `json:"class_uid"`
	ClassName    string         `json:"class_name"`
	TypeUID      int            `json:"type_uid"`
	TypeName     string         `json:"type_name"`
	Time         int64          `json:"time"`
	SeverityID   int            `json:"severity_id"`
	Severity     string         `json:"severity"`
	StatusID     int            `json:"status_id"`
	Status       string         `json:"status"`
	StatusCode   string         `json:"status_code,omitempty"`
	StatusDetail string         `json:"status_detail,omitempty"`
	Actor        actor          `json:"actor"`
	API          api            `json:"api"`
	SrcEndpoint  *endpoint      `json:"src_endpoint,omitempty"`
	Cloud        cloud          `json:"cloud"`
	Resources    []resource     `json:"resources,omitempty"`
	Metadata     metadata       `json:"metadata"`
	Unmapped     map[string]any `json:"unmapped,omitempty"`
}

type actor struct {
	User      *user    `json:"user,omitempty"`
	Session   *session `json:"session,omitempty"`
	InvokedBy string   `json:"invoked_by,omitempty"`
	IDP       *idp     `json:"idp,omitempty"`
}

type user struct {
	UID        string `json:"uid,omitempty"`
	Name       string `json:"name,omitempty"`
	Type       string `json:"type,omitempty"`
	UIDAlt     string `json:"uid_alt,omitempty"` // the caller's ARN
	AccountUID string `json:"account_uid,omitempty"`
	CredUID    string `json:"credential_uid,omitempty"`
}

type session struct {
	UID         string `json:"uid,omitempty"` // role session name
	Issuer      string `json:"issuer,omitempty"`
	CreatedTime int64  `json:"created_time,omitempty"`
}

type idp struct {
	Name string `json:"name,omitempty"`
}

type api struct {
	Operation string   `json:"operation"`
	Service   svc      `json:"service"`
	Request   *request `json:"request,omitempty"`
	Version   string   `json:"version,omitempty"`
}

type svc struct {
	Name string `json:"name"`
}

type request struct {
	UID string `json:"uid,omitempty"`
}

type endpoint struct {
	IP     string `json:"ip,omitempty"`
	Domain string `json:"domain,omitempty"`
}

type cloud struct {
	Provider string   `json:"provider"`
	Region   string   `json:"region,omitempty"`
	Account  *account `json:"account,omitempty"`
}

type account struct {
	UID string `json:"uid"`
}

type resource struct {
	UID  string `json:"uid,omitempty"`
	Type string `json:"type,omitempty"`
}

type metadata struct {
	Product  product  `json:"product"`
	Version  string   `json:"version"`
	Profiles []string `json:"profiles"`
	UID      string   `json:"uid,omitempty"`
	LogName  string   `json:"log_name,omitempty"`
}

type product struct {
	Name       string `json:"name"`
	VendorName string `json:"vendor_name"`
	Version    string `json:"version"`
}

func apiActivity(rec *cloudtrail.Record) apiActivityObj {
	actID, actName := activity(rec)
	statID, stat := status(rec)
	o := apiActivityObj{
		ActivityID:   actID,
		ActivityName: actName,
		CategoryUID:  categoryUID,
		CategoryName: categoryNm,
		ClassUID:     classUID,
		ClassName:    className,
		TypeUID:      classUID*100 + actID,
		TypeName:     className + ": " + actName,
		Time:         rec.EventTime.UnixMilli(),
		SeverityID:   1,
		Severity:     "Informational",
		StatusID:     statID,
		Status:       stat,
		StatusCode:   rec.ErrorCode,
		StatusDetail: rec.ErrorMessage,
		Actor:        actorOf(rec),
		API: api{
			Operation: rec.EventName,
			Service:   svc{Name: rec.EventSource},
			Version:   rec.EventVersion,
		},
		Cloud: cloud{
			Provider: "AWS",
			Region:   rec.AWSRegion,
			Account:  accountOf(rec.RecipientAccountID),
		},
		Resources: resourcesOf(rec),
		Metadata: metadata{
			Product:  product{Name: "SimpleChange", VendorName: "Simplified Security", Version: SchemaVersion},
			Version:  OCSFVersion,
			Profiles: []string{"cloud"},
			UID:      rec.EventID,
			LogName:  "CloudTrail",
		},
		Unmapped: unmapped(rec),
	}
	if rec.RequestID != "" {
		o.API.Request = &request{UID: rec.RequestID}
	}
	if ep := endpointOf(rec); ep != nil {
		o.SrcEndpoint = ep
	}
	return o
}

// activity maps the call to an OCSF API Activity activity_id. A read is
// decided by the record's readOnly flag; a write by its verb.
func activity(rec *cloudtrail.Record) (int, string) {
	if rec.IsReadOnly() {
		return 2, "Read"
	}
	name := rec.EventName
	// Names whose verb prefix misleads: CreateTags/DeleteTags change the tags
	// of an existing resource (an Update), not a create or delete. The prefix
	// heuristic below is a fallback; readOnly above is the direct signal.
	switch name {
	case "CreateTags", "DeleteTags":
		return 3, "Update"
	}
	switch {
	case hasPrefix(name, "Create", "Run", "Register", "Allocate", "Generate"):
		return 1, "Create"
	case hasPrefix(name, "Delete", "Remove", "Deregister", "Terminate", "Revoke"):
		return 4, "Delete"
	case hasPrefix(name, "Update", "Modify", "Put", "Set", "Attach", "Detach", "Associate",
		"Disassociate", "Authorize", "Enable", "Disable", "Start", "Stop", "Tag", "Untag"):
		return 3, "Update"
	case hasPrefix(name, "Get", "List", "Describe", "Lookup", "Check"):
		// A write-classed verb would not reach here; a non-flagged read does.
		return 2, "Read"
	default:
		return 99, "Other"
	}
}

func status(rec *cloudtrail.Record) (int, string) {
	if rec.ErrorCode != "" {
		return 2, "Failure"
	}
	return 1, "Success"
}

func actorOf(rec *cloudtrail.Record) actor {
	a, _ := normalize.ActorOf(rec)
	ui := &rec.UserIdentity
	out := actor{InvokedBy: ui.InvokedBy}
	if a.IdentityProvider != "" {
		out.IDP = &idp{Name: a.IdentityProvider}
	}
	// A principal is present unless the caller is a bare AWSService.
	if ui.Type != "AWSService" && (ui.ARN != "" || ui.PrincipalID != "" || ui.UserName != "") {
		out.User = &user{
			UID:        ui.PrincipalID,
			Name:       firstNonEmpty(ui.UserName, a.AssertedIdentity, ui.ARN),
			Type:       ui.Type,
			UIDAlt:     ui.ARN,
			AccountUID: ui.AccountID,
			CredUID:    ui.AccessKeyID,
		}
	}
	if a.IssuerARN != "" || a.AssertedIdentity != "" {
		s := &session{UID: a.AssertedIdentity, Issuer: a.IssuerARN}
		if !a.SessionCreatedAt.IsZero() {
			s.CreatedTime = a.SessionCreatedAt.UnixMilli()
		}
		out.Session = s
	}
	return out
}

func accountOf(id string) *account {
	if id == "" {
		return nil
	}
	return &account{UID: id}
}

// endpointOf fills src_endpoint. CloudTrail puts a service domain (not an IP)
// in sourceIPAddress when a service made the call; that goes in domain, a real
// address in ip.
func endpointOf(rec *cloudtrail.Record) *endpoint {
	v := rec.SourceIPAddress
	if v == "" {
		return nil
	}
	if strings.HasSuffix(v, ".amazonaws.com") || strings.HasSuffix(v, ".aws.internal") {
		return &endpoint{Domain: v}
	}
	return &endpoint{IP: v}
}

func resourcesOf(rec *cloudtrail.Record) []resource {
	if len(rec.Resources) == 0 {
		return nil
	}
	out := make([]resource, 0, len(rec.Resources))
	for _, r := range rec.Resources {
		out = append(out, resource{UID: r.ARN, Type: r.Type})
	}
	return out
}

// unmapped carries the few record fields the OCSF object has no home for, so
// nothing the record states is silently dropped.
func unmapped(rec *cloudtrail.Record) map[string]any {
	m := map[string]any{}
	if rec.EventType != "" {
		m["eventType"] = rec.EventType
	}
	if rec.EventCategory != "" {
		m["eventCategory"] = rec.EventCategory
	}
	if rec.ManagementEvent != nil {
		m["managementEvent"] = *rec.ManagementEvent
	}
	if rec.ReadOnly != nil {
		m["readOnly"] = *rec.ReadOnly
	}
	if len(m) == 0 {
		return nil
	}
	return m
}

// --- entity key -------------------------------------------------------------

// EntityKey derives the envelope's partition key: the event's primary resource
// if the record names one, else the caller. It returns an error only when the
// record names no resource and no keyable caller.
func EntityKey(rec *cloudtrail.Record) (string, error) {
	if rec == nil {
		return "", fmt.Errorf("ocsf: nil record")
	}
	// 1. The record's own resources list is the most reliable primary resource.
	// Sort the ARNs first so the key does not depend on the order CloudTrail
	// happened to list the resources in: a partition key must be stable.
	arns := make([]string, 0, len(rec.Resources))
	for _, r := range rec.Resources {
		if r.ARN != "" {
			arns = append(arns, r.ARN)
		}
	}
	sort.Strings(arns)
	for _, a := range arns {
		if k, err := entitykey.AWS(a); err == nil {
			return k, nil
		}
	}
	// 2. An ARN the call returned or asked for, response before request.
	for _, m := range []map[string]any{rec.ResponseElements, rec.RequestParameters, rec.AdditionalEventData} {
		if k, ok := firstARNKey(m); ok {
			return k, nil
		}
	}
	// 3. Fall back to the caller: the role it assumed, else its own ARN, else
	// the access key that signed the call.
	a, _ := normalize.ActorOf(rec)
	for _, cand := range []string{a.IssuerARN, a.SourceIdentity} {
		if strings.HasPrefix(cand, "arn:") {
			if k, err := entitykey.AWS(cand); err == nil {
				return k, nil
			}
		}
	}
	if a.AccessKeyID != "" {
		if k, err := entitykey.AccessKey(a.AccessKeyID); err == nil {
			return k, nil
		}
	}
	return "", fmt.Errorf("ocsf: %s/%s (event %s): no entity key from resource or caller", rec.EventSource, rec.EventName, rec.EventID)
}

// firstARNKey walks a record map in a deterministic order (keys sorted at each
// level) and returns the entity key of the first value that is a valid ARN.
func firstARNKey(m map[string]any) (string, bool) {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		switch v := m[k].(type) {
		case string:
			if strings.HasPrefix(v, "arn:") {
				if key, err := entitykey.AWS(v); err == nil {
					return key, true
				}
			}
		case map[string]any:
			if key, ok := firstARNKey(v); ok {
				return key, true
			}
		case []any:
			for _, e := range v {
				if sub, ok := e.(map[string]any); ok {
					if key, ok := firstARNKey(sub); ok {
						return key, true
					}
				}
			}
		}
	}
	return "", false
}

func hasPrefix(s string, prefixes ...string) bool {
	for _, p := range prefixes {
		if strings.HasPrefix(s, p) {
			return true
		}
	}
	return false
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if v != "" {
			return v
		}
	}
	return ""
}
