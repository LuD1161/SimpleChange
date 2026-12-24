// Package cloudtrail parses CloudTrail records.
//
// The types are minimal hand-written structs. AGENTS.md prefers vendor SDK
// types, but no AWS SDK publishes a type for the CloudTrail record body: the
// SDK's cloudtrail.types.Event (LookupEvents) carries the record as an opaque
// JSON string (CloudTrailEvent), and the record format is documented only as
// prose (https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-event-reference-record-contents.html).
// Pulling the SDK in would add a large dependency and still leave this struct
// to write. Fields not listed here are ignored; request and response bodies
// stay generic maps because their shape depends on the API call.
package cloudtrail

import (
	"strings"
	"time"
)

// Record is one CloudTrail record.
type Record struct {
	EventVersion        string         `json:"eventVersion"`
	EventID             string         `json:"eventID"`
	EventTime           time.Time      `json:"eventTime"`
	EventSource         string         `json:"eventSource"`
	EventName           string         `json:"eventName"`
	EventType           string         `json:"eventType"`
	EventCategory       string         `json:"eventCategory"`
	AWSRegion           string         `json:"awsRegion"`
	RecipientAccountID  string         `json:"recipientAccountId"`
	ErrorCode           string         `json:"errorCode"`
	ErrorMessage        string         `json:"errorMessage"`
	ReadOnly            *bool          `json:"readOnly"`
	ManagementEvent     *bool          `json:"managementEvent"`
	UserIdentity        UserIdentity   `json:"userIdentity"`
	RequestParameters   map[string]any `json:"requestParameters"`
	ResponseElements    map[string]any `json:"responseElements"`
	AdditionalEventData map[string]any `json:"additionalEventData"`
	// ServiceEventDetails is the body of an AwsServiceEvent (eventType), a
	// change AWS made on its own rather than an API call.
	ServiceEventDetails map[string]any `json:"serviceEventDetails"`
	// SessionCredentialFromConsole is top-level since eventVersion 1.08 and
	// present only when true (as the string "true").
	SessionCredentialFromConsole string `json:"sessionCredentialFromConsole"`
	// UserAgent is the caller's user agent. Attribution reads it only as a
	// secondary console signal, for records older than eventVersion 1.08.
	UserAgent string `json:"userAgent"`
	// SourceIPAddress is the caller's apparent IP, or the AWS service domain
	// (for example autoscaling.amazonaws.com) when a service made the call.
	SourceIPAddress string `json:"sourceIPAddress,omitempty"`
	// RequestID is the service's own id for the request. The OCSF normalizer
	// carries it as the api.request.uid.
	RequestID string `json:"requestID,omitempty"`
	// Resources is CloudTrail's optional list of the resources a call touched,
	// present on many management events. The OCSF normalizer reads the first
	// entry as the event's primary resource.
	Resources []Resource `json:"resources,omitempty"`

	// Raw is the record's own JSON as it was read: the raw record, the
	// EventBridge detail, or a LookupEvents item's CloudTrailEvent. It may
	// share memory with the reader's buffer, which the next item reuses, so
	// it is valid only while the record's item is handled: copy it to keep
	// it. Nothing stores it as read; the store keeps a redacted copy of the
	// records that became changes (rules.Set.RawRecord).
	Raw []byte `json:"-"`
}

// Resource is one entry of a record's top-level resources list.
type Resource struct {
	ARN       string `json:"ARN,omitempty"`
	AccountID string `json:"accountId,omitempty"`
	Type      string `json:"type,omitempty"`
}

// UserIdentity is the caller.
type UserIdentity struct {
	Type           string          `json:"type"`
	PrincipalID    string          `json:"principalId"`
	ARN            string          `json:"arn"`
	AccountID      string          `json:"accountId"`
	AccessKeyID    string          `json:"accessKeyId"`
	UserName       string          `json:"userName"`
	InvokedBy      string          `json:"invokedBy"`
	SessionContext *SessionContext `json:"sessionContext"`
	// OnBehalfOf is present for IAM Identity Center sessions that carry the
	// identity-store user. With IdentityStoreArn it proves the person.
	OnBehalfOf *OnBehalfOf `json:"onBehalfOf"`
	// IdentityProvider is the web identity or SAML provider on the
	// WebIdentityUser and SAMLUser records of an STS assume call.
	IdentityProvider string `json:"identityProvider"`
}

// SessionContext describes a temporary-credential session.
type SessionContext struct {
	SessionIssuer *SessionIssuer `json:"sessionIssuer"`
	// WebIDFederationData is present on calls made with credentials from
	// AssumeRoleWithWebIdentity; it names the identity provider.
	WebIDFederationData *WebIDFederationData `json:"webIdFederationData"`
	Attributes          SessionAttributes    `json:"attributes"`
}

// SessionAttributes are sessionContext.attributes.
type SessionAttributes struct {
	// CreationDate is when the session's credentials were issued. For an
	// IAM Identity Center session it equals the eventTime of the member
	// account's AssumeRoleWithSAML, which is how such a session is joined
	// to the management account's Federate or GetRoleCredentials. Kept as
	// the raw string so a malformed date never makes the record unreadable.
	CreationDate string `json:"creationDate"`
}

// WebIDFederationData names the web identity provider behind a session.
type WebIDFederationData struct {
	FederatedProvider string `json:"federatedProvider"`
}

// SessionIssuer is the role or user that issued a session.
type SessionIssuer struct {
	Type     string `json:"type"`
	ARN      string `json:"arn"`
	UserName string `json:"userName"`
}

// OnBehalfOf names the IAM Identity Center user behind a session.
type OnBehalfOf struct {
	UserID           string `json:"userId"`
	IdentityStoreArn string `json:"identityStoreArn"`
}

// IsReadOnly reports the record's readOnly flag (false when absent).
func (r *Record) IsReadOnly() bool { return r.ReadOnly != nil && *r.ReadOnly }

// EventClass is the CloudTrail event class: management unless the record
// says managementEvent false or eventCategory Data.
func (r *Record) EventClass() string {
	if r.EventCategory == "Data" || (r.ManagementEvent != nil && !*r.ManagementEvent && r.EventCategory != "Management") {
		return "data"
	}
	return "management"
}

// Partition is the ARN partition of the account the record belongs to, read
// from the caller's or the session issuer's ARN. Defaults to "aws".
func (r *Record) Partition() string {
	for _, a := range []string{r.UserIdentity.ARN, issuerARN(r)} {
		if p := strings.SplitN(a, ":", 3); len(p) == 3 && p[0] == "arn" && p[1] != "" {
			return p[1]
		}
	}
	return "aws"
}

func issuerARN(r *Record) string {
	if sc := r.UserIdentity.SessionContext; sc != nil && sc.SessionIssuer != nil {
		return sc.SessionIssuer.ARN
	}
	return ""
}

// IssuerARN is the session issuer's ARN, or "".
func (r *Record) IssuerARN() string { return issuerARN(r) }
