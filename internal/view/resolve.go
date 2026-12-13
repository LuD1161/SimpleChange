package view

import (
	"crypto/sha256"
	"encoding/hex"
	"strings"

	"github.com/LuD1161/SimpleChange/internal/entitykey"

	"github.com/LuD1161/SimpleChange/internal/timeline"
)

// Link confidences (ADR-0002 "Confidence of a link").
const (
	ConfidenceHigh = "high"
	ConfidenceLow  = "low"
	ConfidenceNone = "none"
)

// Resolution is who an actor is, worked out when reading. Only a high
// resolution carries a person key; a low one is a labelled suggestion and is
// never merged automatically.
type Resolution struct {
	Kind       string `json:"kind"` // person, person_suggestion, root, aws_service, iam_user, unknown
	PersonKey  string `json:"person_key,omitempty"`
	Confidence string `json:"confidence"`
	Suggestion string `json:"suggestion,omitempty"`
	Reason     string `json:"reason"`
}

// Resolve links an actor to a person. M1 has no alias table (the first
// linker ships in SimpleIAM with the second source), so the only link it
// makes is the one the record itself proves: an IAM Identity Center session
// that carries onBehalfOf.userId and the identityStoreArn. An AWSReservedSSO_
// role name alone is not proof, since anyone allowed to create roles can
// name one that way, and a session name is set by the caller.
func Resolve(a *timeline.Actor) Resolution {
	switch {
	case a.OnBehalfOfUserID != "" && a.IdentityStoreARN != "":
		key, err := PersonKey(a.IdentityStoreARN, a.OnBehalfOfUserID)
		if err == nil {
			return Resolution{Kind: "person", PersonKey: key, Confidence: ConfidenceHigh,
				Reason: "IAM Identity Center session: onBehalfOf.userId with identityStoreArn"}
		}
	case a.Type == "Root":
		return Resolution{Kind: "root", Confidence: ConfidenceNone, Reason: "the account root user, not a person"}
	case a.Type == "AWSService" || strings.Contains(a.IssuerARN, ":role/aws-service-role/"):
		return Resolution{Kind: "aws_service", Confidence: ConfidenceNone, Reason: "an AWS service acting for the account"}
	}
	if a.AssertedIdentity != "" {
		reason := "self-asserted: the caller chose this session name"
		if strings.Contains(a.IssuerARN, "AWSReservedSSO_") {
			reason += "; an AWSReservedSSO_ role without onBehalfOf.userId and identityStoreArn is not proof"
		}
		return Resolution{Kind: "person_suggestion", Confidence: ConfidenceLow, Suggestion: a.AssertedIdentity, Reason: reason}
	}
	if a.Type == "IAMUser" {
		return Resolution{Kind: "iam_user", Confidence: ConfidenceNone, Reason: "an IAM user; no alias links it to a person in M1"}
	}
	return Resolution{Kind: "unknown", Confidence: ConfidenceNone, Reason: "no linkable actor"}
}

// PersonKey is the person key for an IAM Identity Center user. Until
// SimpleIAM owns person ids, the key is derived from (identity store,
// user id) as an RFC 9562 version 8 UUID over SHA-256, so one user always
// gets one key and two stores never share one. It is a read-time value and
// never stored in a row.
func PersonKey(identityStoreARN, userID string) (string, error) {
	sum := sha256.Sum256([]byte("aws.identitycenter\x00" + identityStoreARN + "\x00" + userID))
	u := sum[:16]
	u[6] = 0x80 | u[6]&0x0f // version 8
	u[8] = 0x80 | u[8]&0x3f // variant 10
	h := hex.EncodeToString(u)
	return entitykey.Person(h[0:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:32])
}
