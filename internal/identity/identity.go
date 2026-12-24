// Package identity derives, from the identity fields a CloudTrail record
// gives, the ARNs a reader can trust and one stable key per principal, so
// every change made by the same principal can be listed together even when
// attribution finds no owner (docs/adr/0014-arn-first-identity-key.md).
//
// It reads only what the record states. It never resolves a person: that is
// attribution's job, and attribution is shown as a separate layer on top.
package identity

import (
	"strings"

	"github.com/LuD1161/SimpleChange/internal/entitykey"
	"github.com/LuD1161/SimpleChange/internal/timeline"
)

// Kinds of caller.
const (
	KindAssumedRole   = "assumed_role"
	KindIAMUser       = "iam_user"
	KindRoot          = "root"
	KindFederatedUser = "federated_user"
	KindAWSService    = "aws_service"
	KindAWSAccount    = "aws_account"
	KindOther         = "other"
	KindNone          = "none"
)

// Prefixes of keys that are not ARN-based.
const (
	servicePrefix = "aws-service:"
	accountPrefix = "aws-account:"
	sourcePrefix  = "source:"
)

// Identity is what the record says about who made a call.
type Identity struct {
	// Kind is one of the Kind constants.
	Kind string
	// CallerARN is the caller's ARN exactly as the record gives it
	// (userIdentity.arn): for a role session, the session ARN, which names
	// the session. Empty when the record gives no ARN.
	CallerARN string
	// RoleARN is the IAM role an assumed-role session came from. Its path
	// comes from the record's session issuer when that names the same role;
	// otherwise it is built from the session ARN, which carries no path, and
	// RolePathKnown is false.
	RoleARN       string
	RolePathKnown bool
	// Key links every change made by the same principal. For an IAM role,
	// user or root it is that IAM resource's entity key (name-only, as the
	// timeline keys it), so a role's activity and the role's own timeline
	// share one string; every session of a role shares the role's key.
	// For an AWS service it is the service within the partition and
	// account; for an AWSAccount caller, the account within the partition.
	// Empty when the record names nobody.
	Key string
}

// DefaultPartition is assumed when nothing in the record names one.
const DefaultPartition = "aws"

// Of derives the identity of a row's actor. partition and tenant are the
// AWS partition and the account whose CloudTrail logged the call: they
// scope an AWS service, which has no account of its own in the record, and
// an AWSAccount caller, whose record gives an account id but no partition
// (account ids are only unique within a partition). An empty partition is
// DefaultPartition.
func Of(a *timeline.Actor, partition, tenant string) Identity {
	if partition == "" {
		partition = DefaultPartition
	}
	src := strings.TrimSpace(a.SourceIdentity)
	id := Identity{}
	if strings.HasPrefix(src, "arn:") {
		id.CallerARN = src
	}
	switch {
	case a.Type == "AWSAccount":
		// The record has no ARN; SourceIdentity may hold the invoking
		// service's principal. The principal that acted is the account.
		id.CallerARN = ""
		if acct := strings.TrimSpace(a.AccountID); acct != "" {
			return Identity{Kind: KindAWSAccount, Key: accountPrefix + partition + ":" + acct}
		}
		if src != "" {
			return Identity{Kind: KindAWSAccount, Key: sourcePrefix + src}
		}
		return Identity{Kind: KindNone}
	case a.Type == "AWSService" || (id.CallerARN == "" && strings.HasSuffix(src, ".amazonaws.com")):
		if src == "" {
			return Identity{Kind: KindNone}
		}
		return Identity{Kind: KindAWSService, Key: servicePrefix + partition + ":" + tenant + ":" + src}
	case id.CallerARN == "":
		if src == "" {
			return Identity{Kind: KindNone}
		}
		return Identity{Kind: KindOther, Key: sourcePrefix + src}
	}
	if role, ok := sessionRole(id.CallerARN); ok {
		id.Kind = KindAssumedRole
		id.RoleARN = role
		if issuer := strings.TrimSpace(a.IssuerARN); issuer != "" {
			if nameOnly, _, isIAM := entitykey.SplitIAMPath(issuer); isIAM && nameOnly == role {
				id.RoleARN, id.RolePathKnown = issuer, true
			}
		}
		id.Key = keyOf(role)
		return id
	}
	p := strings.SplitN(id.CallerARN, ":", 6)
	service, res := "", ""
	if len(p) == 6 {
		service, res = p[2], p[5]
	}
	switch {
	case service == "iam" && res == "root":
		id.Kind = KindRoot
	case service == "iam" && strings.HasPrefix(res, "user/"):
		id.Kind = KindIAMUser
	case service == "sts" && strings.HasPrefix(res, "federated-user/"):
		id.Kind = KindFederatedUser
	default:
		id.Kind = KindOther
	}
	id.Key = KeyOfARN(id.CallerARN)
	return id
}

// PartitionOf returns the partition an ARN names, or "" for anything else
// (an access key id, a service principal).
func PartitionOf(arn string) string {
	p := strings.SplitN(strings.TrimSpace(arn), ":", 3)
	if len(p) == 3 && p[0] == "arn" {
		return p[1]
	}
	return ""
}

// sessionRole returns the name-only role ARN of an assumed-role session ARN,
// arn:<partition>:sts::<account>:assumed-role/<role name>/<session name>.
// The session ARN never carries the role's path.
func sessionRole(arn string) (string, bool) {
	p := strings.SplitN(arn, ":", 6)
	if len(p) != 6 || p[0] != "arn" || p[2] != "sts" || p[4] == "" {
		return "", false
	}
	rest, ok := strings.CutPrefix(p[5], "assumed-role/")
	if !ok {
		return "", false
	}
	name, _, ok := strings.Cut(rest, "/")
	if !ok || name == "" {
		return "", false
	}
	return "arn:" + p[1] + ":iam::" + p[4] + ":role/" + name, true
}

// KeyOfARN returns the identity key an ARN names: an IAM role, user or group
// ARN with or without its path gives the name-only entity key; an
// assumed-role session ARN gives its role's key; any other ARN its entity
// key. A string that is not a valid ARN is returned as a source: key.
func KeyOfARN(arn string) string {
	arn = strings.TrimSpace(arn)
	if role, ok := sessionRole(arn); ok {
		return keyOf(role)
	}
	return keyOf(arn)
}

func keyOf(arn string) string {
	nameOnly, _, _ := entitykey.SplitIAMPath(arn)
	if k, err := entitykey.AWS(nameOnly); err == nil {
		return k
	}
	return sourcePrefix + arn
}
