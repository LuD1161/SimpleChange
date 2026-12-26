package unexplained

import (
	"strings"

	"github.com/LuD1161/SimpleChange/internal/rules"
)

// All returns every change of the org, newest first. The slice is the
// index's own: callers must not change it (the index is read-only after
// Build, and shared between requests).
func (ix *Index) All() []Change { return ix.changes }

// ShortName is the last part of an ARN: "example-bucket" from
// arn:aws:s3:::example-bucket, "deploy" from ...:role/deploy. Anything that
// is not an ARN is returned as is.
func ShortName(s string) string { return shortName(s) }

// RoleName is a role's name without its IAM path.
func RoleName(arn string) string { return roleName(arn) }

// IdentityText names, in words, the AWS identity a record shows.
func IdentityText(a *Actor) string { return identityText(a) }

// TypeLabel is an entity type in words ("S3 bucket"), from the rule set's
// summary of the type; the type itself when the rule set has no summary.
func TypeLabel(rs *rules.Set, entityType string) string {
	if rs != nil {
		if et, ok := rs.EntityTypes[entityType]; ok && et.Summary != "" {
			noun, _, _ := strings.Cut(et.Summary, ",")
			return noun
		}
	}
	return entityType
}
