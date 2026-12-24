package entitykey

import (
	"slices"
	"strings"
)

// Partitions are listed in
// https://docs.aws.amazon.com/IAM/latest/UserGuide/reference-arns.html
// ("aws", "aws-cn", "aws-us-gov") and in the AWS SDK partition data (the
// isolated ones). A different partition is a different set of accounts, so
// the partition is validated and never rewritten.
var partitions = map[string]bool{
	"aws": true, "aws-cn": true, "aws-us-gov": true,
	"aws-iso": true, "aws-iso-b": true, "aws-iso-e": true, "aws-iso-f": true, "aws-eusc": true,
}

// globalServices have no region in their ARNs. Some event sources still fill
// in the region of the endpoint that served the call (CloudTrail records IAM
// calls as us-east-1), so the region is dropped for these services.
// https://docs.aws.amazon.com/general/latest/gr/rande.html#global-endpoints
// and the ARN tables in the Service Authorization Reference
// (https://docs.aws.amazon.com/service-authorization/latest/reference/reference.html).
var globalServices = map[string]bool{
	"iam": true, "organizations": true, "route53": true, "cloudfront": true,
	"s3": true, // only for bucket ARNs; see regionalS3 below
}

// regionalS3 are the S3 resource types whose ARNs do carry region and account:
// access points, batch jobs, Storage Lens and multi-region access point
// requests. Everything else in the s3 namespace is a bucket or an object in
// one, and those ARNs have neither region nor account.
// https://docs.aws.amazon.com/AmazonS3/latest/userguide/s3-arn-format.html
var regionalS3 = []string{"accesspoint/", "job/", "storage-lens/", "async-request-mrap/"}

// accountS3 are S3 settings of a whole account that have no ARN of their own
// (Block Public Access for the account, set with S3 Control's
// PutPublicAccessBlock). The rule set names such a setting
// arn:<partition>:s3::<account>:<name>: it keeps its account, so two
// accounts' settings never share a key, and is not read as a bucket.
var accountS3 = []string{"account-public-access-block"}

// AWS returns aws:<arn> for an ARN, normalised so every spelling of one
// resource gives one key.
//
// An ARN is arn:partition:service:region:account-id:resource, and the resource
// part may itself contain ":" and "/"
// (https://docs.aws.amazon.com/IAM/latest/UserGuide/reference-arns.html).
// Rules, in order:
//
//   - Surrounding whitespace is trimmed; the literal "arn" prefix is required.
//   - The partition must be a known one and is kept as is.
//   - service and region are lowercased: the docs define both as lowercase
//     identifiers, and event sources are not always careful. The resource
//     part is never case-folded: it is where AWS preserves case (object and
//     resource ids, IAM paths and names, bucket names created before 2018 may
//     contain capitals, https://docs.aws.amazon.com/AmazonS3/latest/userguide/bucketnamingrules.html).
//     IAM names are unique case-insensitively but stored case-preserving
//     (https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_iam-quotas.html),
//     so two spellings of one IAM name give two keys; that is a known limit.
//   - Global services (iam, organizations, route53, cloudfront) lose any
//     region.
//   - S3 bucket and object ARNs lose region and account, and an object ARN
//     (arn:aws:s3:::bucket/key) is reduced to its bucket ARN, because bucket
//     events are ordered per bucket. S3 access point ARNs keep region and
//     account (access point names are only unique within them) and an
//     access-point object ARN is reduced to the access point.
//   - The account must be 12 digits, or "aws" for AWS-managed IAM policies
//     (arn:aws:iam::aws:policy/...), or empty where the resource type has none.
//   - Wildcards ("*", "?") are refused: a pattern is not a resource.
func AWS(arn string) (string, error) {
	arn = strings.TrimSpace(arn)
	parts := strings.SplitN(arn, ":", 6)
	if len(parts) != 6 || parts[0] != "arn" {
		return "", invalid("%q is not an ARN (arn:partition:service:region:account:resource)", arn)
	}
	partition, service, region, account, resource := parts[1], strings.ToLower(parts[2]), strings.ToLower(parts[3]), parts[4], parts[5]
	if !partitions[partition] {
		return "", invalid("ARN %q: unknown partition %q", arn, partition)
	}
	if service == "" || !isLowerAlnumDash(service) {
		return "", invalid("ARN %q: bad service %q", arn, service)
	}
	if service == "s3" {
		var keep bool
		resource, keep = s3Resource(resource)
		if !keep { // bucket or object ARN
			region, account = "", ""
		}
	}
	if resource == "" || resource == "accesspoint/" {
		return "", invalid("ARN %q: empty resource", arn)
	}
	if globalServices[service] && service != "s3" {
		region = ""
	}
	if region != "" && !validRegion(region) {
		return "", invalid("ARN %q: bad region %q", arn, region)
	}
	if account != "" && account != "aws" && !isDigits(account, 12) {
		return "", invalid("ARN %q: account %q must be 12 digits or \"aws\"", arn, account)
	}
	if service == "iam" && account == "" {
		return "", invalid("ARN %q: IAM ARNs need an account", arn)
	}
	if strings.ContainsAny(resource+account+region, "*?") {
		return "", invalid("ARN %q contains a wildcard", arn)
	}
	for _, r := range resource {
		if r <= ' ' || r == 0x7f {
			return "", invalid("ARN %q: resource contains whitespace or a control character", arn)
		}
	}
	return ok("aws:arn:" + partition + ":" + service + ":" + region + ":" + account + ":" + resource)
}

// s3Resource reduces an S3 resource to bucket (or access point) level. keep
// is true for the regional resource types that carry region and account.
func s3Resource(resource string) (reduced string, keep bool) {
	if slices.Contains(accountS3, resource) {
		return resource, true
	}
	for _, p := range regionalS3 {
		if strings.HasPrefix(resource, p) {
			if p == "accesspoint/" {
				name, _, _ := strings.Cut(resource[len(p):], "/")
				return p + name, true
			}
			return resource, true
		}
	}
	bucket, _, _ := strings.Cut(resource, "/")
	return bucket, false
}

func isLowerAlnumDash(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' {
			return false
		}
	}
	return true
}

func isDigits(s string, n int) bool {
	if len(s) != n {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

// validRegion accepts names like us-east-1, eu-central-2, us-gov-west-1,
// cn-north-1, us-iso-east-1: lowercase words joined by hyphens, ending in a number.
func validRegion(r string) bool {
	segs := strings.Split(r, "-")
	if len(segs) < 3 {
		return false
	}
	for _, s := range segs[:len(segs)-1] {
		if s == "" || !isLower(s) {
			return false
		}
	}
	last := segs[len(segs)-1]
	return last != "" && isDigits(last, len(last))
}

func isLower(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 'a' || s[i] > 'z' {
			return false
		}
	}
	return true
}
