package awsingest

import (
	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/credentials/stscreds"
	"github.com/aws/aws-sdk-go-v2/service/cloudtrail"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/sts"
)

// SessionName is the RoleSessionName backfill uses when it assumes the ingest
// role, so the role's own sessions are easy to recognise in the account's
// CloudTrail.
const SessionName = "simple-change-backfill"

// AssumeRoleClients returns a per-region factory of CloudTrail clients that all
// share one cached set of credentials from assuming roleArn with externalID.
// base supplies the caller's own identity (the principal SimpleChange runs as)
// and any endpoint override; the assumed role is the narrow, read-only one
// from deploy/onboarding.
//
// The CloudTrail clients run with the SDK's retryer switched off. The
// Backfiller owns retries instead: its retries pass through the per-region
// token bucket like every other call and are counted in its telemetry, whereas
// the SDK's retries would sleep on their own clock, bypass the rate limit, and
// be invisible. STS keeps the SDK default retryer; it is called once per hour
// of credentials, not per page.
func AssumeRoleClients(base aws.Config, roleArn, externalID string) func(region string) Lookup {
	return LookupClients(base, AssumedCredentials(base, roleArn, externalID))
}

// AssumedCredentials returns one cached set of credentials from assuming
// roleArn with externalID, for every client of a run to share, so the role is
// assumed once per credential lifetime rather than once per client.
func AssumedCredentials(base aws.Config, roleArn, externalID string) aws.CredentialsProvider {
	prov := stscreds.NewAssumeRoleProvider(sts.NewFromConfig(base), roleArn, func(o *stscreds.AssumeRoleOptions) {
		o.ExternalID = aws.String(externalID)
		o.RoleSessionName = SessionName
	})
	return aws.NewCredentialsCache(prov)
}

// LookupClients returns a per-region factory of CloudTrail clients that use
// creds, with the SDK's retryer off (see AssumeRoleClients).
func LookupClients(base aws.Config, creds aws.CredentialsProvider) func(region string) Lookup {
	return func(region string) Lookup {
		return cloudtrail.NewFromConfig(base, func(o *cloudtrail.Options) {
			o.Region = region
			o.Credentials = creds
			o.Retryer = aws.NopRetryer{}
		})
	}
}

// TrailClients returns, for creds, a CloudTrail client in region for trail
// discovery and a per-region factory of S3 clients for reading the trail's
// bucket. Unlike LookupEvents, these calls are few or not tightly rate
// capped, so the clients keep the SDK's default retryer.
func TrailClients(base aws.Config, creds aws.CredentialsProvider, region string) (TrailDescriber, func(region string) Objects) {
	ct := cloudtrail.NewFromConfig(base, func(o *cloudtrail.Options) {
		o.Region = region
		o.Credentials = creds
	})
	return ct, func(bucketRegion string) Objects {
		return s3.NewFromConfig(base, func(o *s3.Options) {
			o.Region = bucketRegion
			o.Credentials = creds
			// CloudTrail's delivered files carry no S3 checksum, so validating
			// one on every GetObject only makes the SDK log, per file, that
			// there is none. Validate only when an operation requires it.
			o.ResponseChecksumValidation = aws.ResponseChecksumValidationWhenRequired
		})
	}
}
