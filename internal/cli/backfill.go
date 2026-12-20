package cli

import (
	"bufio"
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"regexp"
	"sync"

	"github.com/aws/aws-sdk-go-v2/aws"
	awscfg "github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/credentials/stscreds"
	"github.com/aws/aws-sdk-go-v2/service/cloudtrail"
	"github.com/aws/aws-sdk-go-v2/service/sts"

	"github.com/LuD1161/SimpleChange/internal/awsingest"
	"github.com/LuD1161/SimpleChange/internal/timeline"
)

// backfillOpts are the flags of `backfill`.
type backfillOpts struct {
	common
	roleArn    string
	externalID string
	account    string
	regions    multi
	days       int
	tps        float64
	out        string
}

var accountRe = regexp.MustCompile(`^[0-9]{12}$`)

func backfillCommand() *Command {
	return &Command{
		Name: "backfill",
		Summary: "Pull the last 90 days of CloudTrail into the timeline, newest first. Assumes the read-only role you created from deploy/onboarding with your external ID, then for each region walks LookupEvents backwards, rate-limited under the ~2 TPS cap, and writes each raw record as JSONL for `timeline ingest`. " +
			"Per region it runs a management-events stream plus one stream per session-issuing STS call (AssumeRole and friends), so changes made with a role's temporary credentials keep their attribution. Regions are walked concurrently, so with more than one --region the output records are interleaved across regions, not grouped by region; the event id in each record keeps ingest idempotent regardless of order.",
		Example: "simple-change backfill --role-arn arn:aws:iam::111111111111:role/SimpleChangeReadOnly --external-id $EXTERNAL_ID --account 111111111111 --region us-east-1 --out - | simple-change timeline ingest --in -",
		flags: func(fs *flag.FlagSet) any {
			o := &backfillOpts{}
			fs.StringVar(&o.org, "org", "local", "org id the rows belong to (telemetry)")
			fs.StringVar(&o.telemetry, "telemetry", DefaultTelemetry, "file the run's telemetry summary line is appended to; - for stderr, off to disable")
			fs.StringVar(&o.cpuprofile, "cpuprofile", "", "write a pprof CPU profile to this file")
			fs.StringVar(&o.roleArn, "role-arn", "", "ARN of the read-only ingest role to assume (required; see deploy/onboarding)")
			fs.StringVar(&o.externalID, "external-id", "", "the external ID the role's trust policy requires (required). Never logged or written to telemetry; prefer passing it from an environment variable so it does not land in your shell history")
			fs.StringVar(&o.account, "account", "", "the 12-digit AWS account id being backfilled; recorded in each ingest cursor's scope (required)")
			fs.Var(&o.regions, "region", "an AWS region to cover; repeat for several. us-east-1 is always covered (global services, including STS, log there)")
			fs.IntVar(&o.days, "days", 90, "how many days back to walk")
			fs.Float64Var(&o.tps, "tps", 1.8, "LookupEvents calls per second per region; keep it under the ~2 TPS service cap")
			fs.StringVar(&o.out, "out", "-", "output file for the raw JSONL records, - for stdout")
			return o
		},
		run: runBackfill,
	}
}

func runBackfill(e *env, o any) (err error) {
	opts := o.(*backfillOpts)
	defer func() { e.writeTelemetry(&opts.common, string(timeline.ModeBackfill), nil, nil, err) }()

	if opts.roleArn == "" || opts.externalID == "" || opts.account == "" {
		return usageError{"--role-arn, --external-id and --account are all required"}
	}
	if !accountRe.MatchString(opts.account) {
		return usageError{"--account must be a 12-digit AWS account id"}
	}

	api, err := assumeRoleClientsFn(e.ctx, opts.roleArn, opts.externalID)
	if err != nil {
		return err
	}

	w, closeOut, err := openOutput(opts.out, e.stdout)
	if err != nil {
		return err
	}
	defer func() {
		if cerr := closeOut(); err == nil {
			err = cerr
		}
	}()
	bw := bufio.NewWriter(w)
	defer func() {
		if ferr := bw.Flush(); err == nil {
			err = ferr
		}
	}()

	// Regions run concurrently, so the sink is called from several goroutines
	// at once; the lock keeps one record's bytes from interleaving another's.
	var mu sync.Mutex
	sink := func(_ context.Context, raw []byte) error {
		mu.Lock()
		defer mu.Unlock()
		if _, werr := bw.Write(raw); werr != nil {
			return werr
		}
		return bw.WriteByte('\n')
	}

	bf := awsingest.New(awsingest.Config{
		Account: opts.account,
		Regions: []string(opts.regions),
		Days:    opts.days,
		TPS:     opts.tps,
	}, api, sink)

	runErr := bf.Run(e.ctx)
	e.backfillTel = bf.Stats().Snapshot()
	return runErr
}

// assumeRoleClientsFn builds the per-region client factory; tests swap it for
// one backed by recorded pages so the backfill runs without a real account.
var assumeRoleClientsFn = assumeRoleClients

// assumeRoleClients returns a factory that builds a CloudTrail client per
// region, all sharing credentials from assuming roleArn with externalID. The
// base config comes from the ambient environment (the principal you run as).
func assumeRoleClients(ctx context.Context, roleArn, externalID string) (func(region string) awsingest.Lookup, error) {
	base, err := awscfg.LoadDefaultConfig(ctx)
	if err != nil {
		return nil, fmt.Errorf("load AWS config: %w", err)
	}
	prov := stscreds.NewAssumeRoleProvider(sts.NewFromConfig(base), roleArn, func(o *stscreds.AssumeRoleOptions) {
		o.ExternalID = aws.String(externalID)
	})
	creds := aws.NewCredentialsCache(prov)
	return func(region string) awsingest.Lookup {
		return cloudtrail.NewFromConfig(base, func(o *cloudtrail.Options) {
			o.Region = region
			o.Credentials = creds
		})
	}, nil
}

// openOutput returns a writer for path ("-" means stdout) and a close func that
// closes a real file but leaves stdout open.
func openOutput(path string, stdout io.Writer) (io.Writer, func() error, error) {
	if path == "-" || path == "" {
		return stdout, func() error { return nil }, nil
	}
	f, err := os.Create(path)
	if err != nil {
		return nil, nil, err
	}
	return f, f.Close, nil
}
