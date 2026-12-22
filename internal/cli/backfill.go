package cli

import (
	"bufio"
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sync"

	"github.com/aws/aws-sdk-go-v2/aws"
	awscfg "github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/credentials/stscreds"
	"github.com/aws/aws-sdk-go-v2/service/cloudtrail"
	"github.com/aws/aws-sdk-go-v2/service/sts"

	"github.com/LuD1161/SimpleChange/internal/awsingest"
	"github.com/LuD1161/SimpleChange/internal/config"
	"github.com/LuD1161/SimpleChange/internal/normalize"
	"github.com/LuD1161/SimpleChange/internal/pgstore"
	"github.com/LuD1161/SimpleChange/internal/secret"
	"github.com/LuD1161/SimpleChange/internal/telemetry"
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
			fs.StringVar(&o.out, "out", "-", "output file for the raw JSONL records (pipe mode), - for stdout; ignored in store mode")
			fs.StringVar(&o.db, "db", "", "Postgres URL of the timeline store; overrides "+pgstore.URLEnv+". With either set, backfill writes straight to Postgres (store mode, docs/adr/0008) and saves each stream's read position so a rerun resumes, instead of printing JSONL. Run `simple-change db migrate` first. Prefer the variable: a password given here shows in the process list and the shell history. Never logged or written to telemetry")
			fs.StringVar(&o.config, "config", config.Default, "config file (docs/config.md): its database keys tune the Postgres connection in store mode. A missing default file means no config")
			fs.StringVar(&o.state, "state", DefaultState, "in store mode, only locates the fingerprint key (its directory); the timeline itself lives in Postgres")
			return o
		},
		run: runBackfill,
	}
}

func runBackfill(e *env, o any) (err error) {
	opts := o.(*backfillOpts)
	var nTel *telemetry.Ingest
	defer func() { e.writeTelemetry(&opts.common, string(timeline.ModeBackfill), nTel, nil, err) }()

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

	cfg := awsingest.Config{
		Account: opts.account,
		Regions: []string(opts.regions),
		Days:    opts.days,
		TPS:     opts.tps,
	}

	// Store mode (ADR-0008): a database URL makes backfill write straight to
	// Postgres, saving each stream's read position in the batch transaction so
	// a rerun resumes. No URL keeps pipe mode (JSONL to --out), below.
	db, err := e.openDB(&opts.common)
	if err != nil {
		return err
	}
	if db != nil {
		defer db.Close()
		e.newStoreTel(&opts.common)
		// The normalizer needs a non-nil telemetry sink (an unclassified call
		// records itself); it is only written out when telemetry is on.
		normTel := telemetry.NewIngest(e.started)
		if opts.telemetry != "off" {
			nTel = normTel
		}
		// The fingerprint key must match the one `timeline ingest` uses for the
		// same store, so it is loaded the same way (env, else the state dir).
		key, kerr := secret.LoadKey(filepath.Dir(opts.state), os.Getenv)
		if kerr != nil {
			return kerr
		}
		n := &normalize.Normalizer{Rules: e.rules, Org: opts.org, Mode: timeline.ModeBackfill, Tel: normTel, Hinter: secret.NewHinter(key)}
		bs := newBackfillStore(db, n, opts.org, e.now, e.storeTel)
		bf := awsingest.NewStore(cfg, api, bs)
		runErr := bf.Run(e.ctx)
		e.backfillTel = bf.Stats().Snapshot()
		if runErr != nil {
			return runErr
		}
		// Coverage is claimed only once the run finished every stream, so an
		// interrupted run under-claims rather than over-claims (ADR-0008).
		return bs.ClaimCoverage(e.ctx)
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

	bf := awsingest.New(cfg, api, sink)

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
