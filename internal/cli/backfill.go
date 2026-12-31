package cli

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"regexp"
	"strings"
	"sync"
	"time"

	awscfg "github.com/aws/aws-sdk-go-v2/config"

	"github.com/LuD1161/SimpleChange/internal/awsingest"
	"github.com/LuD1161/SimpleChange/internal/config"
	"github.com/LuD1161/SimpleChange/internal/normalize"
	"github.com/LuD1161/SimpleChange/internal/pgstore"
	"github.com/LuD1161/SimpleChange/internal/source"
	"github.com/LuD1161/SimpleChange/internal/telemetry"
	"github.com/LuD1161/SimpleChange/internal/timeline"
)

// backfillOpts are the flags of `backfill`.
type backfillOpts struct {
	common
	rawFlags
	roleArn    string
	externalID string
	account    string
	regions    multi
	days       int
	tps        float64
	out        string
	// source picks where history is read from: auto (a trail's S3 log files
	// when one is found and readable, else LookupEvents), trail or lookup.
	source      string
	trailBucket string
	trailPrefix string
	trailRegion string
	trailRescan time.Duration
	// trailAccounts and trailRegions limit a trail read to those accounts
	// and regions of the bucket.
	trailAccounts csvList
	trailRegions  csvList
	sessionGrace  time.Duration
	noRedact      bool
}

// csvList is a repeatable flag whose values may also be comma-separated.
type csvList []string

func (c *csvList) String() string { return strings.Join(*c, ",") }

// Set rejects an empty value or an empty entry: dropping it silently would
// leave a filter empty, which means no filter, and read everything.
func (c *csvList) Set(s string) error {
	for _, v := range strings.Split(s, ",") {
		v = strings.TrimSpace(v)
		if v == "" {
			return fmt.Errorf("empty entry in %q", s)
		}
		*c = append(*c, v)
	}
	return nil
}

// Values of --source.
const (
	sourceAuto   = "auto"
	sourceTrail  = "trail"
	sourceLookup = "lookup"
)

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
			fs.Var(&o.regions, "region", "an AWS region to cover with LookupEvents; repeat for several. us-east-1 is always covered (global services, including STS, log there). A trail read covers every region the trail holds")
			fs.IntVar(&o.days, "days", 90, "how many days back to walk")
			fs.Float64Var(&o.tps, "tps", 1.8, "LookupEvents calls per second per region; keep it under the ~2 TPS service cap")
			fs.StringVar(&o.source, "source", sourceAuto, "where to read history from: auto reads a trail's log files from S3 when CloudTrail reports a trail that delivers to S3 (or --trail-bucket names one) and its newest file in the window can be read, and otherwise walks LookupEvents; trail requires the S3 files and fails without them; lookup always walks LookupEvents")
			fs.StringVar(&o.trailBucket, "trail-bucket", "", "S3 bucket a trail delivers its log files to; skips trail discovery (DescribeTrails)")
			fs.StringVar(&o.trailPrefix, "trail-prefix", "", "the trail's S3 key prefix, if it has one; used with --trail-bucket")
			fs.StringVar(&o.trailRegion, "trail-region", "", "region of the trail's bucket; default the trail's home region, else us-east-1. A bucket in another region is detected from S3's redirect")
			o.registerRaw(fs)
			sessionGraceFlag(fs, &o.sessionGrace)
			noRedactFlag(fs, &o.noRedact)
			fs.DurationVar(&o.trailRescan, "trail-rescan", awsingest.DefaultRescan, "store mode, trail reads: how far below each account and region's newest saved file a rerun reads again, to catch files CloudTrail delivered late. A file landing later than this behind the time in its name is missed; a longer rescan (24h, 720h) catches more but reads that many more files again on every run")
			fs.Var(&o.trailAccounts, "trail-accounts", "trail reads: read only these 12-digit accounts' log files from the bucket (comma-separated or repeated). An organization trail's bucket holds every member account; without this flag all of them are read. Other accounts' directories are never listed")
			fs.Var(&o.trailRegions, "trail-regions", "trail reads: read only these regions' log files (comma-separated or repeated); without this flag every region the trail holds is read. No file of another region is listed or downloaded")
			fs.StringVar(&o.out, "out", "-", "output file for the raw JSONL records (pipe mode), - for stdout; ignored in store mode")
			fs.StringVar(&o.db, "db", "", "database URL of the timeline store (postgres://... or sqlite:///path.db); overrides "+pgstore.URLEnv+". With either set, backfill writes straight to the database (store mode, docs/adr/0008) and saves each stream's read position so a rerun resumes, instead of printing JSONL. Run simple-change db migrate first. Prefer the variable: a password given here shows in the process list and the shell history. Never logged or written to telemetry")
			fs.StringVar(&o.config, "config", config.Default, "config file (docs/config.md): its database keys tune the database connection in store mode. A missing default file means no config")
			fs.StringVar(&o.state, "state", DefaultState, "in store mode, only locates the fingerprint key (its directory); the timeline itself lives in the database")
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
	switch opts.source {
	case sourceAuto, sourceTrail, sourceLookup:
	default:
		return usageError{"--source must be auto, trail or lookup"}
	}
	if opts.source == sourceLookup && (opts.trailBucket != "" || opts.trailPrefix != "" || opts.trailRegion != "") {
		return usageError{"--trail-bucket, --trail-prefix and --trail-region need --source auto or trail"}
	}
	for _, a := range opts.trailAccounts {
		if !awsingest.ValidAccount(a) {
			return usageError{fmt.Sprintf("--trail-accounts: %q is not a 12-digit AWS account id", a)}
		}
	}
	for _, r := range opts.trailRegions {
		if !awsingest.ValidRegion(r) {
			return usageError{fmt.Sprintf("--trail-regions: %q is not an AWS region name", r)}
		}
	}
	if opts.source == sourceLookup && (len(opts.trailAccounts) > 0 || len(opts.trailRegions) > 0) {
		return usageError{"--trail-accounts and --trail-regions need --source auto or trail"}
	}
	if opts.trailRescan <= 0 {
		return usageError{"--trail-rescan must be positive"}
	}
	if opts.trailPrefix != "" && opts.trailBucket == "" {
		return usageError{"--trail-prefix needs --trail-bucket (a discovered trail brings its own prefix)"}
	}

	if t := resolveStore(&opts.common, getenv); opts.noRedact && (t.isDefault() || t.jsonl) {
		// Pipe mode writes each record as read: nothing is redacted, so the
		// flag would only suggest a store that is not there.
		return usageError{"--no-redact applies to store mode (--db or SIMPLE_CHANGE_DATABASE_URL); pipe mode writes records as CloudTrail logged them"}
	}

	e.newSourceTel(&opts.common)
	clients, err := backfillClientsFn(e.ctx, opts.roleArn, opts.externalID)
	if err != nil {
		return err
	}
	api := clients.lookup

	// The trail's S3 files, when there is a readable trail, else LookupEvents.
	// trail is nil when LookupEvents is used; why is recorded either way.
	trail, trailInfo, err := chooseTrail(e, opts, clients)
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
	// the database (Postgres or SQLite), saving each stream's read position
	// in the batch transaction so a rerun resumes. With no URL (or --db
	// jsonl), backfill stays in pipe mode (JSONL to --out), below, so
	// `backfill --out - | timeline ingest --in -` keeps working; ingest then
	// writes the default store.
	var db dbStore
	if t := resolveStore(&opts.common, getenv); !t.isDefault() && !t.jsonl {
		if db, err = e.openDB(&opts.common, openRead); err != nil {
			return err
		}
		if err := checkWritable(e.ctx, db); err != nil {
			db.Close()
			return err
		}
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
		// The same hinter, and fingerprint key, as `timeline ingest` uses
		// for the same store.
		h, herr := e.hinter(&opts.common, opts.noRedact)
		if herr != nil {
			return herr
		}
		normTel.TrackIgnored(e.rules.IgnoredNames())
		n := &normalize.Normalizer{Rules: e.rules, Org: opts.org, Mode: timeline.ModeBackfill, Tel: normTel, Hinter: h}
		if err := opts.apply(n, opts.config); err != nil {
			return err
		}
		defer e.noteNoPointer(&opts.rawFlags, n)
		bs := newBackfillStore(db, n, opts.org, e.now, e.storeTel)
		var runErr error
		if trail != nil {
			// Say once what a rerun catches and what it misses, and the knob.
			_, _ = fmt.Fprintf(e.stderr, "simple-change backfill: a rerun reads new files and re-reads the last %s of files below each account and region's saved position; a file CloudTrail delivers later than that is missed (raise --trail-rescan to catch it, at the cost of re-reading more files each run)\n", opts.trailRescan)
			tr := awsingest.NewTrail(trail.cfg, trail.api, nil)
			runErr = source.Counted(tr, e.sourceTel).Read(e.ctx, bs)
			e.backfillTel = withTrailInfo(tr.Stats().Snapshot(), trailInfo)
		} else {
			bf := awsingest.New(cfg, api, nil)
			runErr = source.Counted(bf, e.sourceTel).Read(e.ctx, bs)
			e.backfillTel = withTrailInfo(bf.Stats().Snapshot(), trailInfo)
		}
		if runErr != nil {
			return runErr
		}
		// Coverage is claimed only once the run finished every stream, so an
		// interrupted run under-claims rather than over-claims (ADR-0008).
		if err := bs.ClaimCoverage(e.ctx); err != nil {
			return err
		}
		return e.pruneSessions(&opts.common, opts.sessionGrace, db, opts.org, nil)
	}

	e.backend = "none" // pipe mode: the records go to --out, into no store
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

	// Regions run concurrently, so batches arrive from several goroutines
	// at once; the lock keeps one batch's records from interleaving
	// another's.
	pipe := &pipeConsumer{w: bw}
	var src source.Source = awsingest.New(cfg, api, nil)
	if trail != nil {
		src = awsingest.NewTrail(trail.cfg, trail.api, nil)
	}
	runErr := source.Counted(src, e.sourceTel).Read(e.ctx, pipe)
	switch s := src.(type) {
	case *awsingest.TrailReader:
		e.backfillTel = withTrailInfo(s.Stats().Snapshot(), trailInfo)
	case *awsingest.Backfiller:
		e.backfillTel = withTrailInfo(s.Stats().Snapshot(), trailInfo)
	}
	return runErr
}

// pipeConsumer is pipe mode's consumer: it writes each record of a batch as
// one line, keeps no read positions, and discards the batch's position, so
// every stream is read from its window end. It is safe for concurrent use.
type pipeConsumer struct {
	source.Batches
	mu sync.Mutex
	w  *bufio.Writer
}

func (*pipeConsumer) Resume(context.Context, string) (string, error) { return "", nil }

func (p *pipeConsumer) Batch(_ context.Context, b source.Batch) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, raw := range b.Records {
		if _, err := p.w.Write(raw); err != nil {
			return err
		}
		if err := p.w.WriteByte('\n'); err != nil {
			return err
		}
	}
	return nil
}

// backfillClients are the AWS clients one backfill run uses, all sharing one
// set of credentials from assuming the ingest role.
type backfillClients struct {
	lookup  func(region string) awsingest.Lookup  // LookupEvents, per region
	trails  awsingest.TrailDescriber              // DescribeTrails; nil means no trail discovery
	objects func(region string) awsingest.Objects // the trail bucket, per bucket region
}

// backfillClientsFn builds the run's clients; tests swap it for fakes so the
// backfill runs without a real account.
var backfillClientsFn = assumeRoleClients

// assumeRoleClients builds the run's clients, all sharing credentials from
// assuming roleArn with externalID. The base config comes from the ambient
// environment (the principal you run as, and any AWS_ENDPOINT_URL override).
// Trail discovery calls us-east-1: with shadow trails included, one call
// there lists trails homed in every region.
func assumeRoleClients(ctx context.Context, roleArn, externalID string) (backfillClients, error) {
	base, err := awscfg.LoadDefaultConfig(ctx)
	if err != nil {
		return backfillClients{}, fmt.Errorf("load AWS config: %w", err)
	}
	creds := awsingest.AssumedCredentials(base, roleArn, externalID)
	trails, objects := awsingest.TrailClients(base, creds, "us-east-1")
	return backfillClients{lookup: awsingest.LookupClients(base, creds), trails: trails, objects: objects}, nil
}

// chosenTrail is the trail a run reads, with its reader's configuration.
type chosenTrail struct {
	cfg awsingest.TrailConfig
	api awsingest.Objects
}

// chooseTrail decides between the trail's S3 files and LookupEvents. With
// --source lookup it returns nil. Otherwise it finds the trail (--trail-bucket,
// else DescribeTrails) and probes its bucket by reading the newest log file in
// the window; a bucket in another region is retried there once, from the
// region S3's redirect names. Under --source auto any failure falls back to
// LookupEvents, with the reason in the returned info (and on stderr); under
// --source trail it is the run's error.
func chooseTrail(e *env, opts *backfillOpts, c backfillClients) (*chosenTrail, map[string]any, error) {
	info := map[string]any{"source_requested": opts.source}
	if opts.source == sourceLookup {
		return nil, info, nil
	}
	fallback := func(reason string, err error) (*chosenTrail, map[string]any, error) {
		if err != nil {
			reason += ": " + err.Error()
		}
		if opts.source == sourceTrail {
			return nil, info, fmt.Errorf("backfill --source trail: %s", reason)
		}
		if len(opts.trailAccounts) > 0 || len(opts.trailRegions) > 0 {
			// LookupEvents would read a different scope than the filters ask for.
			return nil, info, fmt.Errorf("backfill: --trail-accounts and --trail-regions apply to a trail read, and none is possible: %s", reason)
		}
		info["fallback_reason"] = reason
		_, _ = fmt.Fprintf(e.stderr, "simple-change backfill: reading LookupEvents instead of a trail's S3 files (%s)\n", reason)
		return nil, info, nil
	}

	var t awsingest.Trail
	if opts.trailBucket != "" {
		t = awsingest.Trail{Bucket: opts.trailBucket, Prefix: opts.trailPrefix}
	} else {
		if c.trails == nil {
			return fallback("no trail discovery client", nil)
		}
		found, ok, err := awsingest.DiscoverTrail(e.ctx, c.trails)
		if err != nil {
			return fallback("trail discovery failed", err)
		}
		if !ok {
			return fallback("no trail delivers to S3", nil)
		}
		t = found
	}
	info["trail"] = t

	region := opts.trailRegion
	if region == "" {
		region = t.HomeRegion
	}
	if region == "" {
		region = "us-east-1"
	}
	cfg := awsingest.TrailConfig{Trail: t, Days: opts.days, Rescan: opts.trailRescan,
		Accounts: []string(opts.trailAccounts), Regions: []string(opts.trailRegions)}
	var scope awsingest.TrailScope
	probe := func(region string) (awsingest.Objects, error) {
		api := c.objects(region)
		pr := awsingest.NewTrail(cfg, api, nil)
		err := pr.Probe(e.ctx)
		scope = pr.Scope()
		return api, err
	}
	api, err := probe(region)
	if other, ok := awsingest.BucketRegion(err); ok && other != region {
		region = other
		api, err = probe(region)
	}
	if errors.Is(err, awsingest.ErrNoTrailStreams) {
		printTrailScope(e, opts, scope)
		return nil, info, fmt.Errorf("backfill: %w", err)
	}
	if errors.Is(err, awsingest.ErrNoTrailFiles) {
		if len(opts.trailAccounts) > 0 || len(opts.trailRegions) > 0 {
			// The run fails below; say what the filters found first.
			printTrailScope(e, opts, scope)
		}
		return fallback("the trail's bucket has no log files in the window", nil)
	}
	if err != nil {
		return fallback("the trail's bucket is not readable", err)
	}
	info["trail_region"] = region
	info["trail_rescan_seconds"] = opts.trailRescan.Seconds()
	_, _ = fmt.Fprintf(e.stderr, "simple-change backfill: reading the trail's log files from s3://%s/%s\n", t.Bucket, strings.TrimPrefix(t.Prefix, "/"))
	printTrailScope(e, opts, scope)
	if len(opts.trailAccounts) > 0 {
		info["trail_accounts"] = []string(opts.trailAccounts)
	}
	if len(opts.trailRegions) > 0 {
		info["trail_regions"] = []string(opts.trailRegions)
	}
	return &chosenTrail{cfg: cfg, api: api}, info, nil
}

// printTrailScope says, before any file is read, which accounts and regions
// of the bucket the run reads, and warns about filter entries the bucket has
// no directory for.
func printTrailScope(e *env, opts *backfillOpts, sc awsingest.TrailScope) {
	const p = "simple-change backfill: "
	acct := fmt.Sprintf("all %d accounts", len(sc.AccountsFound))
	if len(opts.trailAccounts) > 0 {
		acct = fmt.Sprintf("%d of %d accounts (%s)", len(sc.AccountsSelected), len(sc.AccountsFound), strings.Join(sc.AccountsSelected, ", "))
	}
	reg := fmt.Sprintf("all %d regions", len(sc.RegionsFound))
	if len(opts.trailRegions) > 0 {
		reg = fmt.Sprintf("%d of %d regions (%s)", len(sc.RegionsSelected), len(sc.RegionsFound), strings.Join(sc.RegionsSelected, ", "))
	}
	_, _ = fmt.Fprintf(e.stderr, "%splanned scope: %s, %s: %d account-region streams to read", p, acct, reg, sc.Selected)
	if sc.Excluded > 0 {
		_, _ = fmt.Fprintf(e.stderr, ", %d left out by --trail-regions", sc.Excluded)
	}
	_, _ = fmt.Fprintln(e.stderr)
	if len(sc.MissingAccounts) > 0 {
		_, _ = fmt.Fprintf(e.stderr, "%swarning: the bucket has no log files for --trail-accounts %s\n", p, strings.Join(sc.MissingAccounts, ", "))
	}
	if len(sc.MissingRegions) > 0 {
		_, _ = fmt.Fprintf(e.stderr, "%swarning: no selected account has log files for --trail-regions %s\n", p, strings.Join(sc.MissingRegions, ", "))
	}
}

// withTrailInfo adds how the source was chosen to the run's backfill telemetry.
func withTrailInfo(snap, info map[string]any) map[string]any {
	for k, v := range info {
		snap[k] = v
	}
	return snap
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
