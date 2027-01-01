// Package cli implements the simple-change command line.
package cli

//go:generate go run ../gendocs -out ../../docs

import (
	"bufio"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"maps"
	"os"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"runtime/pprof"
	"strings"
	"sync"
	"time"

	"github.com/LuD1161/SimpleChange/internal/attrib"
	"github.com/LuD1161/SimpleChange/internal/config"
	"github.com/LuD1161/SimpleChange/internal/entitykey"
	"github.com/LuD1161/SimpleChange/internal/export"
	"github.com/LuD1161/SimpleChange/internal/ids"
	"github.com/LuD1161/SimpleChange/internal/ingest"
	"github.com/LuD1161/SimpleChange/internal/normalize"
	"github.com/LuD1161/SimpleChange/internal/pgstore"
	"github.com/LuD1161/SimpleChange/internal/rawsource"
	"github.com/LuD1161/SimpleChange/internal/rules"
	"github.com/LuD1161/SimpleChange/internal/secret"
	"github.com/LuD1161/SimpleChange/internal/server"
	"github.com/LuD1161/SimpleChange/internal/source"
	"github.com/LuD1161/SimpleChange/internal/sqlitestore"
	"github.com/LuD1161/SimpleChange/internal/store"
	"github.com/LuD1161/SimpleChange/internal/telemetry"
	"github.com/LuD1161/SimpleChange/internal/tfstate"
	"github.com/LuD1161/SimpleChange/internal/timeline"
	"github.com/LuD1161/SimpleChange/internal/view"
)

// Default paths, relative to the working directory.
const (
	DefaultState     = ".simple-change/timeline.jsonl"
	DefaultTelemetry = ".simple-change/telemetry.jsonl"
)

// Command is one subcommand. The CLI reference (docs/cli.md) is generated
// from Commands.
type Command struct {
	Name    string // "timeline ingest"
	Summary string
	Example string
	flags   func(fs *flag.FlagSet) any
	run     func(e *env, opts any) error
}

// common flags every timeline command takes.
type common struct {
	state, telemetry, org, cpuprofile string
	db                                string
	// config is the config file: its database keys tune the database
	// connection of every command, and its Terraform states feed
	// attribution.
	config string
}

func (c *common) register(fs *flag.FlagSet) {
	fs.StringVar(&c.state, "state", DefaultState, "state file: its directory holds the default timeline store ("+DefaultDBFile+", SQLite), the fingerprint key and the onboarding log. With --db jsonl this file is the timeline itself, a JSONL snapshot (the store of earlier versions); ingest then locks <state>.lock while it rewrites it")
	fs.StringVar(&c.org, "org", "local", "org id the rows belong to")
	fs.StringVar(&c.telemetry, "telemetry", DefaultTelemetry, "file the run's telemetry summary line is appended to; - for stderr, off to disable")
	fs.StringVar(&c.cpuprofile, "cpuprofile", "", "write a pprof CPU profile to this file")
	fs.StringVar(&c.config, "config", config.Default, "config file (docs/config.md): the database keys tune the database connection; on commands that attribute, the Terraform states say which resources are managed in code. A missing default file means no config")
	fs.StringVar(&c.db, "db", "", "timeline store: postgres://... for Postgres, sqlite:///abs/path.db (or sqlite:relative/path.db) for a SQLite file on a local disk, or jsonl for the JSONL snapshot at --state; overrides "+pgstore.URLEnv+". With neither set, the timeline lives in "+DefaultDBFile+" in the directory of --state, a SQLite file created on first ingest. A database named here must be migrated first (simple-change db migrate). Prefer the variable: a password given here shows in the process list and the shell history. Never logged or written to telemetry")
}

type multi []string

func (m *multi) String() string     { return strings.Join(*m, ",") }
func (m *multi) Set(s string) error { *m = append(*m, s); return nil }

type ingestOpts struct {
	common
	rawFlags
	in             multi
	stdinFormat    string
	checkpoint     time.Duration
	checkpointRecs int
	lateGrace      time.Duration
	mode           string
	from, to       string
	windowFromTime time.Time
	windowToTime   time.Time
	batchSize      int
	sqliteCacheMB  int
	sessionBatch   int
	sessionGrace   time.Duration
	noRedact       bool
	workers        int
	progress       string
	skipDamaged    bool
}

type showOpts struct {
	common
	attribFlags
	entity  string
	all     bool
	at      string
	event   string
	json    bool
	verbose bool
}

type exportOpts struct {
	common
	out string
}

// attribFlags configure attribution, for every command that attributes.
type attribFlags struct {
	platformRoles multi
	owners        string
	config        *string // the common --config

	// The Terraform state index is read once per run, on first use.
	indexOnce sync.Once
	index     attrib.ManagedIndex
	indexErr  error
}

func (a *attribFlags) registerAttrib(fs *flag.FlagSet, configPath *string) {
	a.config = configPath
	fs.Var(&a.platformRoles, "platform-role", "ARN of the role your own remediation automation uses (arn:aws:iam::<account>:role/<name>); its sessions are attributed to it and marked actor_is_platform. A role of the same name in another account is not matched. Repeat for each account")
	fs.StringVar(&a.owners, "owners", "", "JSON object of IAM user ARN to the person its owner tag names, from an IAM inventory; owner tags of users created in the timeline are read without it")
}

// managed returns the Terraform state index of the config's states, read
// once per run; NoState when none are configured.
func (a *attribFlags) managed(e *env) (attrib.ManagedIndex, error) {
	a.indexOnce.Do(func() {
		cfg, err := loadConfig(*a.config)
		if err != nil {
			a.indexErr = err
			return
		}
		if len(cfg.Terraform.States) == 0 {
			a.index = attrib.NoState{}
			return
		}
		x, err := tfstate.Load(e.ctx, cfg.Terraform.States, tfstate.Options{Tel: e.tfTel})
		if err != nil {
			a.indexErr = err
			return
		}
		e.tfStates = x.States()
		a.index = x
	})
	return a.index, a.indexErr
}

// engine builds the attribution engine over a store, applying the
// store's manual actor rows. With read, it serves stored answers when they
// are ready for this configuration (attrib.Engine.ReadStored), saying on
// stderr why not when they are not (quiet: no line).
func (a *attribFlags) engine(e *env, st store.Store, org string, read, quiet bool) (*attrib.Engine, error) {
	owners := attrib.OwnerMap{}
	if a.owners != "" {
		if err := owners.LoadOwners(a.owners); err != nil {
			return nil, err
		}
	}
	for _, arn := range a.platformRoles {
		if _, err := attrib.PlatformRoleKey(arn); err != nil {
			return nil, usageError{"--platform-role: " + err.Error()}
		}
	}
	managed, err := a.managed(e)
	if err != nil {
		return nil, err
	}
	eng, err := attrib.NewForStore(e.ctx, st, org, attrib.Options{Managed: managed, Owners: owners, PlatformRoleARNs: a.platformRoles, Tel: e.attribTel})
	if err != nil {
		return nil, err
	}
	if err := e.readSetup(eng, st, org, attrib.NewConfig(a.platformRoles, owners), read, quiet); err != nil {
		return nil, err
	}
	return eng, nil
}

// readSetup applies the store's manual rows to eng and, with read, makes
// it serve stored answers when they are ready under cfg.
func (e *env) readSetup(eng *attrib.Engine, st store.Store, org string, cfg attrib.Config, read, quiet bool) error {
	if e.incrTel == nil && e.attribTel != nil {
		e.incrTel = &attrib.IncrTelemetry{}
	}
	if err := eng.LoadManual(e.ctx, st, org, e.manualTel); err != nil {
		return err
	}
	if !read {
		return nil
	}
	w := e.stderr
	if quiet {
		w = nil
	}
	return eng.ReadStored(e.ctx, st, org, cfg, w, e.readTel, e.incrTel)
}

// answerConfig is the configuration stored answers depend on (attrib.Config).
func (a *attribFlags) answerConfig() (attrib.Config, error) {
	owners := attrib.OwnerMap{}
	if a.owners != "" {
		if err := owners.LoadOwners(a.owners); err != nil {
			return attrib.Config{}, err
		}
	}
	return attrib.NewConfig(a.platformRoles, owners), nil
}

type attributeOpts struct {
	common
	attribFlags
	out  string
	full bool
}

type findOpts struct {
	common
	fp string
}

type rawOpts struct {
	common
	event string
	json  bool
}

type serveOpts struct {
	common
	attribFlags
	addr          string
	reload        time.Duration
	backfillDays  int
	minConfidence string
}

// Commands lists the subcommands.
func Commands() []*Command {
	return []*Command{
		{
			Name:    "timeline ingest",
			Summary: "Read CloudTrail records (JSONL, a JSON document, LookupEvents or EventBridge shapes; .gz accepted) into the timeline. Calls the rule set does not list are counted as unclassified; a successful write among them is kept as a no-rule row that names the call and caller but not what changed.",
			Example: "simple-events generate --out - | simple-change timeline ingest --in -",
			flags: func(fs *flag.FlagSet) any {
				o := &ingestOpts{}
				o.register(fs)
				fs.Var(&o.in, "in", "input file, directory (read recursively: .json, .jsonl, optionally .gz; CloudTrail-Digest skipped), or - for stdin; repeat for several (.json is one document, anything else JSONL; .gz is decompressed, and gzip on stdin is detected)")
				fs.StringVar(&o.stdinFormat, "stdin-format", "jsonl", "shape of --in - : jsonl (one record per line) or json (one document, such as a CloudTrail log file)")
				fs.DurationVar(&o.checkpoint, "checkpoint", 0, "with --in -: save the state this often while reading (e.g. 30s), so a stream that never ends keeps its progress; 0 saves only at the end. Ctrl-C then saves what was read and exits 130")
				fs.IntVar(&o.checkpointRecs, "checkpoint-records", 0, "with --in -: also save after this many records; 0 turns it off")
				o.registerRaw(fs)
				sessionGraceFlag(fs, &o.sessionGrace)
				noRedactFlag(fs, &o.noRedact)
				fs.DurationVar(&o.lateGrace, "late-grace", 15*time.Minute, "at a checkpoint or on Ctrl-C, claim coverage only up to the newest eventTime read minus this, since CloudTrail delivers records minutes late and out of order; the full span is claimed when the stream ends")
				fs.StringVar(&o.mode, "mode", string(timeline.ModeBackfill), "ingest mode recorded on rows: backfill or live")
				fs.StringVar(&o.from, "window-from", "", "RFC 3339 start of the span the inputs fully cover; give it with --window-to when you know the span (an S3 export of a whole day, say). Without it each file claims, per account, region and event class, only from its earliest to its latest eventTime, which under-claims when a region's first event comes late in a file")
				fs.StringVar(&o.to, "window-to", "", "RFC 3339 end of the span the inputs fully cover; see --window-from")
				fs.IntVar(&o.batchSize, "batch-size", ingest.DefaultBatchSize, "events written to the store per batch; on a database each batch is one transaction")
				fs.IntVar(&o.sqliteCacheMB, "sqlite-cache-mb", defaultSQLiteCacheMB, "SQLite page cache for bulk writes, in MiB (SQLite store only); lower it on a small machine")
				fs.IntVar(&o.sessionBatch, "sqlite-session-batch", defaultSQLiteSessionBatch, "STS sessions staged between merges (SQLite store only): sessions are appended to a staging table and moved into the session indexes in one transaction every this many, and before the run ends, which writes far fewer index pages on a large database; 0 writes them with their events")
				fs.IntVar(&o.workers, "workers", 0, "parse and normalize this many input files at once (the CPU-heavy part of a backfill); the store is still written by one goroutine in input order, so the change rows, attribution and telemetry are identical at any value (the audit-only observed_at timestamp is wall-clock at parse and varies run-to-run regardless). 0 (the default) uses one worker per CPU the process may use (GOMAXPROCS, which follows a container's CPU limit), capped at 8; 1 reads sequentially. Applies to file inputs only, not a stream on - ")
				fs.StringVar(&o.progress, "progress", "auto", "print progress to stderr while reading: auto (only when stderr is a terminal), on or off")
				fs.BoolVar(&o.skipDamaged, "skip-damaged", false, "skip an input that cannot be read to its end because the file itself is damaged (will not open, will not decode, or its CloudTrail stream is truncated or corrupt) and go on to the next, instead of stopping the run; a malformed record is skipped per-record with a warning either way. Each skipped file is listed on stderr and no coverage is claimed for it, and the run exits non-zero so a caller notices that not every input was read")
				return o
			},
			run: runIngest,
		},
		{
			Name:    "timeline show",
			Summary: "Print one entity's timeline: incarnations, each change with its value and derived before value, flags, and who made it (attribution with confidence). --verbose adds event ids, attribution evidence, identity reasoning and whole values.",
			Example: "simple-change timeline show --entity arn:aws:s3:::example-bucket",
			flags: func(fs *flag.FlagSet) any {
				o := &showOpts{}
				o.register(fs)
				o.registerAttrib(fs, &o.common.config)
				fs.StringVar(&o.entity, "entity", "", "subject as the source names it, for example an ARN (required)")
				fs.BoolVar(&o.all, "all", false, "show every incarnation, not only the current one")
				fs.StringVar(&o.at, "at", "", "show the incarnation holding the row at this RFC 3339 time (a stable link)")
				fs.StringVar(&o.event, "event", "", "with --at: the row's source_event_id, when rows of that second are in different incarnations")
				fs.BoolVar(&o.json, "json", false, "print the derived view as JSON")
				fs.BoolVar(&o.verbose, "verbose", false, "print every row in full: actor and identity reasoning on each row, event id, raw record reference, flags, before-value event ids and untruncated values")
				fs.BoolVar(&o.verbose, "v", false, "short for --verbose")
				return o
			},
			run: runShow,
		},
		{
			Name:    "timeline export",
			Summary: "Write every successful row in the SimpleEvents timeline predictions format, for simple-events score-timeline.",
			Example: "simple-change timeline export --out pred.jsonl",
			flags: func(fs *flag.FlagSet) any {
				o := &exportOpts{}
				o.register(fs)
				fs.StringVar(&o.out, "out", "-", "output file, - for stdout")
				return o
			},
			run: runExport,
		},
		{
			Name: "timeline attribute",
			Summary: "Say who made each stored change, through which path, and whether it was planned in code: one JSON line per event with the actor, an explicit confidence, the evidence in plain sentences, and the ClickOps and planned-in-code flags. " +
				"An event no rule can attribute says so, with the reason. Rules and confidence: docs/attribution.md.",
			Example: "simple-change timeline attribute --platform-role arn:aws:iam::111111111111:role/remediation-bot --out attribution.jsonl",
			flags: func(fs *flag.FlagSet) any {
				o := &attributeOpts{}
				o.register(fs)
				o.registerAttrib(fs, &o.common.config)
				fs.StringVar(&o.out, "out", "-", "output file, - for stdout")
				fs.BoolVar(&o.full, "full", false, "attribute every event with the full engine instead of reading the answers the database store keeps (docs/adr/0022-incremental-attribution.md); the output is the same")
				return o
			},
			run: runAttribute,
		},
		{
			Name:    "timeline find",
			Summary: "List every change where a secret with this fingerprint was set. Rows never hold a secret, only its hint: its length, a few edge characters when the value is long, and fp:, a keyed fingerprint that is the same for the same value within one install.",
			Example: "simple-change timeline find --fp fp:3f9c",
			flags: func(fs *flag.FlagSet) any {
				o := &findOpts{}
				o.register(fs)
				fs.StringVar(&o.fp, "fp", "", "fingerprint as timeline show prints it: fp: and at least 4 hex characters; a prefix matches (required)")
				return o
			},
			run: runFind,
		},
		{
			Name:    "timeline raw",
			Summary: "Print the CloudTrail record a change came from, as CloudTrail logged it, and where it was read (file#L12, s3://bucket/key#3). Every field that can hold a secret was replaced by its hint (length and fp: fingerprint) or by simplechange_redacted before the record was stored, unless it was ingested with --no-redact: such a record is printed as logged and marked UNREDACTED. Records are kept only for events that became changes.",
			Example: "simple-change timeline raw --event 3e5d6f70-0000-4000-8000-000000000001",
			flags: func(fs *flag.FlagSet) any {
				o := &rawOpts{}
				o.register(fs)
				fs.StringVar(&o.event, "event", "", "CloudTrail eventID, as timeline show --verbose or the change page prints it (required)")
				fs.BoolVar(&o.json, "json", false, "print the records as the API's JSON (GET /sec/change/events/{id}/raw)")
				return o
			},
			run: runRaw,
		},
		{
			Name: "serve",
			Summary: "Serve the web UI (at /; the pages without JavaScript under /classic/) and its API (docs/openapi.json) from the state file, or from the database when a database URL is set, re-reading it as a running ingest saves, so results show while the backfill is still reading. " +
				"Without " + server.TokensEnv + " it serves --org to everyone and listens on loopback only; with it (org=token,...), every request needs a bearer token and sees only its own org.",
			Example: "simple-change serve --addr 127.0.0.1:8080   # then open http://127.0.0.1:8080/",
			flags: func(fs *flag.FlagSet) any {
				o := &serveOpts{}
				o.register(fs)
				o.registerAttrib(fs, &o.common.config)
				fs.StringVar(&o.addr, "addr", "127.0.0.1:8080", "address to listen on; a non-loopback address needs "+server.TokensEnv)
				fs.DurationVar(&o.reload, "reload", 2*time.Second, "how often to check the state file for new rows")
				fs.IntVar(&o.backfillDays, "backfill-days", server.DefaultBackfillDays, "days of history the backfill reads; progress is measured against this window")
				fs.StringVar(&o.minConfidence, "min-confidence", server.DefaultMinConfidence, "lowest attribution confidence that counts as explained: low, medium or high")
				return o
			},
			run: runServe,
		},
		actorCommands()[0],
		actorCommands()[1],
		actorCommands()[2],
		dbMigrateCommand(),
		dbMergeCommand(),
		dbPruneCommand(),
		dbImportCommand(),
		backfillCommand(),
	}
}

// FlagSet returns a command's flag set, for docs.
func (c *Command) FlagSet(out io.Writer) (*flag.FlagSet, any) {
	fs := flag.NewFlagSet("simple-change "+c.Name, flag.ContinueOnError)
	fs.SetOutput(out)
	o := c.flags(fs)
	return fs, o
}

type env struct {
	ctx            context.Context
	stdin          io.Reader
	stdout, stderr io.Writer
	log            *slog.Logger
	now            func() time.Time
	args           []string
	command        string
	started        time.Time
	rules          *rules.Set
	// attribTel holds the attribution counters of a command that
	// attributes; nil otherwise.
	attribTel *attrib.Telemetry
	// incrTel holds the stored attribution answer counters (ADR-0022) of
	// a command that updates or reads them.
	incrTel *attrib.IncrTelemetry
	// readTel and manualTel count how reads went (stored answers or the
	// full engine) and which manual rows matched.
	readTel   *attrib.ReadTelemetry
	manualTel *attrib.ManualTelemetry
	// stagedErr is why sessions an earlier ingest left staged could not be
	// merged when the store was opened (mergeStaged).
	stagedErr error
	// rawReads counts the full records read back; rawS3 replaces the S3
	// client they are read with in tests (nil: the AWS SDK default).
	rawReads *telemetry.RawReads
	rawS3    func(context.Context) (rawsource.S3Getter, error)
	// tfTel holds the Terraform state index counters of a command that
	// attributes, and tfStates the states it read.
	tfTel    *tfstate.Telemetry
	tfStates []tfstate.State
	// serve is the serve command's counters, added to its summary line.
	serve *telemetry.ServeSummary
	prune map[string]uint64
	// sessionPrune holds the counts of the end-of-run session prune of
	// ingest and store-mode backfill; nil when none ran.
	sessionPrune map[string]any
	// redactionOff is set when the run stored values unredacted
	// (--no-redact or redaction.disabled).
	redactionOff bool
	// backend is where the command keeps its state: "postgres" or "sqlite"
	// for a command that uses a database, else the JSONL snapshot. pgTel
	// and sqlTel hold that database store's counters.
	backend string
	// defaultStore is set when the command used the default SQLite file
	// (no --db and no SIMPLE_CHANGE_DATABASE_URL).
	defaultStore bool
	// importTel holds the counts of `db import`; nil otherwise.
	importTel map[string]any
	// mergeTel holds the local counters and elapsed time of `db merge`.
	mergeTel map[string]any
	pgTel    *pgstore.Telemetry
	sqlTel   *sqlitestore.Telemetry
	// storeTel holds the store counters every backend reports (write
	// batches, entity reads) of a command that uses the timeline store.
	storeTel *telemetry.Store
	// backfillTel holds the CloudTrail backfill counters of `backfill`; nil
	// otherwise. It is folded into the run summary under Store["backfill"].
	backfillTel map[string]any
	// sourceTel counts what each input source delivered (ingest's --in,
	// backfill's LookupEvents or trail reader); nil when telemetry is off.
	sourceTel *telemetry.Sources
	// sqliteIngest tunes SQLite connections for a bulk timeline ingest
	// (larger cache, fewer WAL checkpoints); nil on every other command.
	sqliteIngest *sqliteIngestTuning
}

// Usage is the top-level help text.
func Usage() string {
	var b strings.Builder
	b.WriteString("simple-change: who changed what, and was it planned\n\nUsage:\n")
	for _, c := range Commands() {
		fmt.Fprintf(&b, "  simple-change %-16s %s\n", c.Name, firstSentence(c.Summary))
	}
	b.WriteString("  simple-change version          print the build version and rule-set version\n")
	b.WriteString("\nRun `simple-change <command> -h` for a command's flags.\n")
	return b.String()
}

func firstSentence(s string) string {
	if i := strings.Index(s, ". "); i >= 0 {
		return s[:i+1]
	}
	return s
}

// Run runs the CLI and returns the exit code.
func Run(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	return run(ctx, args, stdout, stderr, time.Now)
}

// stdin is what --in - reads; tests swap it.
var stdin io.Reader = os.Stdin

// loadRules returns the rule set; tests swap it for one with secret fields.
var loadRules = rules.Default

func run(ctx context.Context, args []string, stdout, stderr io.Writer, now func() time.Time) int {
	// Ingest progress prints from its own goroutine while the command writes
	// its own lines, so every write to stderr takes one lock.
	stderr = ingest.Locked(stderr)
	rs, err := loadRules()
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "simple-change:", err)
		return 1
	}
	if len(args) == 0 || args[0] == "-h" || args[0] == "--help" || args[0] == "help" {
		_, _ = fmt.Fprint(stdout, Usage())
		if len(args) == 0 {
			return 2
		}
		return 0
	}
	if args[0] == "version" {
		_, _ = fmt.Fprintf(stdout, "simple-change %s\nrules %s\n", telemetry.BuildVersion(), rs.NormalizerVersion)
		return 0
	}
	var cmd *Command
	rest := args[1:]
	for _, c := range Commands() {
		if c.Name == args[0] {
			cmd = c
		}
		if len(args) > 1 && c.Name == args[0]+" "+args[1] {
			cmd, rest = c, args[2:]
		}
	}
	if cmd == nil {
		_, _ = fmt.Fprintf(stderr, "simple-change: unknown command %q\n\n%s", strings.Join(args, " "), Usage())
		return 2
	}
	fs, opts := cmd.FlagSet(stderr)
	if err := fs.Parse(rest); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if fs.NArg() > 0 {
		_, _ = fmt.Fprintf(stderr, "simple-change %s: unexpected argument %q\n", cmd.Name, fs.Arg(0))
		return 2
	}
	e := &env{ctx: ctx, stdin: stdin, stdout: stdout, stderr: stderr, now: now, args: redactArgs(args), command: cmd.Name, started: now(), rules: rs,
		log: slog.New(slog.NewTextHandler(stderr, &slog.HandlerOptions{Level: slog.LevelWarn}))}
	c := commonOf(opts)
	if c.cpuprofile != "" {
		f, err := os.Create(c.cpuprofile)
		if err != nil {
			_, _ = fmt.Fprintln(stderr, "simple-change:", err)
			return 1
		}
		if err := pprof.StartCPUProfile(f); err != nil {
			_ = f.Close()
			_, _ = fmt.Fprintln(stderr, "simple-change:", err)
			return 1
		}
		defer func() { pprof.StopCPUProfile(); _ = f.Close() }()
	}
	if err := e.applyIgnoredCalls(c); err != nil {
		_, _ = fmt.Fprintf(stderr, "simple-change %s: %v\n", cmd.Name, err)
		return 1
	}
	pending := startUpdateCheck(e, c)
	defer pending.Finish()
	if cmd.Name == "serve" {
		// serve runs until stopped: print any notice as soon as the
		// answer is in (Finish acts once; the deferred call is then a no-op).
		go pending.Finish()
	}
	if err := cmd.run(e, opts); err != nil {
		_, _ = fmt.Fprintf(stderr, "simple-change %s: %v\n", cmd.Name, err)
		var ue usageError
		if errors.As(err, &ue) {
			return 2
		}
		if errors.Is(err, ingest.ErrInterrupted) {
			return 130
		}
		return 1
	}
	return 0
}

type usageError struct{ msg string }

func (u usageError) Error() string { return u.msg }

func commonOf(o any) *common {
	switch v := o.(type) {
	case *ingestOpts:
		return &v.common
	case *showOpts:
		return &v.common
	case *exportOpts:
		return &v.common
	case *findOpts:
		return &v.common
	case *rawOpts:
		return &v.common
	case *attributeOpts:
		return &v.common
	case *serveOpts:
		return &v.common
	case *dbMigrateOpts:
		return &v.common
	case *dbPruneOpts:
		return &v.common
	case *dbImportOpts:
		return &v.common
	case *dbMergeOpts:
		return &v.common
	case *backfillOpts:
		return &v.common
	case *actorSetOpts:
		return &v.common
	case *actorListOpts:
		return &v.common
	case *actorRevokeOpts:
		return &v.common
	}
	panic("cli: unknown options type")
}

// applyIgnoredCalls applies the config file's ignored_calls keys to the
// rule set, so ingest leaves out what the deployment asked and serve lists
// the same calls as not stored. A note (a call added that is already
// ignored, or kept that is not) is a warning, not an error.
func (e *env) applyIgnoredCalls(c *common) error {
	cfg, err := loadConfig(c.config)
	if err != nil {
		return err
	}
	rs, notes, err := e.rules.WithIgnored(cfg.IgnoredCalls.Add, cfg.IgnoredCalls.Keep)
	if err != nil {
		return fmt.Errorf("config %s: %w", c.config, err)
	}
	for _, n := range notes {
		e.log.Warn(n, "config", c.config)
	}
	e.rules = rs
	return nil
}

// loadConfig reads the config file: a missing default file is an empty
// config, a path given explicitly must exist.
func loadConfig(path string) (config.Config, error) {
	return config.Load(path, path != config.Default)
}

// loadState reads the snapshot; a missing file is an empty store.
func loadState(path string) (*store.Memory, error) {
	m := store.NewMemory()
	f, err := os.Open(path)
	if errors.Is(err, os.ErrNotExist) {
		return m, nil
	}
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	if err := m.Load(f); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return m, nil
}

// saveState writes the snapshot to a temporary file, syncs it to disk and
// renames it into place, then syncs the directory, so neither an
// interrupted run nor a power loss leaves a half-written or empty state.
// The caller holds the state lock (lockState). If the directory cannot be
// synced after the rename, the new state is in place but its durability is
// not confirmed: that is a warning, not a failure.
func saveState(path string, m *store.Memory, log *slog.Logger) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".timeline-*.tmp")
	if err != nil {
		return err
	}
	if err := m.Save(tmp); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmp.Name())
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmp.Name())
		return err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmp.Name())
		return err
	}
	if err := os.Rename(tmp.Name(), path); err != nil {
		return err
	}
	if err := syncDir(filepath.Dir(path)); err != nil {
		log.Warn("state written, durability not confirmed: syncing its directory failed", "state", path, "err", err)
	}
	return nil
}

// writeTelemetry appends the run summary. Telemetry problems are reported
// but never fail the command they describe.
// A failed command writes its summary too, with the error, so a run that
// stops part-way still leaves a record of what it read.
func (e *env) writeTelemetry(c *common, mode string, ing *telemetry.Ingest, rd *telemetry.Read, cmdErr error) {
	if c.telemetry == "off" {
		return
	}
	run := telemetry.NewRun(ids.New(), e.command, e.args, e.started)
	run.PeakRSSBytes = telemetry.PeakRSS()
	s := telemetry.Summarize(run, e.now(), timeline.SourceCloudTrail, mode, e.rules.NormalizerVersion, ing, rd)
	s.Attribution = e.attribTel.Snapshot()
	s.StoredAnswers = e.incrTel.Snapshot()
	if rt := e.readTel.Snapshot(); rt != nil {
		if s.StoredAnswers == nil {
			s.StoredAnswers = map[string]any{}
		}
		s.StoredAnswers["read_choice"] = rt
		s.StoredAnswers["manual_matches"] = e.manualTel.Snapshot()
	}
	s.TerraformState = e.tfTel.Snapshot()
	if len(e.tfStates) > 0 {
		s.TerraformStates = e.tfStates
	}
	s.Serve = e.serve
	s.RawReads = e.rawReads.Snapshot()
	s.Prune = e.prune
	s.Sources = e.sourceTel.Snapshot()
	s.Store = map[string]any{"backend": "jsonl"}
	if e.backend != "" {
		s.Store["backend"] = e.backend
	}
	s.Store["default_store"] = e.defaultStore
	if e.importTel != nil {
		s.Store["import"] = e.importTel
	}
	if e.mergeTel != nil {
		s.Store["merge"] = e.mergeTel
	}
	maps.Copy(s.Store, e.pgTel.Snapshot())
	maps.Copy(s.Store, e.sqlTel.Snapshot())
	maps.Copy(s.Store, e.storeTel.Snapshot())
	s.Run.PeakRSSBytes = telemetry.PeakRSS()
	if e.backfillTel != nil {
		s.Store["backfill"] = e.backfillTel
	}
	if e.sessionPrune != nil {
		s.Store["session_prune"] = e.sessionPrune
	}
	if e.redactionOff {
		s.Redaction = "off"
	}
	if cmdErr != nil {
		s.Error = cmdErr.Error()
	}
	var err error
	if c.telemetry == "-" {
		err = telemetry.WriteJSONL(e.stderr, s)
	} else {
		err = telemetry.AppendFile(c.telemetry, s)
	}
	if err != nil {
		e.log.Warn("telemetry not written", "err", err)
	}
}

func runIngest(e *env, o any) (err error) {
	opts := o.(*ingestOpts)
	if len(opts.in) == 0 {
		return usageError{"--in is required"}
	}
	stdins := 0
	for _, p := range opts.in {
		if p == "-" {
			stdins++
		}
	}
	if stdins > 1 {
		return usageError{"--in - (stdin) can be given only once"}
	}
	if opts.checkpoint < 0 || opts.checkpointRecs < 0 || opts.lateGrace < 0 {
		return usageError{"--checkpoint, --checkpoint-records and --late-grace must not be negative"}
	}
	if opts.batchSize < 1 {
		return usageError{"--batch-size must be at least 1"}
	}
	if opts.sqliteCacheMB < 1 {
		return usageError{"--sqlite-cache-mb must be at least 1"}
	}
	if opts.sessionBatch < 0 {
		return usageError{"--sqlite-session-batch must not be negative"}
	}
	if opts.workers < 0 {
		return usageError{"--workers must not be negative"}
	}
	if opts.workers == 0 {
		opts.workers = defaultIngestWorkers()
	}
	if opts.progress != "auto" && opts.progress != "on" && opts.progress != "off" {
		return usageError{fmt.Sprintf("--progress must be auto, on or off, not %q", opts.progress)}
	}
	if opts.stdinFormat != "jsonl" && opts.stdinFormat != "json" {
		return usageError{fmt.Sprintf("--stdin-format must be jsonl or json, not %q", opts.stdinFormat)}
	}
	mode := timeline.Mode(opts.mode)
	if mode != timeline.ModeBackfill && mode != timeline.ModeLive {
		return usageError{fmt.Sprintf("--mode must be backfill or live, not %q", opts.mode)}
	}
	for _, w := range []struct {
		s string
		t *time.Time
	}{{opts.from, &opts.windowFromTime}, {opts.to, &opts.windowToTime}} {
		if w.s != "" {
			if *w.t, err = time.Parse(time.RFC3339, w.s); err != nil {
				return usageError{fmt.Sprintf("bad window time %q: %v", w.s, err)}
			}
		}
	}
	var tel *telemetry.Ingest
	if opts.telemetry != "off" {
		tel = telemetry.NewIngest(e.started)
		e.incrTel = &attrib.IncrTelemetry{}
	}
	defer func() { e.writeTelemetry(&opts.common, string(mode), tel, nil, err) }()
	// Directories are listed before the state is opened, so an empty one
	// fails without touching it.
	inputs, err := source.Paths(opts.in, e.stdin, opts.stdinFormat == "json")
	if err != nil {
		return err
	}
	e.newStoreTel(&opts.common)
	e.newSourceTel(&opts.common)
	// Ingest bulks writes into SQLite: a larger page cache and a higher WAL
	// auto-checkpoint threshold cut how much is written, and the WAL is
	// truncated when the run ends.
	e.sqliteIngest = &sqliteIngestTuning{CacheKiB: opts.sqliteCacheMB * 1024, AutoCheckpointPages: ingestWALAutoCheckpointPages}
	db, err := e.openDB(&opts.common, openWrite)
	if err != nil {
		return err
	}
	// With a database, each batch commits as it is written and the batch
	// transaction's lock keeps one writer per org (Postgres: an advisory
	// lock; SQLite: BEGIN IMMEDIATE): there is no snapshot to lock, load or
	// save.
	var mem *store.Memory
	var st store.Store
	if db != nil {
		defer db.Close()
		st = db
		defer e.tuneIngestGC()()
	} else {
		unlock, err := lockState(e.ctx, opts.state)
		if err != nil {
			return err
		}
		defer unlock()
		if mem, err = loadState(opts.state); err != nil {
			return err
		}
		st = mem
	}
	save := func() error {
		if mem == nil {
			return nil
		}
		return saveState(opts.state, mem, e.log)
	}
	// The first ingest of an org is when its account was connected: the
	// start of the time-to-first-insight clock (docs/telemetry.md).
	if opts.telemetry != "off" {
		e.noteConnected(opts.org, opts.state)
	}
	h, err := e.hinter(&opts.common, opts.noRedact)
	if err != nil {
		return err
	}
	tel.TrackIgnored(e.rules.IgnoredNames())
	n := &normalize.Normalizer{Rules: e.rules, Org: opts.org, Mode: mode, Tel: tel, Hinter: h}
	if err := opts.apply(n, opts.config); err != nil {
		return err
	}
	defer e.noteNoPointer(&opts.rawFlags, n)
	// Only SQLite stages sessions and merges them now and then (ADR-0021);
	// Postgres and the JSONL snapshot write them with their events, as
	// before. Sessions a killed run left staged are merged first, even when
	// this run does not stage, so they never land after a newer version; the
	// open tried already (mergeStaged), and this fails the run if it cannot.
	var merge func(context.Context) error
	if d, ok := db.(*sqlitestore.DB); ok {
		if err := d.MergeSessions(e.ctx); err != nil {
			return err
		}
	}
	if d, ok := db.(*sqlitestore.DB); ok && opts.sessionBatch > 0 {
		d.SetSessionStaging(true)
		merge = d.MergeSessions
	}
	r := ingest.New(ingest.Options{Normalizer: n, Store: store.Instrumented(st, e.storeTel), Now: e.now, Log: e.log,
		WindowFrom: opts.windowFromTime, WindowTo: opts.windowToTime, BatchSize: opts.batchSize, StoreTel: e.storeTel, Workers: opts.workers, SkipDamaged: opts.skipDamaged,
		SessionMerge: merge, SessionBatch: opts.sessionBatch})
	// Progress goes to stderr while reading: on when asked, or when stderr is
	// a terminal under the default. It samples atomics off the hot path, so it
	// does not change the numbers the run measures. A checkpointed stream
	// prints its own state, so progress stays off there.
	var pr *ingest.Progress
	if cp := opts.checkpoint; (opts.progress == "on" || (opts.progress == "auto" && ingest.IsTerminal(e.stderr))) && cp == 0 && opts.checkpointRecs == 0 {
		pr = ingest.NewProgress(e.stderr, r, countIngestFiles(opts.in), 0, e.now)
		defer pr.Stop()
	}
	var cp *ingest.Checkpoints
	if opts.checkpoint > 0 || opts.checkpointRecs > 0 {
		cp = &ingest.Checkpoints{Every: opts.checkpoint, Records: opts.checkpointRecs, Grace: opts.lateGrace,
			Save: save, Stop: e.ctx.Done()}
	}
	err = ingestAll(e, r, source.Counted(inputs, e.sourceTel), cp, save)
	if errors.Is(err, ingest.ErrInterrupted) {
		where := opts.state
		switch {
		case e.defaultStore:
			where = defaultDBPath(opts.state)
		case db != nil:
			where = "the database"
		}
		return interruptedError(err, where, db != nil)
	}
	if err == nil {
		// Before the save, so the snapshot written is the pruned one.
		err = e.pruneSessions(&opts.common, opts.sessionGrace, st, opts.org, pr)
	}
	if err == nil && db != nil {
		e.updateStoredAnswers(db, st, opts.org)
	}
	if err == nil {
		if err = save(); err != nil {
			err = fmt.Errorf("saving state: %w", err)
		}
	}
	if err == nil {
		if d, ok := db.(*sqlitestore.DB); ok {
			if cerr := d.Checkpoint(e.ctx); cerr != nil {
				e.log.Warn("SQLite WAL checkpoint failed at the end of ingest", "err", cerr)
			}
		}
	}
	if err != nil {
		return err
	}
	if pg, ok := db.(*pgstore.DB); ok {
		// Every month's partition is created before it is written to, so
		// the DEFAULT partitions should hold nothing; the count goes to
		// telemetry, and a non-zero count is worth a warning.
		if n, derr := pg.DefaultPartitionRows(e.ctx); derr != nil {
			e.log.Warn("default partitions not counted", "err", derr)
		} else if n > 0 {
			e.log.Warn("rows in the DEFAULT partitions: retention cannot drop them by month", "rows", n)
		}
	}
	if tel != nil {
		_, _ = fmt.Fprintf(e.stderr, "simple-change: %d records, %d CloudTrail events, %d rows written, %d deduplicated, %d unclassified (%d kept as no-rule rows), %d ignored as noise, %d not CloudTrail, %d malformed, %d failed calls with no subject (no row), %d writes with no row kept for the Unexplained page\n",
			tel.RecordsRead.Load(), tel.EventsRead.Load(), tel.RowsWritten.Load(), tel.RowsDeduplicated.Load(),
			tel.EventsUnclassified.Load(), tel.EventsNoRule.Load(), tel.EventsIgnored.Load(), tel.RecordsNotCloudTrail.Load(), tel.RecordsMalformed.Load(), tel.EventsFailedNoSubject.Load(),
			tel.EventsDropped.Load())
		printIgnored(e.stderr, tel)
	}
	// A --skip-damaged run that skipped a file lists each one and exits
	// non-zero: the writes and coverage it did make are saved, but the caller
	// is told that not every input was read.
	if sk := r.Skipped(); len(sk) > 0 {
		for _, s := range sk {
			_, _ = fmt.Fprintf(e.stderr, "simple-change: skipped damaged input %s: %v\n", s.Ref, s.Err)
		}
		_, _ = fmt.Fprintf(e.stderr, "simple-change: %d damaged input file(s) skipped; no coverage was claimed for them\n", len(sk))
		return skippedDamagedError{len(sk)}
	}
	return nil
}

// skippedDamagedError reports that ingest finished but skipped one or more
// damaged inputs under --skip-damaged. What it read is saved; the non-zero exit
// flags that not every input was read, so a caller (a cron backfill) notices
// instead of trusting a clean exit. The skipped files are listed before it is
// returned.
type skippedDamagedError struct{ n int }

func (e skippedDamagedError) Error() string {
	return fmt.Sprintf("completed but skipped %d damaged input file(s); their coverage was not claimed (see the list above)", e.n)
}

// defaultIngestWorkers is the default --workers: one per allowed CPU
// (GOMAXPROCS follows a container's CPU quota on current Go, which NumCPU
// ignores), capped at 8, since past a point the single store writer, not
// parsing, is the limit, and more workers only hold more files in memory at
// once. The stored result is the same at any value, so the default only
// trades CPU and memory for speed.
func defaultIngestWorkers() int {
	n := runtime.GOMAXPROCS(0)
	if n > 8 {
		n = 8
	}
	if n < 1 {
		n = 1
	}
	return n
}

// countIngestFiles counts the input files behind --in, for the progress ETA:
// a file is one, a directory is its readable files, and stdin (-) makes the
// total unknown (0), since a stream has no length. It is best-effort: a count
// it cannot take becomes 0, and progress then shows the count without an ETA.
func countIngestFiles(paths []string) int {
	total := 0
	for _, p := range paths {
		if p == "-" {
			return 0
		}
		fi, err := os.Stat(p)
		if err != nil {
			continue
		}
		if !fi.IsDir() {
			total++
			continue
		}
		_ = filepath.WalkDir(p, func(_ string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() {
				return nil
			}
			if n := d.Name(); !strings.HasPrefix(n, ".") && hasIngestSuffix(n) {
				total++
			}
			return nil
		})
	}
	return total
}

// hasIngestSuffix reports whether a file name is one ingest reads from a
// directory (see source.Dir): a JSON document or JSON lines, optionally
// gzipped.
func hasIngestSuffix(name string) bool {
	for _, s := range []string{".json", ".json.gz", ".jsonl", ".jsonl.gz"} {
		if strings.HasSuffix(name, s) {
			return true
		}
	}
	return false
}

// taskSuccess is the one ignored call that can be a person's decision: the
// approval a Step Functions workflow waits for.
const taskSuccess = "states.amazonaws.com/SendTaskSuccess"

// printIgnored lists the ignored calls by name after the run's summary
// line, so what the ignore list left out stays visible.
func printIgnored(w io.Writer, tel *telemetry.Ingest) {
	counts := tel.IgnoredCounts()
	if len(counts) == 0 {
		return
	}
	parts := make([]string, len(counts))
	approvals := uint64(0)
	for i, c := range counts {
		if c.Name == taskSuccess {
			approvals = c.Count
		}
		parts[i] = fmt.Sprintf("%s %d", c.Name, c.Count)
	}
	_, _ = fmt.Fprintf(w, "simple-change: ignored as noise, by call: %s (change the list with ignored_calls in the config file)\n", strings.Join(parts, ", "))
	if approvals > 0 {
		_, _ = fmt.Fprintf(w, "simple-change: some workflows use SendTaskSuccess for a person's approval of a step; to store who sent the %d ignored here, add {\"event_source\": \"states.amazonaws.com\", \"event_name\": \"SendTaskSuccess\"} to ignored_calls.keep in the config file and ingest these logs again\n", approvals)
	}
}

// ingestAll reads every input of src, then finishes the run. With the
// JSONL store nothing is saved when an input fails: the state on disk stays
// as it was. With a database the batches committed before the failure stay;
// a rerun deduplicates them, and no coverage is claimed for the failed
// input. Stdin counts as one input like a file. With cp, stdin is read with
// checkpoints, and Ctrl-C (the cancelled context) ends it with a last
// checkpoint instead of discarding it.
//
// Ctrl-C often ends the writer of a pipe too, so stdin reaches its end
// before the read sees the stop. Every input was then read whole: the run
// is finished and saved as if it had not been stopped (Finish must not see
// the cancelled context, or its store calls fail half-way), and the error
// still says the run was interrupted, so the exit code is 130. An error
// from a read the stop cut off is reported as an interruption, not as the
// store call that saw the cancelled context.
func ingestAll(e *env, r *ingest.Run, src source.Source, cp *ingest.Checkpoints, save func() error) error {
	err := src.Read(e.ctx, r.Consumer(cp))
	if e.ctx.Err() == nil {
		if err != nil {
			return err
		}
		return r.Finish(e.ctx)
	}
	cps := cp != nil
	switch {
	case cps && errors.Is(err, ingest.ErrInterrupted):
		// The last checkpoint is saved; nothing after it is claimed.
		return &interrupted{kind: interruptedAtCheckpoint, checkpoints: true}
	case err == nil:
		if err := r.Finish(context.WithoutCancel(e.ctx)); err != nil {
			return err
		}
		if err := save(); err != nil {
			return fmt.Errorf("saving state: %w", err)
		}
		return &interrupted{kind: interruptedAfterEnd, checkpoints: cps}
	case errors.Is(err, ingest.ErrInterrupted) || errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded):
		return &interrupted{kind: interruptedMidInput, checkpoints: cps}
	default:
		return &interrupted{kind: interruptedMidInput, checkpoints: cps, cause: err}
	}
}

type interruptedKind int

const (
	interruptedAtCheckpoint interruptedKind = iota // a last checkpoint was taken
	interruptedAfterEnd                            // every input was read to its end and saved
	interruptedMidInput                            // the stop cut an input off
)

// interrupted is an ingest that Ctrl-C ended. It wraps
// ingest.ErrInterrupted, so the command exits 130.
type interrupted struct {
	kind        interruptedKind
	checkpoints bool  // the run saved checkpoints while reading stdin
	cause       error // an error other than the cancellation itself, if any
}

func (i *interrupted) Error() string { return ingest.ErrInterrupted.Error() }
func (i *interrupted) Unwrap() error { return ingest.ErrInterrupted }

// interruptedError says what an interrupted ingest kept in where and how to
// go on. database is whether the store commits each batch as it goes.
func interruptedError(err error, where string, database bool) error {
	var i *interrupted
	if !errors.As(err, &i) {
		return fmt.Errorf("%w: the rows read so far are saved in %s; run again on the same state to resume", err, where)
	}
	switch i.kind {
	case interruptedAfterEnd:
		return fmt.Errorf("interrupted after every input was read to its end: all of it is saved in %s, nothing is left to resume%w", where, silent{ingest.ErrInterrupted})
	case interruptedMidInput:
		msg := "interrupted while reading: "
		switch {
		case database:
			claimed := "no coverage is claimed for this run's inputs"
			if i.checkpoints {
				claimed = "coverage is claimed only up to the last checkpoint"
			}
			msg += fmt.Sprintf("the batches written before the stop are kept in %s, but %s; run again on the same inputs to finish (rows already stored are not written twice)", where, claimed)
		case i.checkpoints:
			msg += fmt.Sprintf("what the last checkpoint saved is kept in %s, nothing read after it; run again on the same inputs to finish", where)
		default:
			msg += fmt.Sprintf("nothing was saved, %s is as it was before this run (the JSONL state is saved only at the end; --checkpoint saves while reading stdin); run again on the same inputs", where)
		}
		if i.cause != nil {
			msg += fmt.Sprintf(" (while stopping: %v)", i.cause)
		}
		return fmt.Errorf("%s%w", msg, silent{ingest.ErrInterrupted})
	default:
		return fmt.Errorf("interrupted: the rows read up to the stop are saved in %s and covered up to the newest event minus --late-grace; run again on the same state to resume%w", where, silent{ingest.ErrInterrupted})
	}
}

// silent wraps an error for errors.Is without adding its text.
type silent struct{ err error }

func (s silent) Error() string { return "" }
func (s silent) Unwrap() error { return s.err }

func newReadTel(c *common) *telemetry.Read {
	if c.telemetry == "off" {
		return nil
	}
	return &telemetry.Read{}
}

func runShow(e *env, o any) (err error) {
	opts := o.(*showOpts)
	if opts.entity == "" {
		return usageError{"--entity is required"}
	}
	tel := newReadTel(&opts.common)
	if tel != nil {
		e.tfTel = &tfstate.Telemetry{}
	}
	defer func() { e.writeTelemetry(&opts.common, "", nil, tel, err) }()
	st, closeStore, err := e.openStore(&opts.common)
	if err != nil {
		return err
	}
	defer closeStore()
	rd := &view.Reader{Store: st, Rules: e.rules, Tel: tel}
	// An IAM role or user is stored under its name-only ARN; a full ARN
	// with a path (as sessionIssuer.arn gives it) picks its lifetime.
	subject, path, iam := entitykey.SplitIAMPath(opts.entity)
	if !iam {
		subject = opts.entity
	}
	ent, err := rd.Entity(e.ctx, opts.org, subject)
	if err != nil {
		return err
	}
	// Rows of other entities that name this one in related (an access key's
	// rows for its user) are listed with it, marked; they change nothing of
	// its own timeline.
	if err := rd.WithRelated(e.ctx, opts.org, ent); err != nil {
		return err
	}
	if len(ent.Rows) == 0 && len(ent.RelatedRows) == 0 {
		return fmt.Errorf("no rows for %s", opts.entity)
	}
	var only *view.Incarnation
	switch {
	case iam && path != "/" && opts.at == "" && !opts.all:
		inc, exact := ent.IncarnationOfARN(opts.entity)
		if inc == nil {
			return fmt.Errorf("no lifetime of %s has the path %s", subject, path)
		}
		if !exact {
			_, _ = fmt.Fprintf(e.stderr, "simple-change: no lifetime of %s is known to have the path %s; showing the latest one whose path is not known\n", subject, path)
		}
		only = inc
	case opts.at != "":
		at, err := time.Parse(time.RFC3339Nano, opts.at)
		if err != nil {
			return usageError{fmt.Sprintf("bad --at time %q: %v", opts.at, err)}
		}
		if only, err = ent.IncarnationAt(at, opts.event); err != nil {
			return err
		}
	case !opts.all:
		only = ent.Current()
	}
	eng, err := opts.engine(e, st, opts.org, true, false)
	if err != nil {
		return err
	}
	who := attributeEntity(eng, ent)
	if err = eng.Err(); err != nil {
		return err
	}
	if opts.json {
		err = writeJSON(e.stdout, ent, only, who)
	} else {
		var reqErr error
		request := func(id string) (out []rules.Request) {
			recs, err := st.RawRecords(e.ctx, opts.org, id)
			reqErr = cmp.Or(reqErr, err)
			for i := range recs {
				if q, ok := rules.RequestOf(recs[i].Record); ok {
					out = append(out, q)
				}
			}
			return out
		}
		err = cmp.Or(render(e.stdout, ent, only, renderOpts{verbose: opts.verbose, secret: e.rules.NamesSecret, who: who, request: request}), reqErr)
	}
	return err
}

func runExport(e *env, o any) (err error) {
	opts := o.(*exportOpts)
	tel := newReadTel(&opts.common)
	if tel != nil {
		e.attribTel = &attrib.Telemetry{}
		e.readTel, e.manualTel = &attrib.ReadTelemetry{}, &attrib.ManualTelemetry{}
	}
	defer func() { e.writeTelemetry(&opts.common, "", nil, tel, err) }()
	st, closeStore, err := e.openStore(&opts.common)
	if err != nil {
		return err
	}
	defer closeStore()
	if e.stagedErr != nil {
		return fmt.Errorf("sessions an earlier ingest left staged could not be merged, so actor links would be missing: %w", e.stagedErr)
	}
	rd := &view.Reader{Store: st, Rules: e.rules, Tel: tel}
	eng, err := attrib.NewForStore(e.ctx, st, opts.org, attrib.Options{Tel: e.attribTel})
	if err == nil {
		err = e.readSetup(eng, st, opts.org, attrib.Config{}, true, false)
	}
	if err != nil {
		return err
	}
	// One entity at a time: only the export rows are kept, not every
	// entity's rows and views.
	var lines []export.Line
	var buf []export.Row
	nents := 0
	err = rd.Each(e.ctx, opts.org, func(ent *view.Entity) error {
		nents++
		buf = export.Append(buf[:0], ent, eng.ServiceAccount, tel)
		if err := eng.Err(); err != nil {
			return err
		}
		var err error
		lines, err = export.AppendLines(lines, buf)
		return err
	})
	if err != nil {
		return err
	}
	w := e.stdout
	var f *os.File
	if opts.out != "-" {
		if err := os.MkdirAll(filepath.Dir(opts.out), 0o755); err != nil {
			return err
		}
		if f, err = os.Create(opts.out); err != nil {
			return err
		}
		w = f
	}
	err = export.WriteLines(w, lines, tel)
	if f != nil {
		if cerr := f.Close(); err == nil {
			err = cerr
		}
	}
	if err != nil {
		return err
	}
	_, _ = fmt.Fprintf(e.stderr, "simple-change: exported %d rows on %d entities\n", len(lines), nents)
	return nil
}

func runAttribute(e *env, o any) (err error) {
	opts := o.(*attributeOpts)
	tel := newReadTel(&opts.common)
	if tel != nil {
		e.attribTel = &attrib.Telemetry{}
		e.readTel, e.manualTel = &attrib.ReadTelemetry{}, &attrib.ManualTelemetry{}
		e.tfTel = &tfstate.Telemetry{}
		e.incrTel = &attrib.IncrTelemetry{}
	}
	defer func() { e.writeTelemetry(&opts.common, "", nil, tel, err) }()
	st, closeStore, err := e.openStoreFor(&opts.common, !opts.full)
	if err != nil {
		return err
	}
	defer closeStore()
	eng, err := opts.engine(e, st, opts.org, false, false)
	if err != nil {
		return err
	}
	w := e.stdout
	var f *os.File
	if opts.out != "-" {
		if err := os.MkdirAll(filepath.Dir(opts.out), 0o755); err != nil {
			return err
		}
		// Written next to --out and renamed over it only when every event
		// is attributed, so a failed run leaves no partial file.
		if f, err = os.OpenFile(fmt.Sprintf("%s.%d.tmp", opts.out, os.Getpid()), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o666); err != nil {
			return err
		}
		defer func() {
			if err != nil {
				_ = os.Remove(f.Name())
			}
		}()
		w = f
	}
	// Each event is written as soon as it is attributed: memory holds one
	// page of the store, not every event (attrib.EachEvent).
	bw := bufio.NewWriter(w)
	enc := json.NewEncoder(bw)
	events, unattributed, clickops := 0, 0, 0
	each := attrib.EachEvent
	if !opts.full {
		if stored, ok := e.storedAnswers(st, opts); ok {
			each = stored
		}
	}
	err = each(e.ctx, st, opts.org, eng, func(ev *attrib.Event) error {
		events++
		if !ev.Attribution.Attributed() {
			unattributed++
		}
		if ev.Attribution.ClickOps {
			clickops++
		}
		return enc.Encode(ev)
	})
	if ferr := bw.Flush(); err == nil {
		err = ferr
	}
	if f != nil {
		if cerr := f.Close(); err == nil {
			err = cerr
		}
		if err == nil {
			err = os.Rename(f.Name(), opts.out)
		}
	}
	if err != nil {
		return err
	}
	_, _ = fmt.Fprintf(e.stderr, "simple-change: attributed %d events: %d unattributed, %d ClickOps\n", events, unattributed, clickops)
	return nil
}

// storedAnswers brings the stored answers of a database store up to date
// and returns the walk that reads them, or false when the command must
// attribute in full (a JSONL store, or answers it could not bring up to
// date, which it says on stderr). Output is the same either way.
func (e *env) storedAnswers(st store.Store, opts *attributeOpts) (func(context.Context, store.Timeline, string, *attrib.Engine, func(*attrib.Event) error) error, bool) {
	ans, ok := store.AnswersOf(st)
	if !ok {
		return nil, false
	}
	cfg, err := opts.answerConfig()
	if err != nil {
		return nil, false
	}
	res, err := attrib.Update(e.ctx, st, ans, opts.org, attrib.UpdateOptions{Config: cfg, Tel: e.incrTel, SessionTel: e.attribTel,
		Reopens: attrib.StoreReopens(st)})
	if res.ConfigChanged {
		_, _ = fmt.Fprintf(e.stderr, "simple-change: --owners or --platform-role changed: reopened %d stored answers\n", res.Reopened["config"])
	}
	if err != nil {
		_, _ = fmt.Fprintf(e.stderr, "simple-change: stored answers not updated (%v); attributing every event in full\n", err)
		return nil, false
	}
	if res.Mode != attrib.ModeCurrent {
		_, _ = fmt.Fprintf(e.stderr, "simple-change: stored answers: %s, %s in %s\n", res.Mode, storedAnswersSummary(res), res.Duration.Round(time.Millisecond))
	}
	ready, why, err := attrib.Ready(e.ctx, ans, opts.org, cfg)
	if err != nil || !ready {
		if err != nil {
			why = err.Error()
		}
		_, _ = fmt.Fprintf(e.stderr, "simple-change: stored answers not used (%s); attributing every event in full\n", why)
		return nil, false
	}
	return func(ctx context.Context, tl store.Timeline, org string, eng *attrib.Engine, fn func(*attrib.Event) error) error {
		return attrib.EachStoredEvent(ctx, tl, ans, org, eng, e.incrTel, fn)
	}, true
}

// updateStoredAnswers is the attribution step at the end of an ingest
// (ADR-0022 section 1): it attributes what this run stored, under the
// configuration the answers were last worked out with. A store with no
// answers yet is left to `timeline attribute`, which knows the
// configuration. A failure is a warning: the changes are stored, and the
// next command that prints attribution catches up.
// updateCacheKiB is the page cache of each connection the stored-answer
// update reads through on SQLite: as session cleanup's reads.
const updateCacheKiB = 32 << 10

func (e *env) updateStoredAnswers(db dbStore, st store.Store, org string) {
	if d, ok := db.(*sqlitestore.DB); ok {
		// Ingest's connections keep a 256 MiB page cache each. The update
		// reads sessions spread over the whole history, so on them its
		// memory grew with the history (ADR-0022 promises it follows the
		// batch); on a second handle with a small cache it does not.
		r, err := d.Reader(e.ctx, updateCacheKiB)
		if err != nil {
			e.log.Warn("stored attribution answers not updated; the next timeline attribute will", "err", err)
			return
		}
		defer r.Close()
		st = r
	}
	ans, ok := store.AnswersOf(st)
	if !ok {
		return
	}
	res, err := attrib.Update(e.ctx, st, ans, org, attrib.UpdateOptions{StoredConfig: true, NoFill: true, Tel: e.incrTel,
		Reopens: attrib.StoreReopens(st)})
	if err != nil {
		e.log.Warn("stored attribution answers not updated; the next timeline attribute will", "err", err)
		return
	}
	if res.Mode != attrib.ModeSkipped && res.Mode != attrib.ModeCurrent {
		_, _ = fmt.Fprintf(e.stderr, "simple-change: stored answers: %s, %s in %s\n", res.Mode, storedAnswersSummary(res), res.Duration.Round(time.Millisecond))
	}
}

// storedAnswersSummary says what a stored-answer update wrote: answers,
// and for an incremental run how many were new changes and how many were
// stored answers reopened by a link, by trigger.
func storedAnswersSummary(res attrib.UpdateResult) string {
	if res.Mode == attrib.ModeRefill {
		return fmt.Sprintf("%d written, %d removed (%d answers to work out of %d stored: rebuilt every answer)", res.Attributed, res.Deleted, res.Pending, res.Stored)
	}
	if res.Mode != attrib.ModeIncremental {
		return fmt.Sprintf("%d written, %d removed", res.Attributed, res.Deleted)
	}
	reasons := make([]string, 0, 6)
	for _, k := range []string{string(store.LinkAccessKey), string(store.LinkSessionARN), string(store.LinkRole), string(store.LinkIAMUser), "reopen", "config"} {
		if n := res.Reopened[k]; n > 0 {
			reasons = append(reasons, fmt.Sprintf("%s=%d", k, n))
		}
	}
	by := ""
	if len(reasons) > 0 {
		by = " (" + strings.Join(reasons, ", ") + ")"
	}
	return fmt.Sprintf("%d written (%d new, %d reopened by link%s), %d removed", res.Attributed, res.New, res.ReopenedExisting, by, res.Deleted)
}

// attributeEntity attributes the event behind each of an entity's rows,
// keyed by source_event_id. Managed-in-code is judged on this entity.
func attributeEntity(eng *attrib.Engine, ent *view.Entity) map[string]attrib.Result {
	out := map[string]attrib.Result{}
	rows := make([]*timeline.Row, 0, len(ent.Rows)+len(ent.RelatedRows))
	for i := range ent.Rows {
		rows = append(rows, &ent.Rows[i].Row)
	}
	for i := range ent.RelatedRows {
		rows = append(rows, &ent.RelatedRows[i].Row.Row)
	}
	for _, row := range rows {
		if _, ok := out[row.SourceEventID]; !ok {
			out[row.SourceEventID] = eng.Attribute(attrib.InputOf([]timeline.Row{*row}))
		}
	}
	return out
}

func runFind(e *env, o any) (err error) {
	opts := o.(*findOpts)
	want := strings.ToLower(opts.fp)
	if !strings.HasPrefix(want, secret.FPPrefix) || len(want) < len(secret.FPPrefix)+4 || strings.Trim(want[len(secret.FPPrefix):], "0123456789abcdef") != "" {
		return usageError{fmt.Sprintf("--fp must be fp: and at least 4 hex characters, not %q", opts.fp)}
	}
	tel := newReadTel(&opts.common)
	defer func() { e.writeTelemetry(&opts.common, "", nil, tel, err) }()
	st, closeStore, err := e.openStore(&opts.common)
	if err != nil {
		return err
	}
	defer closeStore()
	subjects, err := st.Subjects(e.ctx, opts.org)
	if err != nil {
		return err
	}
	found := 0
	for _, s := range subjects {
		rows, err := st.EntityRows(e.ctx, opts.org, s)
		if err != nil {
			return err
		}
		if tel != nil {
			tel.Entities.Add(1)
			tel.Rows.Add(uint64(len(rows)))
		}
		for i := range rows {
			r := &rows[i]
			for _, c := range r.Changed {
				h, ok := hintOf(c.After, c.AfterKnown, c.Secret)
				if !ok || !strings.HasPrefix(h.FP, want) {
					continue
				}
				found++
				_, _ = fmt.Fprintf(e.stdout, "%s  %s  %s  %s: %s\n", view.FormatTime(r.OccurredAt), safe(r.Subject), r.SourceAction, safe(c.Path), hintText(h, true))
			}
		}
	}
	_, _ = fmt.Fprintf(e.stderr, "simple-change: %d changes with fingerprint %s\n", found, want)
	return nil
}

// ingestGCPercent is the garbage collector target of an ingest into a
// database. Such a run keeps only a batch or two in memory, so with the Go
// default (100) its small heap is collected about five times as often as
// the JSONL store's, and the collector's work slowed the parse by about a
// third (1M events: 519 collections against 104). 400 brings the parse back
// to the JSONL store's speed for about 20 MiB more peak memory
// (docs/sqlite.md has the numbers).
const ingestGCPercent = 400

// tuneIngestGC sets ingestGCPercent unless the GOGC variable is set, which
// then wins, and returns the function that restores the previous target.
func (e *env) tuneIngestGC() func() {
	if os.Getenv("GOGC") != "" {
		return func() {}
	}
	prev := debug.SetGCPercent(ingestGCPercent)
	e.storeTel.SetGCPercent(ingestGCPercent)
	return func() { debug.SetGCPercent(prev) }
}
