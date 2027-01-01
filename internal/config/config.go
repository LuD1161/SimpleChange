// Package config reads the SimpleChange config file: settings that
// describe the deployment (which Terraform states to read) rather than one
// run. Every key is optional, and with no file the behaviour is the same
// as with an empty one. docs/config.md is generated from Fields.
package config

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/LuD1161/SimpleChange/internal/rules"
	"github.com/LuD1161/SimpleChange/internal/tfstate"
)

// Default is the config file read when --config is not given, relative to
// the working directory. A missing default file is not an error.
const Default = ".simple-change/config.json"

// Config is the whole file.
type Config struct {
	Terraform Terraform `json:"terraform"`
	Database  Database  `json:"database"`
	Retention Retention `json:"retention"`
	// IgnoredCalls changes the rule set's ignore list for this deployment.
	IgnoredCalls IgnoredCalls `json:"ignored_calls"`
	// RawRecords says what ingest keeps of each change's CloudTrail record.
	RawRecords RawRecords `json:"raw_records"`
	Redaction  Redaction  `json:"redaction"`
	// UpdateCheck turns the release builds' update check off when false
	// (ADR-0007); absent means on.
	UpdateCheck *bool `json:"update_check"`
}

// UpdateCheckAllowed reports whether the config file at path allows the
// update check. It reads only that one key, leniently, so it can run before
// the command loads the full file. A missing default file allows it; a file
// that cannot be read or decoded counts as false, so a broken file never
// sends anything.
func UpdateCheckAllowed(path string, explicit bool) bool {
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) && !explicit {
		return true
	}
	if err != nil {
		return false
	}
	var v struct {
		UpdateCheck *bool `json:"update_check"`
	}
	if err := json.Unmarshal(b, &v); err != nil {
		return false
	}
	return v.UpdateCheck == nil || *v.UpdateCheck
}

// IgnoredCalls adds calls to the rule set's ignore list, or keeps calls it
// ignores (rules.Set.WithIgnored). An ignored call is counted by name and
// never written.
type IgnoredCalls struct {
	Add  []rules.Call `json:"add"`
	Keep []rules.Call `json:"keep"`
}

var (
	eventSourceRe = regexp.MustCompile(`^[a-z0-9][a-z0-9.-]*\.amazonaws\.com$`)
	eventNameRe   = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9]*$`)
)

func (ic IgnoredCalls) validate() error {
	seen := map[[2]string]string{}
	for _, l := range []struct {
		key   string
		calls []rules.Call
	}{{"ignored_calls.add", ic.Add}, {"ignored_calls.keep", ic.Keep}} {
		for _, c := range l.calls {
			if !eventSourceRe.MatchString(c.EventSource) {
				return fmt.Errorf("%s: event_source %q: want a service endpoint such as states.amazonaws.com", l.key, c.EventSource)
			}
			if !eventNameRe.MatchString(c.EventName) {
				return fmt.Errorf("%s: event_name %q: want an API call name such as StartExecution", l.key, c.EventName)
			}
			if l.key == "ignored_calls.keep" && c.Why != "" {
				return fmt.Errorf("%s: %s %s: why is only read for added calls", l.key, c.EventSource, c.EventName)
			}
			k := [2]string{c.EventSource, c.EventName}
			if prev, ok := seen[k]; ok {
				return fmt.Errorf("%s: %s %s is already listed in %s", l.key, k[0], k[1], prev)
			}
			seen[k] = l.key
		}
	}
	return nil
}

// RawRecords sets what is kept of each change's CloudTrail record (ADR-0017).
type RawRecords struct {
	// Mode is RawPointer or RawCopy; absent means RawPointer. `--raw`
	// overrides it for one run.
	Mode string `json:"mode"`
}

// The raw_records.mode values.
const (
	// RawPointer keeps a summary and where the full record is.
	RawPointer = "pointer"
	// RawCopy also keeps the full redacted record.
	RawCopy = "copy"
)

// Kept is raw_records.mode, the default filled in.
func (r RawRecords) Kept() string {
	if r.Mode == "" {
		return RawPointer
	}
	return r.Mode
}

func (r RawRecords) validate() error {
	if m := r.Kept(); m != RawPointer && m != RawCopy {
		return fmt.Errorf("raw_records.mode %q: want %s or %s", r.Mode, RawPointer, RawCopy)
	}
	return nil
}

// Retention sets how much history `db prune` keeps (ADR-0005, "Retention").
type Retention struct {
	// Months is the window in whole months; absent means
	// DefaultRetentionMonths, 0 turns retention off.
	Months *int `json:"months"`
	// SessionGrace is how long an STS session no stored change uses is
	// kept after it expired, as a Go duration; absent means
	// DefaultSessionGrace. `--session-grace` overrides it for one run.
	SessionGrace string `json:"session_grace"`
	// SessionPruneMinExpired is the share of an org's sessions that must
	// be deletable before the end-of-run cleanup runs its full pass;
	// absent means DefaultSessionPruneMinExpired, 0 runs it whenever any
	// session expired.
	SessionPruneMinExpired *float64 `json:"session_prune_min_expired"`
}

// Redaction sets how values that may be secrets are stored
// (docs/secret-hints.md).
type Redaction struct {
	// Disabled stores every value as the record logged it, secrets
	// included, as `--no-redact` does for one run. Absent or false
	// redacts.
	Disabled bool `json:"disabled"`
}

// DefaultSessionGrace is retention.session_grace's default
// (store.DefaultSessionGrace).
const DefaultSessionGrace = 24 * time.Hour

// Grace returns retention.session_grace, the default filled in. Parse has
// already validated it.
func (r Retention) Grace() time.Duration {
	g, _ := durationOr(r.SessionGrace, DefaultSessionGrace)
	return g
}

// DefaultSessionPruneMinExpired is retention.session_prune_min_expired's
// default (store.DefaultSessionPruneMinExpired): a full pass costs about
// the same whatever it deletes, so it waits until a tenth of the sessions
// can go (docs/adr/0015-prune-unused-sessions.md, "Few expired").
const DefaultSessionPruneMinExpired = 0.10

// MinExpired returns retention.session_prune_min_expired, the default
// filled in.
func (r Retention) MinExpired() float64 {
	if r.SessionPruneMinExpired == nil {
		return DefaultSessionPruneMinExpired
	}
	return *r.SessionPruneMinExpired
}

// DefaultRetentionMonths is the window when the config names none: one
// year plus a margin for year-over-year comparison.
const DefaultRetentionMonths = 13

// MaxRetentionMonths bounds the key, so a typo cannot ask for a window
// time.Date cannot represent.
const MaxRetentionMonths = 1200

// Window returns the retention window in months, the default filled in;
// 0 means retention is off.
func (r Retention) Window() int {
	if r.Months == nil {
		return DefaultRetentionMonths
	}
	return *r.Months
}

func (r Retention) validate() error {
	if r.Months != nil && (*r.Months < 0 || *r.Months > MaxRetentionMonths) {
		return fmt.Errorf("retention.months %d: want 0 (off) to %d", *r.Months, MaxRetentionMonths)
	}
	if _, err := durationOr(r.SessionGrace, DefaultSessionGrace); err != nil {
		return fmt.Errorf("retention.session_grace %q: %w", r.SessionGrace, err)
	}
	if m := r.SessionPruneMinExpired; m != nil && (*m < 0 || *m >= 1) {
		return fmt.Errorf("retention.session_prune_min_expired %v: want 0 (off) up to, not including, 1", *m)
	}
	return nil
}

// Database tunes the Postgres connection (docs/postgres.md). The database
// URL is never a config key: it holds a password, so it comes from the
// environment (or --db).
type Database struct {
	// MaxConns caps the connection pool; 0 uses DefaultMaxConns.
	MaxConns int32 `json:"max_conns"`
	// ConnectTimeout bounds one connection attempt, as a Go duration.
	ConnectTimeout string `json:"connect_timeout"`
	// MigrateLockTimeout bounds the wait for another `db migrate` to finish.
	MigrateLockTimeout string `json:"migrate_lock_timeout"`
	// RuntimeRole is granted DML on the sc_* tables after each migrate.
	RuntimeRole string `json:"runtime_role"`
}

// Database defaults, used when a key is absent.
const (
	DefaultMaxConns           = 4
	DefaultConnectTimeout     = 10 * time.Second
	DefaultMigrateLockTimeout = time.Minute
)

// Timeouts returns the connect and migrate-lock timeouts, defaults filled
// in. Parse has already validated both.
func (d Database) Timeouts() (connect, migrateLock time.Duration) {
	connect, _ = durationOr(d.ConnectTimeout, DefaultConnectTimeout)
	migrateLock, _ = durationOr(d.MigrateLockTimeout, DefaultMigrateLockTimeout)
	return connect, migrateLock
}

// Conns is MaxConns, or DefaultMaxConns when unset.
func (d Database) Conns() int32 {
	if d.MaxConns <= 0 {
		return DefaultMaxConns
	}
	return d.MaxConns
}

func durationOr(s string, def time.Duration) (time.Duration, error) {
	if s == "" {
		return def, nil
	}
	v, err := time.ParseDuration(s)
	if err != nil {
		return 0, err
	}
	if v <= 0 {
		return 0, errors.New("must be positive")
	}
	return v, nil
}

// roleName is a plain Postgres role name; anything else is refused rather
// than quoted, so the config cannot smuggle SQL into a GRANT.
var roleName = regexp.MustCompile(`^[a-z_][a-z0-9_]{0,62}$`)

func (d Database) validate() error {
	if d.MaxConns < 0 {
		return errors.New("database.max_conns must not be negative")
	}
	if _, err := durationOr(d.ConnectTimeout, DefaultConnectTimeout); err != nil {
		return fmt.Errorf("database.connect_timeout %q: %w", d.ConnectTimeout, err)
	}
	if _, err := durationOr(d.MigrateLockTimeout, DefaultMigrateLockTimeout); err != nil {
		return fmt.Errorf("database.migrate_lock_timeout %q: %w", d.MigrateLockTimeout, err)
	}
	if d.RuntimeRole != "" && !roleName.MatchString(d.RuntimeRole) {
		return fmt.Errorf("database.runtime_role %q: want a lower-case role name (letters, digits, _)", d.RuntimeRole)
	}
	return nil
}

// Terraform configures the Terraform state index.
type Terraform struct {
	// States are read once per run, in order, and indexed together.
	States []tfstate.Source `json:"states"`
}

// Fields documents every key, for docs/config.md: key, type, meaning.
func Fields() [][3]string {
	return [][3]string{
		{"terraform.states", "list", "Terraform states to index, read once at the start of every command that attributes (`timeline show`, `timeline attribute`, `serve`). Without any, managed in code and planned in code stay `unknown`."},
		{"terraform.states[].source", "string", "A local path (relative paths are relative to the config file's folder) or `s3://bucket/key` for a state in an S3 backend. S3 is read with GetObject only, with the AWS SDK default credential chain (environment, shared config and credentials files, SSO, web identity, container and instance roles)."},
		{"terraform.states[].region", "string", "The S3 bucket's region, for `s3://` sources. Empty uses the SDK default (`AWS_REGION`, then the profile's region)."},
		{"terraform.states[].accounts", "list of strings", "The 12-digit AWS account ids the state covers. A change in a covered account whose resource is not in any state is `managed_in_code: no`; a change in an account no state covers stays `unknown`. Omitted, the accounts are taken from the account field of the ARNs in the state, which misses an account whose resources in state all lack one (S3 buckets): list it then. List every state that manages a covered account: a state left out makes its resources read `managed_in_code: no`."},
		{"database.max_conns", "integer", "Most connections SimpleChange opens to Postgres at once. Default 4."},
		{"database.connect_timeout", "duration", "How long one connection attempt may take before the command fails, as a Go duration (`10s`, `1m`). Default `10s`."},
		{"database.migrate_lock_timeout", "duration", "How long `db migrate` waits for another `db migrate` on the same database to finish (they take a Postgres advisory lock). Default `1m`."},
		{"retention.months", "integer", "How many whole months of history `simple-change db prune` keeps, counted back from the current month (UTC): 13 on 2026-12-19 keeps everything from 2025-11-01. Older months of timeline rows are dropped whole, sessions one month later, and coverage is trimmed to the window start. Default 13; 0 turns retention off. The window applies to every org in the database, since a monthly partition holds every org's rows of that month."},
		{"retention.session_grace", "duration", "How long `timeline ingest` and store-mode `backfill` keep an STS session that no stored change uses after the session expired, counted back from the newest event in the store, as a Go duration (`24h`, `72h`). At the end of each run every other unused session is deleted, so the store does not grow with AssumeRole traffic that never signed a change (docs/adr/0015-prune-unused-sessions.md). A change whose record arrives later than this after its session expired loses the link and stays unattributed, its caller ARN still shown. `db merge` also keeps every source session that had not expired this long before that part's newest event, so a session whose first change is in a part merged later is not lost. Default `24h`; `--session-grace` overrides it for one run of any of these commands, including `db merge`."},
		{"retention.session_prune_min_expired", "number", "The share of an org's sessions that must have expired, unused, before that end-of-run cleanup runs its full pass, from 0 up to (not including) 1. The full pass reads every stored change's references and every recent session whatever it deletes, so on a large store a pass that can delete only a few sessions costs about as much as one that halves the table; it waits instead, and the sessions stay until a later run. The share is estimated from the issue-time index without reading a session. Default `0.1`; 0 runs the full pass whenever any session expired (docs/adr/0015-prune-unused-sessions.md)."},
		{"raw_records.mode", "string", "What `timeline ingest` and store-mode `backfill` keep of each change's CloudTrail record, secrets replaced. `pointer`: the source IP, user agent and main request fields, plus where the full record is; opening the raw record reads it back from the log file, so it needs the file (or read access to the S3 bucket) then. `copy`: the full record as well, for piped input, offline use or logs that are deleted early. Default `pointer`; `--raw` overrides it for one run (docs/adr/0017-record-summary-and-pointer.md)."},
		{"redaction.disabled", "boolean", "Store every value as the CloudTrail record logged it, secrets included, in rows and in each change's raw record copy, as `--no-redact` does for one run of `timeline ingest` or store-mode `backfill`. For a store that is meant to hold secrets: a search for leaked credentials, or a full audit copy. Every row and copy written so is marked unredacted, each such run warns on stderr, and the pages and `timeline raw` say when they show unredacted data. Default `false`: secrets are replaced by hints (docs/secret-hints.md)."},
		{"update_check", "boolean", "Whether a release build checks once per run for a newer simple-change (one `GET` that sends only the version and OS/arch; docs/adr/0007-update-check.md). Default `true`; `false` turns it off for runs that use this file. `SIMPLE_CHANGE_NO_UPDATE_CHECK=1`, `DO_NOT_TRACK=1` or `CI` turn it off for every run. Builds without a linked-in endpoint (`go install`, `go build`) never check."},
		{"ignored_calls.add", "list", "Calls to leave out on top of the rule set's ignore list, each `{\"event_source\": \"states.amazonaws.com\", \"event_name\": \"StartExecution\", \"why\": \"...\"}` (`why` optional). An ignored call is counted by name in the summary `timeline ingest` prints and in telemetry (`ignored_event_names`) and never written, not even as a no-rule row. A call with a detailed rule cannot be added, because that would hide the changes it records, unless the rule allows it (`ignorable` in the [rules](aws-cloudtrail-rules.md)): calls that record runs rather than configuration. Applies to records read from then on; rows already stored stay. Example: Step Functions `StartExecution` is kept by default and recorded under its state machine, because starting a workflow can matter in an investigation; its rule is ignorable, and it is a common call to add when its volume drowns the rest."},
		{"ignored_calls.keep", "list", "Calls on the rule set's ignore list to keep anyway, each `{\"event_source\": \"...\", \"event_name\": \"...\"}`: they are written as no-rule rows like any other write without a detailed rule. A call listed in both `add` and `keep` is an error; one that the rule set does not ignore is reported as a warning and changes nothing. The rule set's list is in [rules](rules.md)."},
		{"database.runtime_role", "string", "The Postgres role SimpleChange reads and writes as, outside `db migrate`. When set, `db migrate` grants it `SELECT`, `INSERT`, `UPDATE` and `DELETE` on every `sc_*` table, `SELECT` on `schema_migrations` and the `DEFAULT` partitions, and `EXECUTE` on `sc_ensure_month` after migrating, so the runtime role never needs DDL. Empty grants nothing; grant by hand then (docs/postgres.md)."},
	}
}

// Load reads a config file. A missing file is an empty config when path is
// the default; a path given explicitly must exist. Unknown keys are
// errors, so a misspelt key is not silently ignored.
func Load(path string, explicit bool) (Config, error) {
	var c Config
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) && !explicit {
		return c, nil
	}
	if err != nil {
		return c, fmt.Errorf("config: %w", err)
	}
	if err := Parse(bytes.NewReader(b), &c); err != nil {
		return c, fmt.Errorf("config %s: %w", path, err)
	}
	dir := filepath.Dir(path)
	for i := range c.Terraform.States {
		s := &c.Terraform.States[i]
		if s.Source != "" && !strings.HasPrefix(s.Source, "s3://") && !filepath.IsAbs(s.Source) {
			s.Source = filepath.Join(dir, s.Source)
		}
	}
	return c, nil
}

// Parse decodes and validates a config document.
func Parse(r io.Reader, c *Config) error {
	dec := json.NewDecoder(r)
	dec.DisallowUnknownFields()
	if err := dec.Decode(c); err != nil {
		return err
	}
	if dec.More() {
		return errors.New("more than one JSON document")
	}
	for i := range c.Terraform.States {
		if err := c.Terraform.States[i].Validate(); err != nil {
			return err
		}
	}
	if err := c.Retention.validate(); err != nil {
		return err
	}
	if err := c.IgnoredCalls.validate(); err != nil {
		return err
	}
	if err := c.RawRecords.validate(); err != nil {
		return err
	}
	return c.Database.validate()
}

// Example is a complete config file, for the docs.
const Example = `{
  "terraform": {
    "states": [
      {"source": "states/network.tfstate"},
      {"source": "s3://example-tfstate/prod/terraform.tfstate", "region": "us-east-1", "accounts": ["111111111111"]}
    ]
  },
  "database": {
    "max_conns": 4,
    "connect_timeout": "10s",
    "migrate_lock_timeout": "1m",
    "runtime_role": "simplechange_runtime"
  },
  "retention": {
    "months": 13,
    "session_grace": "24h",
    "session_prune_min_expired": 0.1
  },
  "ignored_calls": {
    "add": [
      {"event_source": "states.amazonaws.com", "event_name": "StartExecution", "why": "Workflow runs; the state machines themselves are still recorded."}
    ],
    "keep": [
      {"event_source": "ecr.amazonaws.com", "event_name": "CompleteLayerUpload"}
    ]
  },
  "raw_records": {
    "mode": "pointer"
  }
}
`
