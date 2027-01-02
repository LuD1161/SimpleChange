// Package telemetry keeps the timeline's counters (docs/telemetry.md).
//
// Every counter is a sync/atomic value held in memory; the hot path does one
// atomic add per fact and no I/O. A run writes one JSONL summary line at
// exit (Summary, WriteJSONL). Nothing is sent anywhere.
//
// All methods accept a nil receiver and then do nothing, so telemetry can be
// switched off entirely; the ingest benchmarks compare the two.
package telemetry

import (
	"encoding/json"
	"fmt"
	"io"
	"math/bits"
	"os"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"sort"
	"sync"
	"sync/atomic"
	"time"
)

// SchemaVersion names the summary line format, documented in docs/telemetry.md.
const SchemaVersion = "simple-change.telemetry.v1"

// Evidence kinds: what the record offers to link an actor to a person.
const (
	EvidenceIdentityCenter = iota // onBehalfOf.userId and identityStoreArn: links at high confidence
	EvidenceSessionName           // a role session whose name is self-asserted (low)
	EvidenceIAMUser               // a long-lived IAM user
	EvidenceRoot                  // the account root user
	EvidenceService               // an AWS service or service-linked role
	EvidenceOther                 // anything else, including no identity
	numEvidence
)

// EvidenceNames are the summary keys of the evidence kinds.
var EvidenceNames = [numEvidence]string{"identity_center", "session_name_self_asserted", "iam_user", "root", "aws_service", "other"}

// lagBuckets is the number of power-of-two lag buckets in seconds:
// bucket i counts lags in [2^(i-1), 2^i) seconds, bucket 0 lags under 1s,
// and the last bucket everything from 2^(lagBuckets-2) seconds on (about 2.1
// years with 27 buckets).
const lagBuckets = 27

// Ingest holds the counters of one ingest run.
type Ingest struct {
	start time.Time

	RecordsRead          atomic.Uint64 // input items read
	RecordsMalformed     atomic.Uint64 // items that are not valid JSON or lack required CloudTrail fields
	RecordsNotCloudTrail atomic.Uint64 // valid JSON from another source (skipped: only CloudTrail is read)
	EventsRead           atomic.Uint64 // CloudTrail records read
	EventsReadOnly       atomic.Uint64 // readOnly calls with no rule: reads are not changes
	// of those, records with no readOnly flag that the rule set's read name
	// prefixes call reads (older CloudTrail records lack the flag)
	EventsReadOnlyInferred atomic.Uint64
	// EventsReadOnlyByName counts unlisted List and Describe calls logged
	// with readOnly false, counted as reads by name (rules ReadNamePrefixes).
	EventsReadOnlyByName atomic.Uint64
	EventsNotChange      atomic.Uint64 // calls the rule set lists as not a change (sign-ins, STS)
	EventsUnclassified   atomic.Uint64 // writes the rule set does not list (no detailed rule)
	// of those, successful management writes kept as a no-rule row
	EventsNoRule atomic.Uint64
	// writes on the rule set's reviewed ignore list: counted, never written
	EventsIgnored atomic.Uint64
	// EventsDropped: writes that produced no row, stored as dropped writes
	// for the Unexplained page (store.Dropped).
	EventsDropped atomic.Uint64
	// RawRecordsKept: events whose redacted record copy went to the store
	// with their rows (store.RawRecord); RawRecordsTruncated of those kept
	// only their small top-level fields; RawRecordBytes adds up the copies'
	// sizes as stored; RawRecordsFailed could not be redacted and kept no
	// copy (their rows are still stored).
	RawRecordsKept      atomic.Uint64
	RawRecordsTruncated atomic.Uint64
	RawRecordBytes      atomic.Uint64
	RawRecordsFailed    atomic.Uint64
	// RawValuesScrubbed: string values in kept copies redacted by what they
	// hold (a secret-shaped value, or a secret inside a string holding
	// JSON) rather than by their field's name.
	RawValuesScrubbed atomic.Uint64
	// RawSummaries of the kept records are summaries, not full copies;
	// RawNoPointer of those came from a place that cannot be read again.
	RawSummaries atomic.Uint64
	RawNoPointer atomic.Uint64
	// of those, records with no readOnly flag: probably writes by name, but
	// the record does not say
	EventsUnclassifiedReadOnlyUnknown atomic.Uint64
	EventsClassified                  atomic.Uint64 // calls the rule set lists as changes
	EventsSubjectError                atomic.Uint64 // change rules whose subject could not be filled from the record
	// failed calls that named no subject: a failed create whose resource id is
	// only in the (null) response. No row is written; nothing was created.
	EventsFailedNoSubject atomic.Uint64
	// failed calls with no requestParameters whose subject was read from
	// the resource ARN of their standard authorization error
	EventsFailedSubjectFromError atomic.Uint64
	RowsWritten                  atomic.Uint64 // rows inserted or replaced
	RowsDeduplicated             atomic.Uint64 // rows already stored with the same content (re-delivery)
	RowsReplaced                 atomic.Uint64 // rows rewritten because their event was normalized again
	RowsRemoved                  atomic.Uint64 // stale rows dropped by a re-normalize
	// events left as stored because a newer rule set wrote them
	EventsSkippedOlderRules atomic.Uint64
	RowsSuccess             atomic.Uint64 // rows with outcome success
	RowsFailedOutcome       atomic.Uint64 // rows with outcome failure
	RowsAfterUnknown        atomic.Uint64 // success rows with at least one after_known=false path
	SecretsHinted           atomic.Uint64 // secret values on success rows stored as a hint (length, edges, fingerprint)
	SecretsNotInLog         atomic.Uint64 // secret paths on success rows whose value the record withheld or lacks
	SessionsRecorded        atomic.Uint64 // STS calls that issued credentials, kept for attribution
	// SessionMerges counts the merges of staged sessions into the store's
	// session indexes (ingest Options.SessionMerge), and SessionMergeUS
	// their total time in microseconds. Merges are not store batches.
	SessionMerges  atomic.Uint64
	SessionMergeUS atomic.Uint64
	// input boundaries joined into one coverage claim (ingest joinInputs)
	CoverageInputsJoined atomic.Uint64
	// Checkpoints counts saves taken while reading a stream (ingest --checkpoint).
	Checkpoints atomic.Uint64
	// events_seen intervals recorded as trail-stop evidence (Finish)
	TrailEvidence atomic.Uint64
	// FilesSkipped counts damaged input files skipped under --skip-damaged
	// (ingest). A skipped file stores nothing it had not already written and
	// claims no coverage.
	FilesSkipped  atomic.Uint64
	firstRowNanos atomic.Int64 // time from run start to the first stored row
	// Pipeline times the read phase of a file ingest (ingest.Run). It is not
	// folded in by Merge: only the run's own Ingest carries it.
	Pipeline Pipeline

	evidence [numEvidence]atomic.Uint64
	lag      [lagBuckets]atomic.Uint64

	mu           sync.Mutex
	unclassified map[string]uint64 // eventSource/eventName -> count; rare path

	// ignored counts each call of the ignore list by its index in
	// ignoredNames (TrackIgnored). Ignored calls can be most of the input,
	// so they are counted in a fixed array of atomics, not the map above.
	ignoredNames []string
	ignored      []atomic.Uint64
}

// TrackIgnored names the ignore list's calls ("eventSource/eventName", in
// the order rules.Set.IgnoredIndex uses), so Ignored counts each by name.
// Call it once, before the run reads anything.
func (t *Ingest) TrackIgnored(names []string) {
	if t == nil {
		return
	}
	t.ignoredNames = names
	t.ignored = make([]atomic.Uint64, len(names))
}

// IgnoredCount is one ignored call and how often it was seen.
type IgnoredCount struct {
	Name  string // eventSource/eventName
	Count uint64
}

// IgnoredCounts returns the ignored calls seen so far, most frequent first
// (ties by name).
func (t *Ingest) IgnoredCounts() []IgnoredCount {
	if t == nil {
		return nil
	}
	var out []IgnoredCount
	for i := range t.ignored {
		if v := t.ignored[i].Load(); v > 0 {
			out = append(out, IgnoredCount{t.ignoredNames[i], v})
		}
	}
	sort.Slice(out, func(a, b int) bool {
		if out[a].Count != out[b].Count {
			return out[a].Count > out[b].Count
		}
		return out[a].Name < out[b].Name
	})
	return out
}

// Ignored counts one write on the ignore list; i is its index
// (rules.Set.IgnoredIndex).
func (t *Ingest) Ignored(i int) {
	if t == nil {
		return
	}
	t.EventsIgnored.Add(1)
	if i >= 0 && i < len(t.ignored) {
		t.ignored[i].Add(1)
	}
}

// NewIngest starts an ingest run's counters.
func NewIngest(start time.Time) *Ingest {
	return &Ingest{start: start, unclassified: map[string]uint64{}}
}

// Merge adds every counter of o into t. It lets a run count a unit of work
// (one input file) in its own Ingest and fold the totals in once, in a chosen
// order, so a parallel run's counters do not depend on which goroutine
// finished first. The caller must not write o or t from another goroutine
// during the call; t keeps its own start and first-row time. The ignore-list
// counts line up by index, so o should have been given the same names with
// TrackIgnored; extra names on either side are ignored.
func (t *Ingest) Merge(o *Ingest) {
	if t == nil || o == nil {
		return
	}
	for _, p := range [...][2]*atomic.Uint64{
		{&t.RecordsRead, &o.RecordsRead}, {&t.RecordsMalformed, &o.RecordsMalformed},
		{&t.RecordsNotCloudTrail, &o.RecordsNotCloudTrail}, {&t.EventsRead, &o.EventsRead},
		{&t.EventsReadOnly, &o.EventsReadOnly}, {&t.EventsReadOnlyInferred, &o.EventsReadOnlyInferred},
		{&t.EventsReadOnlyByName, &o.EventsReadOnlyByName}, {&t.EventsNotChange, &o.EventsNotChange},
		{&t.EventsUnclassified, &o.EventsUnclassified}, {&t.EventsNoRule, &o.EventsNoRule},
		{&t.EventsIgnored, &o.EventsIgnored}, {&t.EventsDropped, &o.EventsDropped},
		{&t.RawRecordsKept, &o.RawRecordsKept}, {&t.RawRecordsTruncated, &o.RawRecordsTruncated},
		{&t.RawRecordBytes, &o.RawRecordBytes}, {&t.RawRecordsFailed, &o.RawRecordsFailed},
		{&t.RawValuesScrubbed, &o.RawValuesScrubbed}, {&t.RawSummaries, &o.RawSummaries},
		{&t.RawNoPointer, &o.RawNoPointer}, {&t.EventsUnclassifiedReadOnlyUnknown, &o.EventsUnclassifiedReadOnlyUnknown},
		{&t.EventsClassified, &o.EventsClassified}, {&t.EventsSubjectError, &o.EventsSubjectError},
		{&t.EventsFailedNoSubject, &o.EventsFailedNoSubject}, {&t.EventsFailedSubjectFromError, &o.EventsFailedSubjectFromError},
		{&t.RowsWritten, &o.RowsWritten}, {&t.RowsDeduplicated, &o.RowsDeduplicated},
		{&t.RowsReplaced, &o.RowsReplaced}, {&t.RowsRemoved, &o.RowsRemoved},
		{&t.EventsSkippedOlderRules, &o.EventsSkippedOlderRules}, {&t.RowsSuccess, &o.RowsSuccess},
		{&t.RowsFailedOutcome, &o.RowsFailedOutcome}, {&t.RowsAfterUnknown, &o.RowsAfterUnknown},
		{&t.SecretsHinted, &o.SecretsHinted}, {&t.SecretsNotInLog, &o.SecretsNotInLog},
		{&t.SessionsRecorded, &o.SessionsRecorded}, {&t.CoverageInputsJoined, &o.CoverageInputsJoined},
		{&t.Checkpoints, &o.Checkpoints}, {&t.TrailEvidence, &o.TrailEvidence},
		{&t.FilesSkipped, &o.FilesSkipped}, {&t.SessionMerges, &o.SessionMerges},
		{&t.SessionMergeUS, &o.SessionMergeUS},
	} {
		p[0].Add(p[1].Load())
	}
	for i := range t.evidence {
		t.evidence[i].Add(o.evidence[i].Load())
	}
	for i := range t.lag {
		t.lag[i].Add(o.lag[i].Load())
	}
	for i := 0; i < len(t.ignored) && i < len(o.ignored); i++ {
		t.ignored[i].Add(o.ignored[i].Load())
	}
	o.mu.Lock()
	snap := make(map[string]uint64, len(o.unclassified))
	for k, v := range o.unclassified {
		snap[k] = v
	}
	o.mu.Unlock()
	t.mu.Lock()
	for k, v := range snap {
		t.unclassified[k] += v
	}
	t.mu.Unlock()
}

// Evidence counts one row's actor evidence kind.
func (t *Ingest) Evidence(kind int) {
	if t != nil {
		t.evidence[kind].Add(1)
	}
}

// Lag records the delay from occurred_at to observed_at.
func (t *Ingest) Lag(d time.Duration) {
	if t == nil {
		return
	}
	t.lag[lagBucket(d)].Add(1)
}

func lagBucket(d time.Duration) int {
	s := uint64(0)
	if d > 0 {
		s = uint64(d / time.Second)
	}
	b := bits.Len64(s)
	if b >= lagBuckets {
		b = lagBuckets - 1
	}
	return b
}

// Unclassified counts one write the rule set does not list; noFlag says
// the record lacked readOnly.
func (t *Ingest) Unclassified(eventSource, eventName string, noFlag bool) {
	if t == nil {
		return
	}
	t.EventsUnclassified.Add(1)
	if noFlag {
		t.EventsUnclassifiedReadOnlyUnknown.Add(1)
	}
	t.mu.Lock()
	t.unclassified[eventSource+"/"+eventName]++
	t.mu.Unlock()
}

// RowStored notes that a row was stored, keeping the first time.
func (t *Ingest) RowStored(now time.Time) {
	if t == nil {
		return
	}
	t.firstRowNanos.CompareAndSwap(0, int64(now.Sub(t.start))+1)
}

// Read holds the counters of read-time derivations.
type Read struct {
	Entities         atomic.Uint64 // entities built
	Rows             atomic.Uint64 // rows read
	Incarnations     atomic.Uint64 // incarnations derived
	UnknownStart     atomic.Uint64 // incarnations without a create in the stream
	Befores          atomic.Uint64 // changed paths that got a before status
	BeforeKnown      atomic.Uint64 // of those, known
	BeforeUnknownLog atomic.Uint64 // unknown because the log did not carry an earlier value
	BeforeUnknownGap atomic.Uint64 // unknown because coverage has a gap
	BeforeAmbiguous  atomic.Uint64 // one of several values: same-second writes of the path
	TrailStops       atomic.Uint64 // trail stop windows that are coverage gaps, per read
	// trail stop windows with evidence another trail kept recording, per read
	TrailStopsRecorded atomic.Uint64
	OrderAmbiguous     atomic.Uint64 // rows flagged order_ambiguous
	// of those, failed rows in the second of a create or delete of their
	// entity: which lifetime they fell in is not certain
	FailedOrderAmbiguous atomic.Uint64
	// failed rows that no lifetime covers
	FailedOutsideLifetime atomic.Uint64
	ActorHigh             atomic.Uint64 // success rows whose actor resolves to a person at high confidence
	ActorLow              atomic.Uint64 // success rows with only a self-asserted (low) suggestion
	ActorNone             atomic.Uint64 // success rows with no linkable actor
	ExportedRows          atomic.Uint64 // rows written by export
	ExportSkippedFail     atomic.Uint64 // failed-outcome rows export leaves out
	ExportServiceAccounts atomic.Uint64 // exported rows linked to a Kubernetes service account
	// rows of other entities shown with an entity because they name it in
	// related (an access key's rows on its user's timeline)
	RelatedRows atomic.Uint64
}

// Run describes the run a summary belongs to, so its numbers can be
// regenerated (AGENTS.md "Reproducible numbers").
type Run struct {
	RunID   string    `json:"run_id"`
	Command string    `json:"command"`
	Args    []string  `json:"args"`
	Started time.Time `json:"started_at"`
	Version string    `json:"version"`
	Machine Machine   `json:"machine"`
	// PeakRSSBytes is the process's peak resident set size when the line
	// was written (getrusage ru_maxrss), so a memory claim can be
	// regenerated from the line. Zero (left out) where the platform does
	// not report it.
	PeakRSSBytes uint64 `json:"peak_rss_bytes,omitempty"`
}

// Machine is where the run happened.
type Machine struct {
	GOOS      string `json:"goos"`
	GOARCH    string `json:"goarch"`
	CPUs      int    `json:"cpus"`
	GoVersion string `json:"go_version"`
}

// NewRun fills the run description.
func NewRun(id, command string, args []string, started time.Time) Run {
	return Run{
		RunID: id, Command: command, Args: args, Started: started.UTC(), Version: BuildVersion(),
		Machine: Machine{GOOS: runtime.GOOS, GOARCH: runtime.GOARCH, CPUs: runtime.NumCPU(), GoVersion: runtime.Version()},
	}
}

// Version is the release version (for example "0.1.0"), set at link time by
// the release build (.goreleaser.yaml). Empty in any other build.
var Version string

// BuildVersion is the release version for a release build. Otherwise it is
// the VCS revision the binary was built from, with a "+dirty" suffix for a
// modified tree, or "devel" when unknown.
func BuildVersion() string {
	if Version != "" {
		return Version
	}
	bi, ok := debug.ReadBuildInfo()
	if !ok {
		return "devel"
	}
	return versionFrom(bi.Settings)
}

func versionFrom(settings []debug.BuildSetting) string {
	rev, dirty := "", false
	for _, s := range settings {
		switch s.Key {
		case "vcs.revision":
			rev = s.Value
		case "vcs.modified":
			dirty = s.Value == "true"
		}
	}
	if rev == "" {
		return "devel"
	}
	if dirty {
		rev += "+dirty"
	}
	return rev
}

// Summary is one JSONL line.
type Summary struct {
	Schema            string            `json:"schema"`
	Run               Run               `json:"run"`
	DurationMS        int64             `json:"duration_ms"`
	Source            string            `json:"source"`
	IngestMode        string            `json:"ingest_mode,omitempty"`
	NormalizerVersion string            `json:"normalizer_version"`
	Ingest            map[string]uint64 `json:"ingest,omitempty"`
	Read              map[string]uint64 `json:"read,omitempty"`
	Evidence          map[string]uint64 `json:"actor_evidence,omitempty"`
	LagSeconds        map[string]uint64 `json:"lag_seconds_histogram,omitempty"`
	Unclassified      map[string]uint64 `json:"unclassified_event_names,omitempty"`
	Ignored           map[string]uint64 `json:"ignored_event_names,omitempty"`
	Shares            map[string]any    `json:"shares"`
	FirstRowMS        *float64          `json:"time_to_first_row_ms,omitempty"`
	NotApplicable     []string          `json:"not_applicable,omitempty"`
	// Pipeline times the read phase of an ingest (PipelineFields). Its
	// values are timings, so unlike Ingest they vary from run to run.
	Pipeline map[string]uint64 `json:"ingest_pipeline,omitempty"`
	// Attribution holds the attribution counters of a command that
	// attributes (documented with the attrib package's fields).
	Attribution map[string]map[string]uint64 `json:"attribution,omitempty"`
	// StoredAnswers holds the stored attribution answer counters
	// (ADR-0022) of a command that updates or reads them.
	StoredAnswers map[string]any `json:"stored_answers,omitempty"`
	// TerraformState holds the Terraform state index counters, and
	// TerraformStates the states read (documented with the tfstate
	// package's fields); set on commands that attribute.
	TerraformState  map[string]uint64 `json:"terraform_state,omitempty"`
	TerraformStates any               `json:"terraform_states,omitempty"`
	// Serve is set on `simple-change serve` lines.
	Serve *ServeSummary `json:"serve,omitempty"`
	// Store says where the command keeps its state (backend) and, for
	// Postgres, the store counters (documented with the pgstore package's
	// fields, and the batch and read counters with StoreFields).
	Store map[string]any `json:"store,omitempty"`
	// RawReads counts the full CloudTrail records read back from their log
	// files, by outcome (RawReadFields); set by serve and timeline raw.
	RawReads map[string]uint64 `json:"raw_reads,omitempty"`
	// Prune is set on `simple-change db prune` lines (PruneFields).
	Prune map[string]uint64 `json:"prune,omitempty"`
	// Sources counts what each input source delivered, by source name
	// (SourceFields); set on ingest and backfill lines.
	Sources map[string]map[string]uint64 `json:"sources,omitempty"`
	// Redaction is "off" on a run that stored values unredacted
	// (--no-redact or redaction.disabled); absent otherwise.
	Redaction string `json:"redaction,omitempty"`
	// Error is why the command failed, when it did. The counters then cover
	// what was read before the failure.
	Error string `json:"error,omitempty"`
}

// Fields documents every counter in a summary, for docs/telemetry.md.
func Fields() [][2]string {
	return [][2]string{
		{"ingest.records_read", "Input items read (lines of JSONL, or elements of a JSON document)."},
		{"ingest.records_malformed", "Items that are not valid JSON or lack eventID, eventSource, eventName or eventTime."},
		{"ingest.records_not_cloudtrail", "Valid JSON from another source; skipped, since only CloudTrail is read."},
		{"ingest.events_read", "CloudTrail records read."},
		{"ingest.events_read_only", "Calls with readOnly=true and no rule, and calls with no readOnly flag whose name starts with a read prefix of the rule set (Describe, Get, List, ...): reads are not changes."},
		{"ingest.trail_evidence", "Intervals recorded at the end of a run as evidence that an account was still recorded while one of its trails was stopped: events strictly inside a stop window, or the latest event before the stopped trail was created."},
		{"ingest.coverage_inputs_joined", "Boundaries between inputs of one account joined into one coverage claim, because the next input starts no later than the widest gap either input already spans inside."},
		{"ingest.events_read_only_inferred", "Of events_read_only, records with no readOnly flag (older CloudTrail records) counted as reads by name prefix."},
		{"ingest.events_read_only_by_name", "Of events_read_only, unlisted List and Describe calls logged with readOnly false, counted as reads by name (rules read_name_prefixes): such a call changes nothing."},
		{"ingest.events_not_change", "Calls the rule set lists as not a change (sign-ins, STS credentials)."},
		{"ingest.events_unclassified", "Writes the rule set does not list, so with no detailed rule. Names in unclassified_event_names. Successful management writes among them are kept as no-rule rows (events_no_rule); the rest (failed calls, data events, records without a readOnly flag) are counted, never written."},
		{"ingest.events_no_rule", "Of events_unclassified, successful management writes kept as a row of entity type no_rule: time, caller, call name and any resource ARN the record names, with no detail of what changed."},
		{"ingest.events_ignored", "Writes on the ignore list (agent heartbeats and inventory reports such as SSM UpdateInstanceInformation, Step Functions task callbacks, ECR layer uploads). Counted, never written, and not in events_unclassified. Names and counts in ignored_event_names. The list is the rule set's, changed by the config file's ignored_calls keys."},
		{"ingest.raw_records_kept", "Events whose redacted copy of the CloudTrail record was sent to the store with their rows, so the raw view can show what CloudTrail logged. Only events with rows: never a dropped write, a session-only record or an ignored call. Counted as each record is read, before the store write, so a re-read counts again."},
		{"ingest.raw_records_truncated", "Of raw_records_kept, copies longer than the rule set's raw_record.max_bytes that kept only their small top-level fields."},
		{"ingest.raw_record_bytes", "The kept copies' sizes in bytes, after redaction and any truncation."},
		{"ingest.raw_records_failed", "Records whose copy could not be redacted (not one JSON value): no copy was kept; the event's rows still were."},
		{"ingest.raw_values_scrubbed", "String values in the kept copies replaced or cut because of what they hold, not their field's name: a value shaped like a secret (NAME=value with a secret-like NAME, a password in a URL, a private key block, a known API token or a JSON Web Token), or a secret inside a string that holds JSON. Counted per value, as each record is read."},
		{"ingest.raw_summaries", "Of raw_records_kept, records kept as a summary and a pointer (`--raw pointer`), not a full copy."},
		{"ingest.raw_no_pointer", "Of raw_summaries, records with no log file to open later: piped input and LookupEvents pages."},
		{"ingest.events_dropped", "Writes that produced no row (failed calls, records without a readOnly flag, AWS service events, calls no row could be built from), each stored once per event as a dropped write, with its reason, so the Unexplained page can show them beside its headline. Data events and ignored calls are not among them. Counted as each record is read, before the store write: a re-read counts again, and a failed store write is still counted."},
		{"ingest.events_unclassified_readonly_unknown", "Of events_unclassified, records with no readOnly flag and no read name prefix: probably writes, but the record does not say."},
		{"ingest.events_classified", "Calls the rule set lists as changes."},
		{"ingest.events_subject_error", "Successful changes whose subject could not be built from the record (a rule or record problem worth a look)."},
		{"ingest.events_failed_no_subject", "Failed calls with no subject, so no row: a failed create (RunInstances, CreateSecurityGroup) whose resource id would only be in the response, which is null. Nothing was created."},
		{"ingest.events_failed_subject_from_error", "Failed calls with no requestParameters (an AccessDenied record drops them) whose subject was read from the resource ARN of the standard authorization error (\"User: <arn> is not authorized to perform: <action> on resource: <arn>\", or IAM's \"user <name>\" form). The row is marked subject_from errorMessage."},
		{"ingest.rows_written", "Rows inserted or replaced in the store."},
		{"ingest.rows_deduplicated", "Rows already stored with the same content (a re-delivery)."},
		{"ingest.rows_replaced", "Rows rewritten because their event was normalized again with different results."},
		{"ingest.rows_removed", "Stale rows a re-normalize dropped."},
		{"ingest.events_skipped_older_rules", "Events left as stored because their rows were written by a newer rule set (normalizer_version) than this binary's; re-reading old input with an older binary never undoes newer rules."},
		{"ingest.rows_success", "Rows with outcome success."},
		{"ingest.rows_failed_outcome", "Rows with outcome failure (stored, never a change)."},
		{"ingest.rows_after_unknown", "Success rows with at least one path whose new value is not in the log."},
		{"ingest.secrets_hinted", "Secret values on success rows stored as a hint (length, edge characters, keyed fingerprint), never the value."},
		{"ingest.secrets_not_in_log", "Secret paths on success rows whose value the record lacks or the source withheld (a placeholder such as HIDDEN_DUE_TO_SECURITY_REASONS)."},
		{"ingest.sessions_recorded", "Successful STS calls that issued temporary credentials (AssumeRole, AssumeRoleWithWebIdentity, AssumeRoleWithSAML, GetFederationToken, GetSessionToken), kept so attribution can join a later call's access key to whoever started the session. The session token is never kept."},
		{"ingest.session_merges", "SQLite store only: merges of the sessions ingest staged into the session indexes. Ingest appends the sessions of credential-issuing calls to `sc_sessions_staged` and moves them into `sc_sessions` in one transaction every `--sqlite-session-batch` sessions, and before it claims coverage or ends, so a growing database writes fewer index pages (ADR-0021). 0 when sessions are written with their events (Postgres, JSONL)."},
		{"ingest.session_merge_us_sum", "SQLite store only: total time of those merges in microseconds. Merges are not counted in the store's `batches` or `batch_latency_us_sum`."},
		{"actor_evidence.<kind>", "Rows per actor evidence kind: identity_center, session_name_self_asserted, iam_user, root, aws_service, other."},
		{"ignored_event_names.<eventSource/eventName>", "Writes on the ignore list by call name (events_ignored), so a call left out is still visible: what the list hides, and how much of it, stays in the record."},
		{"lag_seconds_histogram.<le>", "Live rows by occurred_at to observed_at lag; key is the bucket's upper bound in seconds (lt_1, lt_2, lt_4, ...). Backfill rows are left out: their lag is the age of the file, not the delay of the pipeline."},
		{"read.entities", "Entities built at read time."},
		{"read.rows", "Rows read."},
		{"read.incarnations", "Incarnations derived."},
		{"read.unknown_start", "Incarnations with no create in the stream (unknown-start)."},
		{"read.befores", "Changed paths given a before status."},
		{"read.before_known", "Of those, known."},
		{"read.before_unknown_log", "Unknown because the log never carried an earlier value."},
		{"read.before_unknown_gap", "Unknown because coverage has a gap between the two rows."},
		{"read.trail_stops", "Trail stop windows (StopLogging or DeleteTrail to the next StartLogging, or open) with no evidence that the account was still recorded, counted each time coverage is read. A before across one is a coverage gap."},
		{"read.trail_stops_recorded", "Trail stop windows that are not gaps: another trail of the account was logging over the whole window, or the stream delivered events of the account inside it."},
		{"read.before_ambiguous", "Unknown because writes of the path in one second cannot be ordered; the value is one of the rows listed."},
		{"read.order_ambiguous", "Rows flagged order_ambiguous: successful rows of one entity and source that share a second with another, whether one actor made them or several, because the log cannot show their order; and failed rows that share the second of a create or delete of their entity."},
		{"read.failed_order_ambiguous", "Of order_ambiguous, failed rows in the second of a create or delete of their entity: placed in the lifetime that create or delete starts or ends, but the log cannot show whether they ran inside it."},
		{"read.failed_outside_lifetime", "Failed rows that no lifetime covers: no lifetime was open at their time, and none started or ended in their second."},
		{"read.related_rows", "Rows of other entities that `timeline show` listed with an entity because they name it in `related`, such as an access key's rows on its user's timeline. They are not the entity's rows and are not in `read.rows`."},
		{"read.actor_high", "Success rows whose actor resolves to a person at high confidence."},
		{"read.actor_low", "Success rows with only a self-asserted, low-confidence suggestion."},
		{"read.actor_none", "Success rows with no linkable actor."},
		{"read.exported_rows", "Rows written by export."},
		{"read.export_service_account_links", "Exported rows whose actor is linked to the Kubernetes service account that made the change."},
		{"read.export_skipped_failed", "Failed-outcome rows export leaves out (the predictions format has no failed rows)."},
		{"shares.after_unknown", "rows_after_unknown / rows_success."},
		{"shares.before_unknown", "(befores - before_known) / befores."},
		{"shares.no_linkable_actor", "actor_none / (actor_high + actor_low + actor_none)."},
		{"time_to_first_row_ms", "Milliseconds from the start of the run to the first stored row (the ingest analogue of time from connect to first timeline row)."},
		{"serve.routes.<route>.requests", "serve: requests the route answered."},
		{"serve.routes.<route>.status.<class>", "serve: responses by status class (2xx, 3xx, 4xx, 5xx)."},
		{"serve.routes.<route>.latency_us_histogram.<le>", "serve: requests by handler latency, in power-of-two microsecond buckets (lt_1, lt_2, lt_4, ... ge_67108864)."},
		{"serve.routes.<route>.latency_us_sum", "serve: total handler latency in microseconds (divide by requests for the mean)."},
		{"serve.routes.<route>.response_bytes", "serve: response body bytes written."},
		{"serve.orgs.<org>.changes", "serve: successful changes stored for the org at exit."},
		{"serve.orgs.<org>.unexplained", "serve: of those, unexplained (unattributed, below the minimum confidence, or ClickOps)."},
		{"serve.orgs.<org>.unexplained_share", "serve: unexplained / changes, the \"% unexplained\" metric; null with no changes."},
		{"serve.orgs.<org>.no_rule", "serve: of changes, writes kept without a detailed rule (no_rule rows, ADR-0011)."},
		{"serve.orgs.<org>.not_stored", "serve: records that may be writes but produced no change (failed calls, records without a readOnly flag, which are not known to be writes, AWS service events, no row built; ADR-0012), shown beside the headline; not in changes."},
		{"serve.orgs.<org>.index_builds", "serve: Unexplained index builds, one per store generation the org was asked for or built ahead."},
		{"serve.orgs.<org>.index_builds_ahead", "serve: of those, builds serve started itself (at start and when the store changes), so the next request finds the index ready."},
		{"serve.orgs.<org>.index_build_ms_last", "serve: wall time of the last index build, in milliseconds."},
		{"serve.orgs.<org>.index_build_ms_max", "serve: wall time of the slowest index build, in milliseconds."},
		{"serve.orgs.<org>.backfill_read_share", "serve: mean share of the backfill window read over the org's accounts and regions, from coverage."},
		{"run.peak_rss_bytes", "Peak resident set size of the process, in bytes, read once when the line is written (getrusage ru_maxrss). For serve it covers the whole run. Left out where the platform does not report it."},
		{"redaction", "`off` on an ingest or store-mode backfill run that stored values unredacted, secrets included (`--no-redact` or config `redaction.disabled`). Absent when values were redacted."},
		{"error", "Why the command failed, when it did; the counters then cover what was read before the failure. Absent on success."},
		{"not_applicable", "Counters this run cannot measure (backfill pages and throttling waits need the LookupEvents backfill, not built yet)."},
	}
}

// Summarize builds the summary line. ing or rd may be nil.
func Summarize(run Run, end time.Time, source, mode, normVersion string, ing *Ingest, rd *Read) Summary {
	s := Summary{
		Schema: SchemaVersion, Run: run, DurationMS: end.Sub(run.Started).Milliseconds(),
		Source: source, IngestMode: mode, NormalizerVersion: normVersion, Shares: map[string]any{},
	}
	if ing != nil {
		s.Ingest = map[string]uint64{
			"records_read": ing.RecordsRead.Load(), "records_malformed": ing.RecordsMalformed.Load(),
			"records_not_cloudtrail": ing.RecordsNotCloudTrail.Load(), "events_read": ing.EventsRead.Load(),
			"events_read_only": ing.EventsReadOnly.Load(), "events_not_change": ing.EventsNotChange.Load(),
			"coverage_inputs_joined": ing.CoverageInputsJoined.Load(), "checkpoints": ing.Checkpoints.Load(), "trail_evidence": ing.TrailEvidence.Load(),
			"events_read_only_inferred": ing.EventsReadOnlyInferred.Load(), "events_read_only_by_name": ing.EventsReadOnlyByName.Load(), "events_unclassified_readonly_unknown": ing.EventsUnclassifiedReadOnlyUnknown.Load(),
			"events_unclassified": ing.EventsUnclassified.Load(), "events_no_rule": ing.EventsNoRule.Load(), "events_ignored": ing.EventsIgnored.Load(), "events_dropped": ing.EventsDropped.Load(),
			"raw_records_kept": ing.RawRecordsKept.Load(), "raw_records_truncated": ing.RawRecordsTruncated.Load(), "raw_record_bytes": ing.RawRecordBytes.Load(), "raw_records_failed": ing.RawRecordsFailed.Load(), "raw_values_scrubbed": ing.RawValuesScrubbed.Load(), "raw_summaries": ing.RawSummaries.Load(), "raw_no_pointer": ing.RawNoPointer.Load(), "events_classified": ing.EventsClassified.Load(),
			"events_subject_error": ing.EventsSubjectError.Load(), "events_failed_no_subject": ing.EventsFailedNoSubject.Load(), "events_failed_subject_from_error": ing.EventsFailedSubjectFromError.Load(), "rows_written": ing.RowsWritten.Load(),
			"rows_deduplicated": ing.RowsDeduplicated.Load(), "rows_replaced": ing.RowsReplaced.Load(),
			"rows_removed": ing.RowsRemoved.Load(), "events_skipped_older_rules": ing.EventsSkippedOlderRules.Load(), "rows_success": ing.RowsSuccess.Load(),
			"rows_failed_outcome": ing.RowsFailedOutcome.Load(), "rows_after_unknown": ing.RowsAfterUnknown.Load(),
			"secrets_hinted": ing.SecretsHinted.Load(), "secrets_not_in_log": ing.SecretsNotInLog.Load(),
			"sessions_recorded": ing.SessionsRecorded.Load(), "files_skipped": ing.FilesSkipped.Load(), "session_merges": ing.SessionMerges.Load(),
			"session_merge_us_sum": ing.SessionMergeUS.Load(),
		}
		s.Pipeline = ing.Pipeline.Snapshot()
		s.Evidence = map[string]uint64{}
		for i, n := range EvidenceNames {
			s.Evidence[n] = ing.evidence[i].Load()
		}
		s.LagSeconds = map[string]uint64{}
		for i := range ing.lag {
			if v := ing.lag[i].Load(); v > 0 {
				s.LagSeconds[lagLabel(i)] = v
			}
		}
		ing.mu.Lock()
		if len(ing.unclassified) > 0 {
			s.Unclassified = map[string]uint64{}
			for k, v := range ing.unclassified {
				s.Unclassified[k] = v
			}
		}
		ing.mu.Unlock()
		for i := range ing.ignored {
			if v := ing.ignored[i].Load(); v > 0 {
				if s.Ignored == nil {
					s.Ignored = map[string]uint64{}
				}
				s.Ignored[ing.ignoredNames[i]] = v
			}
		}
		s.Shares["after_unknown"] = share(ing.RowsAfterUnknown.Load(), ing.RowsSuccess.Load())
		if f := ing.firstRowNanos.Load(); f > 0 {
			ms := float64(f-1) / 1e6
			s.FirstRowMS = &ms
		}
		s.NotApplicable = []string{"backfill_pages", "throttle_waits"}
	}
	if rd != nil {
		s.Read = map[string]uint64{
			"entities": rd.Entities.Load(), "rows": rd.Rows.Load(), "incarnations": rd.Incarnations.Load(),
			"unknown_start": rd.UnknownStart.Load(), "befores": rd.Befores.Load(), "before_known": rd.BeforeKnown.Load(),
			"before_unknown_log": rd.BeforeUnknownLog.Load(), "before_unknown_gap": rd.BeforeUnknownGap.Load(), "before_ambiguous": rd.BeforeAmbiguous.Load(),
			"trail_stops": rd.TrailStops.Load(), "trail_stops_recorded": rd.TrailStopsRecorded.Load(),
			"order_ambiguous": rd.OrderAmbiguous.Load(), "failed_order_ambiguous": rd.FailedOrderAmbiguous.Load(), "failed_outside_lifetime": rd.FailedOutsideLifetime.Load(), "actor_high": rd.ActorHigh.Load(), "actor_low": rd.ActorLow.Load(),
			"actor_none": rd.ActorNone.Load(), "exported_rows": rd.ExportedRows.Load(), "export_service_account_links": rd.ExportServiceAccounts.Load(),
			"export_skipped_failed": rd.ExportSkippedFail.Load(), "related_rows": rd.RelatedRows.Load(),
		}
		b := rd.Befores.Load()
		s.Shares["before_unknown"] = share(b-rd.BeforeKnown.Load(), b)
		s.Shares["no_linkable_actor"] = share(rd.ActorNone.Load(), rd.ActorHigh.Load()+rd.ActorLow.Load()+rd.ActorNone.Load())
	}
	return s
}

func lagLabel(i int) string {
	if i == lagBuckets-1 {
		return fmt.Sprintf("ge_%d", uint64(1)<<(i-1))
	}
	return fmt.Sprintf("lt_%d", uint64(1)<<i)
}

// share is num/den, or nil (JSON null) when den is 0.
func share(num, den uint64) any {
	if den == 0 {
		return nil
	}
	return float64(num) / float64(den)
}

// WriteJSONL appends the summary as one line to w.
func WriteJSONL(w io.Writer, s Summary) error {
	b, err := json.Marshal(s)
	if err != nil {
		return fmt.Errorf("telemetry: %w", err)
	}
	if _, err := w.Write(append(b, '\n')); err != nil {
		return fmt.Errorf("telemetry: %w", err)
	}
	return nil
}

// AppendFile appends the summary to a JSONL file, creating it and its
// directory as needed.
func AppendFile(path string, s Summary) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return fmt.Errorf("telemetry: %w", err)
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644)
	if err != nil {
		return fmt.Errorf("telemetry: %w", err)
	}
	if err := WriteJSONL(f, s); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("telemetry: %w", err)
	}
	return nil
}
