package tfstate

import (
	"sync/atomic"
	"time"
)

// counter names one telemetry counter.
type counter int

const (
	cStatesRead counter = iota
	cStatesFailed
	cResources
	cInstances
	cSkippedData
	cSkippedNotAWS
	cNoKey
	cSensitiveDropped
	cConflicts
	cBytes
	cFetchNS
	cParseNS
	cLookups
	cHits
	cHitsByID
	cMisses
	cUnknown
	cOtherAccount
	nCounters
)

// fields names and documents each counter, in counter order. Durations are
// kept in nanoseconds and reported in milliseconds.
var fields = [nCounters][2]string{
	{"states_read", "Terraform states read and indexed."},
	{"states_failed", "States that could not be fetched or parsed (the command then fails: a configured state is never silently skipped)."},
	{"resources", "Resource blocks in the states read, data sources and other providers included."},
	{"instances_indexed", "Managed AWS resource instances indexed by ARN or by type and id."},
	{"skipped_data_sources", "Instances of data sources: read by Terraform, not managed by it, so never indexed."},
	{"skipped_not_aws", "Instances of managed resources of other providers."},
	{"no_arn_or_id", "Managed AWS instances with neither an arn nor an id usable for lookup."},
	{"sensitive_dropped", "arn or id values dropped because the state marks them sensitive."},
	{"conflicts", "Resources declared at a different address in more than one state; the first state read wins."},
	{"bytes_fetched", "Bytes of state read from files and S3."},
	{"fetch_ms", "Time spent fetching states (file open or S3 GetObject and transfer), in milliseconds."},
	{"parse_ms", "Time spent parsing states and building the index, in milliseconds."},
	{"lookups", "Resources looked up (one per changed resource per attributed event)."},
	{"hits", "Lookups found by ARN."},
	{"hits_by_id", "Lookups found by Terraform type and id, when no ARN matched."},
	{"misses", "Lookups in an account a state covers that are not in state: not managed in code."},
	{"unknown", "Lookups in an account no loaded state covers, or of a subject that is not an ARN: managed in code stays unknown."},
	{"id_other_account", "Lookups where a resource of the same Terraform type and id was in state, but its ARN names another account, so it was not taken as a match."},
}

// Telemetry counts what the index read and answered. Each Lookup does one
// or two atomic adds and no I/O; the counters are written once, in the
// run's telemetry summary. A nil *Telemetry counts nothing.
type Telemetry struct {
	c [nCounters]atomic.Uint64
}

func (t *Telemetry) add(c counter, n uint64) {
	if t != nil {
		t.c[c].Add(n)
	}
}

// now reads the clock only when telemetry is on.
func (t *Telemetry) now() time.Time {
	if t == nil {
		return time.Time{}
	}
	return time.Now()
}

func (t *Telemetry) since(c counter, start time.Time) {
	if t != nil {
		t.c[c].Add(uint64(time.Since(start)))
	}
}

// Snapshot returns the counters as the "terraform_state" object of the
// telemetry summary.
func (t *Telemetry) Snapshot() map[string]uint64 {
	if t == nil {
		return nil
	}
	out := make(map[string]uint64, nCounters)
	for i := range nCounters {
		v := t.c[i].Load()
		if i == cFetchNS || i == cParseNS {
			v /= uint64(time.Millisecond)
		}
		out[fields[i][0]] = v
	}
	return out
}

// TelemetryFields documents the counters, for docs/telemetry.md.
func TelemetryFields() [][2]string {
	out := make([][2]string, 0, nCounters+1)
	for _, f := range fields {
		out = append(out, [2]string{"terraform_state." + f[0], f[1]})
	}
	return append(out, [2]string{"terraform_states[]", "One entry per state read: source (path or s3:// URI), serial, lineage, terraform_version, instances indexed, accounts covered and whether they were derived from the state's ARNs. Never any attribute value."})
}
