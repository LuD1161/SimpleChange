// Package ingest is the one write path of the timeline: read CloudTrail
// records, normalize them with the rule set, replace each event's rows in the
// store, and record which streams were covered. Backfill and live use it
// alike; only the recorded ingest_mode differs.
package ingest

import (
	"bufio"
	"cmp"
	"compress/gzip"
	"context"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"os"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/LuD1161/SimpleChange/internal/cloudtrail"
	"github.com/LuD1161/SimpleChange/internal/normalize"
	"github.com/LuD1161/SimpleChange/internal/store"
	"github.com/LuD1161/SimpleChange/internal/telemetry"
	"github.com/LuD1161/SimpleChange/internal/timeline"
	"github.com/LuD1161/SimpleChange/internal/view"
)

// Options configures one run.
type Options struct {
	Normalizer *normalize.Normalizer
	Store      store.Store
	Now        func() time.Time // observed_at clock; time.Now when nil
	Log        *slog.Logger     // nil discards
	// WindowFrom and WindowTo, when set, are the span the input covers. When
	// zero, the span is taken from the earliest and latest eventTime read.
	WindowFrom, WindowTo time.Time
}

// maxLoggedBad bounds per-record warnings so a poisoned file cannot flood
// stderr; the counters still count every record.
const maxLoggedBad = 10

// Run is a stateful ingest over one or more inputs.
type Run struct {
	opt Options
	tel *telemetry.Ingest
	bad int
	// older counts events skipped because a newer rule set wrote them.
	older int
	// spans holds, for the input being read, each stream's earliest and
	// latest eventTime, and times every eventTime by account. Finish claims
	// coverage from the inputs read (see joinInputs).
	spans map[timeline.Stream][2]time.Time
	times map[string][]int64
	// inputs are the inputs read so far, for Finish.
	inputs []input
	// seen holds every eventTime read, by account, for the trail-stop
	// evidence Finish records (recordTrailEvidence).
	seen map[string][]int64
	// windowed collects every stream seen when the caller gave the window.
	windowed map[timeline.Stream]bool
}

// New starts a run.
func New(opt Options) *Run {
	if opt.Now == nil {
		opt.Now = time.Now
	}
	if opt.Log == nil {
		opt.Log = slog.New(slog.DiscardHandler)
	}
	return &Run{opt: opt, tel: opt.Normalizer.Tel, spans: map[timeline.Stream][2]time.Time{}, times: map[string][]int64{}, seen: map[string][]int64{},
		windowed: map[timeline.Stream]bool{}}
}

// input is what one input showed of each account: its streams' spans, the
// account's earliest and latest eventTime, and the widest gap between two
// consecutive eventTimes of the account inside the input.
type input struct {
	streams map[timeline.Stream][2]time.Time
	tenants map[string]tenantSpan
}

type tenantSpan struct {
	from, to time.Time
	widest   time.Duration
}

// File ingests one file: .json is one JSON document, anything else is JSONL;
// a .gz suffix is decompressed first.
func (r *Run) File(ctx context.Context, path string) error {
	f, err := os.Open(path)
	if err != nil {
		return fmt.Errorf("ingest: %w", err)
	}
	defer func() { _ = f.Close() }()
	var rd io.Reader = f
	name := path
	if strings.HasSuffix(name, ".gz") {
		gz, err := gzip.NewReader(f)
		if err != nil {
			return fmt.Errorf("ingest: %s: %w", path, err)
		}
		defer func() { _ = gz.Close() }()
		rd, name = gz, strings.TrimSuffix(name, ".gz")
	}
	if strings.HasSuffix(name, ".json") {
		return r.Document(ctx, rd, path)
	}
	return r.JSONL(ctx, rd, path)
}

// Stream ingests a reader with no file name, such as stdin, as one input:
// JSON lines, or one JSON document when document is set. Gzip is detected
// from its magic bytes, so a compressed pipe needs no flag. ref names the
// input in raw_ref.
func (r *Run) Stream(ctx context.Context, rd io.Reader, ref string, document bool) error {
	br := bufio.NewReader(rd)
	if magic, err := br.Peek(2); err == nil && magic[0] == 0x1f && magic[1] == 0x8b {
		gz, err := gzip.NewReader(br)
		if err != nil {
			return fmt.Errorf("ingest: %s: %w", ref, err)
		}
		defer func() { _ = gz.Close() }()
		rd = gz
	} else {
		rd = br
	}
	if document {
		return r.Document(ctx, rd, ref)
	}
	return r.JSONL(ctx, rd, ref)
}

// JSONL ingests JSON lines as one input. ref names the input in raw_ref.
func (r *Run) JSONL(ctx context.Context, rd io.Reader, ref string) error {
	err := cloudtrail.ReadJSONL(rd, func(it cloudtrail.Item) error { return r.item(ctx, it, ref+"#L") })
	return r.endInput(ctx, err)
}

// Document ingests one JSON document as one input.
func (r *Run) Document(ctx context.Context, rd io.Reader, ref string) error {
	err := cloudtrail.ReadDocument(rd, func(it cloudtrail.Item) error { return r.item(ctx, it, ref+"#") })
	return r.endInput(ctx, err)
}

// endInput claims coverage for the input just read. An input that failed
// part-way claims nothing: what it would have held is unknown.
func (r *Run) endInput(_ context.Context, readErr error) error {
	spans, times := r.spans, r.times
	r.spans, r.times = map[timeline.Stream][2]time.Time{}, map[string][]int64{}
	if readErr != nil {
		return readErr
	}
	for tenant, ts := range times {
		r.seen[tenant] = append(r.seen[tenant], ts...)
	}
	if r.windowGiven() {
		for s := range spans {
			r.windowed[s] = true
		}
		return nil
	}
	in := input{streams: spans, tenants: make(map[string]tenantSpan, len(times))}
	for tenant, ts := range times {
		slices.Sort(ts)
		var widest int64
		for i := 1; i < len(ts); i++ {
			widest = max(widest, ts[i]-ts[i-1])
		}
		in.tenants[tenant] = tenantSpan{from: time.Unix(ts[0], 0).UTC(), to: time.Unix(ts[len(ts)-1], 0).UTC(), widest: time.Duration(widest) * time.Second}
	}
	r.inputs = append(r.inputs, in)
	return nil
}

// joinInputs claims coverage from the inputs of a run read without a
// window. Each input covers, per stream, its earliest to its latest
// eventTime: the claim a single file has always made. Inputs of one account
// join into one claim when the next starts no later than the previous ends
// plus the widest gap either already spans inside (at least the one-second
// precision of eventTime): such a boundary is no evidence of a missing
// file, since a gap that wide is already trusted inside a file. A boundary
// wider than that is a real gap and is never claimed: an October file and a
// December file say nothing about November. Joining sorts the inputs by
// time, so the claim does not depend on the order they were given in.
func (r *Run) joinInputs(ctx context.Context) error {
	byTenant := map[string][]int{}
	for i, in := range r.inputs {
		for tenant := range in.tenants {
			byTenant[tenant] = append(byTenant[tenant], i)
		}
	}
	for tenant, idx := range byTenant {
		slices.SortFunc(idx, func(a, b int) int {
			return r.inputs[a].tenants[tenant].from.Compare(r.inputs[b].tenants[tenant].from)
		})
		var chain []int
		var reach time.Time
		var widest time.Duration
		flush := func() error {
			if len(chain) > 1 && r.tel != nil {
				r.tel.CoverageInputsJoined.Add(uint64(len(chain) - 1))
			}
			return r.claimChain(ctx, tenant, chain)
		}
		for _, i := range idx {
			ts := r.inputs[i].tenants[tenant]
			if len(chain) > 0 && ts.from.After(reach.Add(max(widest, ts.widest, time.Second))) {
				if err := flush(); err != nil {
					return err
				}
				chain = nil
			}
			// The boundary to the next input is judged by the inputs on
			// either side of it, not by every input joined so far.
			if len(chain) == 0 || ts.to.After(reach) {
				widest = ts.widest
			}
			reach = later(reach, ts.to)
			chain = append(chain, i)
		}
		if err := flush(); err != nil {
			return err
		}
	}
	return nil
}

// claimChain claims each stream of the account over the joined inputs.
func (r *Run) claimChain(ctx context.Context, tenant string, chain []int) error {
	spans := map[timeline.Stream][2]time.Time{}
	for _, i := range chain {
		for s, sp := range r.inputs[i].streams {
			if s.Tenant != tenant {
				continue
			}
			if cur, ok := spans[s]; ok {
				sp = [2]time.Time{earlier(cur[0], sp[0]), later(cur[1], sp[1])}
			}
			spans[s] = sp
		}
	}
	for _, s := range slices.SortedFunc(maps.Keys(spans), func(a, b timeline.Stream) int {
		return cmp.Compare(a.Region+"/"+a.EventClass, b.Region+"/"+b.EventClass)
	}) {
		if err := r.claim(ctx, s, spans[s][0], spans[s][1]); err != nil {
			return err
		}
	}
	return nil
}

func earlier(a, b time.Time) time.Time {
	if b.Before(a) {
		return b
	}
	return a
}

func later(a, b time.Time) time.Time {
	if b.After(a) {
		return b
	}
	return a
}

func (r *Run) windowGiven() bool { return !r.opt.WindowFrom.IsZero() && !r.opt.WindowTo.IsZero() }

func (r *Run) claim(ctx context.Context, s timeline.Stream, from, to time.Time) error {
	iv := timeline.Interval{Stream: s, From: from, To: to, Status: timeline.CoverageBackfilled,
		Reason: "file ingest (" + string(r.opt.Normalizer.Mode) + ")"}
	if err := r.opt.Store.AddCoverage(ctx, r.opt.Normalizer.Org, iv); err != nil {
		return fmt.Errorf("ingest: coverage: %w", err)
	}
	return nil
}

func (r *Run) item(ctx context.Context, it cloudtrail.Item, refPrefix string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	tel := r.tel
	if tel != nil {
		tel.RecordsRead.Add(1)
	}
	switch it.Kind {
	case cloudtrail.KindNotRecord:
		if tel != nil {
			tel.RecordsNotCloudTrail.Add(1)
		}
		return nil
	case cloudtrail.KindMalformed:
		if tel != nil {
			tel.RecordsMalformed.Add(1)
		}
		if r.bad++; r.bad <= maxLoggedBad {
			r.opt.Log.Warn("skipping malformed record", "at", fmt.Sprintf("%s%d", refPrefix, it.Index), "err", it.Err)
		}
		return nil
	}
	rec := it.Record
	if tel != nil {
		tel.EventsRead.Add(1)
	}
	r.observe(rec)
	now := r.opt.Now()
	rows, res := r.opt.Normalizer.Normalize(rec, fmt.Sprintf("%s%d", refPrefix, it.Index), now)
	if res != normalize.Change {
		return nil
	}
	n := r.opt.Normalizer
	k := timeline.EventKey{Org: n.Org, Source: timeline.SourceCloudTrail, Tenant: rec.RecipientAccountID, EventID: rec.EventID}
	got, err := r.opt.Store.ReplaceEvent(ctx, k, n.Rules.NormalizerVersion, rows)
	if err != nil {
		return fmt.Errorf("ingest: event %s: %w", rec.EventID, err)
	}
	if got.SkippedOlder > 0 {
		if r.older++; r.older <= maxLoggedBad {
			r.opt.Log.Warn("event left as stored: a newer rule set wrote it", "event_id", rec.EventID, "this_version", n.Rules.NormalizerVersion)
		}
	}
	if tel != nil {
		tel.EventsSkippedOlderRules.Add(uint64(got.SkippedOlder))
		tel.RowsWritten.Add(uint64(got.Written))
		tel.RowsDeduplicated.Add(uint64(got.Deduplicated))
		tel.RowsReplaced.Add(uint64(got.Replaced))
		tel.RowsRemoved.Add(uint64(got.Removed))
		if got.Written > 0 {
			tel.RowStored(now)
		}
	}
	return nil
}

func (r *Run) observe(rec *cloudtrail.Record) {
	t := rec.EventTime.UTC()
	s := timeline.Stream{Source: timeline.SourceCloudTrail, Tenant: rec.RecipientAccountID, Region: rec.AWSRegion, EventClass: rec.EventClass()}
	sp, ok := r.spans[s]
	if !ok || t.Before(sp[0]) {
		sp[0] = t
	}
	if !ok || t.After(sp[1]) {
		sp[1] = t
	}
	r.spans[s] = sp
	r.times[s.Tenant] = append(r.times[s.Tenant], t.Unix())
}

// Finish completes the run and claims coverage. When the caller gave the
// window the inputs cover (--window-from, --window-to), every stream seen
// is claimed over that window; otherwise the inputs' own spans are claimed
// (joinInputs).
func (r *Run) Finish(ctx context.Context) error {
	if err := r.recordTrailEvidence(ctx); err != nil {
		return err
	}
	if !r.windowGiven() {
		return r.joinInputs(ctx)
	}
	for s := range r.windowed {
		if err := r.claim(ctx, s, r.opt.WindowFrom, r.opt.WindowTo); err != nil {
			return err
		}
	}
	return nil
}

// recordTrailEvidence records, for each trail stop window in the store, what
// the inputs of this run show of the account around it: the first and last
// eventTime strictly inside the window, and the latest eventTime before the
// stopped trail was created. The view reads them as evidence that another
// trail kept recording the account (view.Coverage.AddTrails). They are
// facts about the inputs, so a later run adds its own.
func (r *Run) recordTrailEvidence(ctx context.Context) error {
	if len(r.seen) == 0 {
		return nil
	}
	windows, err := view.StopWindows(ctx, r.opt.Store, r.opt.Normalizer.Org)
	if err != nil {
		return fmt.Errorf("ingest: trail evidence: %w", err)
	}
	for tenant := range r.seen {
		slices.Sort(r.seen[tenant])
	}
	n := 0
	for _, w := range windows {
		ts := r.seen[w.Tenant]
		if len(ts) == 0 {
			continue
		}
		var ivs [][2]int64
		i := sort.Search(len(ts), func(i int) bool { return ts[i] > w.From.Unix() })
		j := len(ts)
		if !w.Open {
			j = sort.Search(len(ts), func(i int) bool { return ts[i] >= w.To.Unix() })
		}
		if i < j {
			ivs = append(ivs, [2]int64{ts[i], ts[j-1]})
		}
		if !w.Created.IsZero() {
			if k := sort.Search(len(ts), func(i int) bool { return ts[i] >= w.Created.Unix() }); k > 0 {
				ivs = append(ivs, [2]int64{ts[k-1], ts[k-1]})
			}
		}
		for _, iv := range ivs {
			s := timeline.Stream{Source: w.Source, Tenant: w.Tenant}
			ev := timeline.Interval{Stream: s, From: time.Unix(iv[0], 0).UTC(), To: time.Unix(iv[1], 0).UTC(),
				Status: timeline.CoverageEventsSeen, Reason: "events of the account around a trail stop"}
			if err := r.opt.Store.AddCoverage(ctx, r.opt.Normalizer.Org, ev); err != nil {
				return fmt.Errorf("ingest: trail evidence: %w", err)
			}
			n++
		}
	}
	if r.tel != nil {
		r.tel.TrailEvidence.Add(uint64(n))
	}
	return nil
}
