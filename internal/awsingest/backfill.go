// Package awsingest backfills AWS CloudTrail history into SimpleChange.
//
// It walks LookupEvents newest-first over a time window, per region and per
// event class, rate-limited to stay under the per-region API cap, and emits
// each event's raw record to a Sink that feeds the existing decode/ingest path
// unchanged. The AWS calls sit behind the small Lookup interface so tests drive
// the whole backfill with a fake that serves recorded pages — no real account
// is needed here (the real-sandbox run is a separate task).
//
// Several streams run per region:
//
//   - management writes: LookupAttributes ReadOnly=false
//   - STS sessions:      one stream per session-issuing EventName (AssumeRole, ...)
//
// The STS streams are not optional. AssumeRole, AssumeRoleWithWebIdentity,
// GetSessionToken and friends are logged with readOnly=true, so a ReadOnly=false
// filter alone drops them — and with them the "who did it" for every change
// made through a role's temporary credentials. us-east-1 is always covered
// because global services, including STS via the global endpoint, log there.
package awsingest

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/aws/retry"
	"github.com/aws/aws-sdk-go-v2/service/cloudtrail"
	cttypes "github.com/aws/aws-sdk-go-v2/service/cloudtrail/types"

	"github.com/LuD1161/SimpleChange/internal/source"
)

// Lookup is the slice of the CloudTrail API the backfill needs. The AWS SDK
// *cloudtrail.Client satisfies it directly; tests supply a fake.
type Lookup interface {
	LookupEvents(ctx context.Context, in *cloudtrail.LookupEventsInput, opts ...func(*cloudtrail.Options)) (*cloudtrail.LookupEventsOutput, error)
}

// Sink receives one raw CloudTrail record (the JSON of a single event) at a
// time, newest first. Returning an error stops the run.
type Sink func(ctx context.Context, raw []byte) error

// StoreWriter is backfill's store-mode consumer (ADR-0008). A Backfiller built
// with one writes through it, a page at a time, instead of emitting to a Sink:
// the page's records and the stream's read position are persisted together, so
// a rerun resumes each stream where it stopped. Pipe/stdout mode has no
// StoreWriter and saves no per-page cursor by design.
type StoreWriter interface {
	// Resume reports where scope (a cursor scope, <account>/<region>/<class>)
	// stopped on an earlier run. A zero windowEnd means start from the window
	// end (no saved position); done true means the stream was fully read and
	// is skipped.
	Resume(ctx context.Context, scope string) (windowEnd time.Time, done bool, err error)
	// Page persists one page's raw records (newest first) and advances scope's
	// cursor to oldest, atomically; done marks the stream fully read. An empty
	// raw still advances the cursor.
	Page(ctx context.Context, scope string, raw [][]byte, oldest time.Time, done bool) error
}

// classManagement is the last scope segment for the management-writes stream.
const classManagement = "management"

// stsSessionEvents are the STS calls that issue a session, and so carry the
// attribution for anything done with temporary credentials. Each gets its own
// stream, filtered by EventName.
//
// We deliberately do NOT filter the STS streams by EventSource=sts.amazonaws.com:
// that also matches GetCallerIdentity, which nearly every SDK and tool calls
// constantly. In a busy account those calls would dominate the per-region rate
// budget and slow the backfill badly, yet they carry no attribution. Naming the
// session-issuing events keeps the streams to what attribution needs.
var stsSessionEvents = []string{
	"AssumeRole",
	"AssumeRoleWithWebIdentity",
	"AssumeRoleWithSAML",
	"GetSessionToken",
	"GetFederationToken",
}

const (
	defaultPageSize = 50
	defaultTPS      = 1.8 // just under the ~2 TPS per-region LookupEvents cap
	defaultBurst    = 1
	defaultDays     = 90
	minBackoff      = 200 * time.Millisecond
	maxBackoff      = 30 * time.Second
	// defaultMaxRetries bounds consecutive failed attempts at one page. With the
	// backoff doubling from 200ms to a 30s cap, 12 retries wait about three
	// minutes in total before a stream gives up, instead of retrying forever
	// against an API that keeps refusing.
	defaultMaxRetries = 12
)

// stream is one (region, class) pull: a single LookupAttribute walked backward.
type stream struct {
	region string
	class  string
	attr   cttypes.LookupAttribute
}

func regionStreams(region string) []stream {
	streams := []stream{{
		region: region, class: classManagement,
		attr: cttypes.LookupAttribute{
			AttributeKey:   cttypes.LookupAttributeKeyReadOnly,
			AttributeValue: aws.String("false"),
		},
	}}
	for _, name := range stsSessionEvents {
		streams = append(streams, stream{
			region: region, class: "sts-" + name,
			attr: cttypes.LookupAttribute{
				AttributeKey:   cttypes.LookupAttributeKeyEventName,
				AttributeValue: aws.String(name),
			},
		})
	}
	return streams
}

// Config configures a Backfiller.
type Config struct {
	Account string   // AWS account id; the first segment of every cursor scope
	Regions []string // regions to cover; us-east-1 is always added
	Days    int      // how far back to walk (default 90)
	TPS     float64  // per-region LookupEvents rate (default 1.8)
	// MaxRetries is how many consecutive throttled or transient failures one
	// page may see before its stream gives up and the run fails (default 12).
	// A saved store-mode cursor lets the rerun resume where it stopped.
	MaxRetries int

	// now and sleep are injection points for tests; both default to the real clock.
	now   func() time.Time
	sleep func(context.Context, time.Duration) error
}

// Backfiller pulls CloudTrail history newest-first and emits raw records.
type Backfiller struct {
	cfg   Config
	api   func(region string) Lookup
	sink  Sink
	store StoreWriter
	stats *Stats
	now   func() time.Time
	sleep func(context.Context, time.Duration) error
}

// New builds a Backfiller that emits raw records to sink (pipe/stdout mode).
// api returns a Lookup client for a region (the CLI passes one that assumes
// the ingest role and targets that region).
func New(cfg Config, api func(region string) Lookup, sink Sink) *Backfiller {
	b := newBackfiller(cfg, api)
	b.sink = sink
	return b
}

// NewStore builds a Backfiller that writes through w (store mode, ADR-0008):
// each page's records and the stream's read position are persisted together,
// and a rerun resumes each stream from its saved cursor.
func NewStore(cfg Config, api func(region string) Lookup, w StoreWriter) *Backfiller {
	b := newBackfiller(cfg, api)
	b.store = w
	return b
}

func newBackfiller(cfg Config, api func(region string) Lookup) *Backfiller {
	if cfg.Days <= 0 {
		cfg.Days = defaultDays
	}
	if cfg.TPS <= 0 {
		cfg.TPS = defaultTPS
	}
	if cfg.MaxRetries <= 0 {
		cfg.MaxRetries = defaultMaxRetries
	}
	if cfg.now == nil {
		cfg.now = time.Now
	}
	if cfg.sleep == nil {
		cfg.sleep = sleepCtx
	}
	return &Backfiller{
		cfg: cfg, api: api, stats: newStats(),
		now: cfg.now, sleep: cfg.sleep,
	}
}

// Stats exposes the run's counters for telemetry.
func (b *Backfiller) Stats() *Stats { return b.stats }

// regions returns the configured regions with us-east-1 guaranteed present.
func (b *Backfiller) regions() []string {
	seen := map[string]bool{}
	out := []string{}
	add := func(r string) {
		if r != "" && !seen[r] {
			seen[r] = true
			out = append(out, r)
		}
	}
	add("us-east-1")
	for _, r := range b.cfg.Regions {
		add(r)
	}
	return out
}

func (b *Backfiller) scope(s stream) string {
	return b.cfg.Account + "/" + s.region + "/" + s.class
}

// Run backfills every region concurrently. Each region has its own rate
// limiter, shared by that region's streams, so a region stays under its own API
// cap while the regions run in parallel — a 17-region backfill is not 17 times
// slower than one. The Sink and Stats are called from several goroutines, so a
// Sink must be safe for concurrent use (the CLI's is). The first stream error
// cancels the rest and is returned; cursors saved by a store-backed sink let a
// rerun resume.
func (b *Backfiller) Run(ctx context.Context) error {
	return b.run(ctx, b.store)
}

// Name is the source's name, SourceLookup (source.Source).
func (b *Backfiller) Name() string { return SourceLookup }

// Read runs the backfill as a source.Source: each page goes to c as one
// batch, with the stream's position (LookupPosition) saved with it, and a
// stream resumes from the position c returns for it. A consumer with no
// saved positions (pipe mode) reads every stream from the window end.
func (b *Backfiller) Read(ctx context.Context, c source.Consumer) error {
	return b.run(ctx, lookupWriter{c})
}

// run backfills every region, writing through w; a nil w emits each record
// to the sink.
func (b *Backfiller) run(ctx context.Context, w StoreWriter) error {
	end := b.now()
	start := end.AddDate(0, 0, -b.cfg.Days)

	ctx, cancel := context.WithCancel(ctx)
	defer cancel()

	var (
		wg       sync.WaitGroup
		mu       sync.Mutex
		firstErr error
	)
	fail := func(err error) {
		mu.Lock()
		if firstErr == nil {
			firstErr = err
			cancel()
		}
		mu.Unlock()
	}

	for _, region := range b.regions() {
		region := region
		wg.Add(1)
		rs := b.stats.region(b.cfg.Account, region)
		go func() {
			defer wg.Done()
			began := b.now()
			defer func() { rs.addDuration(b.now().Sub(began)) }()
			lim := newLimiter(b.cfg.TPS, defaultBurst, b.now, b.sleep)
			api := b.api(region)
			for _, s := range regionStreams(region) {
				if err := b.runStream(ctx, w, api, lim, rs, s, start, end); err != nil {
					fail(fmt.Errorf("backfill %s: %w", b.scope(s), err))
					return
				}
			}
		}()
	}
	wg.Wait()
	return firstErr
}

// runStream pages one stream backward over [start,end], rate-limited.
// ThrottlingException and transient failures (5xx, dropped connections) are
// retried with capped exponential backoff, at most MaxRetries times in a row.
// Every retry waits for a limiter token like any other call, so retries never
// push a region over its rate. The window and event-id dedupe downstream make
// a rerun safe.
//
// In pipe mode each event's raw record goes to the sink. In store mode (ADR-0008)
// a saved cursor resumes the stream, each page's records and the stream's read
// position are persisted together through the StoreWriter, and a stream already
// read to the end is skipped.
func (b *Backfiller) runStream(ctx context.Context, w StoreWriter, api Lookup, lim *limiter, rs *RegionStats, s stream, start, end time.Time) error {
	scope := b.scope(s)
	windowEnd := end
	if w != nil {
		resumeEnd, done, err := w.Resume(ctx, scope)
		if err != nil {
			return err
		}
		if done {
			b.stats.StoreSkipped.Add(1)
			return nil
		}
		if !resumeEnd.IsZero() && resumeEnd.Before(windowEnd) {
			windowEnd = resumeEnd
			b.stats.StoreResumed.Add(1)
		}
	}
	var token *string
	backoff := minBackoff
	failures := 0
	var streamEvents int64
	oldest := windowEnd

	for {
		if err := lim.wait(ctx); err != nil {
			return err
		}
		out, err := api.LookupEvents(ctx, &cloudtrail.LookupEventsInput{
			StartTime:        aws.Time(start),
			EndTime:          aws.Time(windowEnd),
			LookupAttributes: []cttypes.LookupAttribute{s.attr},
			MaxResults:       aws.Int32(defaultPageSize),
			NextToken:        token,
		})
		if err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			if throttled := isThrottle(err); throttled || isTransient(err) {
				if throttled {
					b.stats.Throttles.Add(1)
					rs.Throttles.Add(1)
				}
				failures++
				if failures > b.cfg.MaxRetries {
					return fmt.Errorf("giving up after %d retries: %w", b.cfg.MaxRetries, err)
				}
				b.stats.Retries.Add(1)
				rs.Retries.Add(1)
				if werr := b.sleep(ctx, backoff); werr != nil {
					return werr
				}
				backoff = nextBackoff(backoff)
				continue
			}
			if isExpiredToken(err) {
				// A NextToken is only valid for a while. If it ages out mid-walk,
				// restart the stream from the oldest event seen so far with no
				// token; the event-id dedupe downstream absorbs the overlap.
				b.stats.Resumes.Add(1)
				token = nil
				windowEnd = oldest
				backoff = minBackoff
				continue
			}
			return err
		}
		backoff = minBackoff
		failures = 0

		var pageRaw [][]byte
		for i := range out.Events {
			ev := out.Events[i]
			if ev.CloudTrailEvent == nil {
				b.stats.MissingRecord.Add(1)
				continue
			}
			raw := []byte(*ev.CloudTrailEvent)
			if w != nil {
				pageRaw = append(pageRaw, raw)
			} else if err := b.sink(ctx, raw); err != nil {
				return err
			}
			streamEvents++
			b.stats.Events.Add(1)
			rs.Events.Add(1)
			if ev.EventTime != nil && ev.EventTime.Before(oldest) {
				oldest = *ev.EventTime
			}
		}
		b.stats.Pages.Add(1)
		rs.Pages.Add(1)
		done := out.NextToken == nil

		if w != nil {
			// The page's rows and the cursor advance to oldest commit together;
			// done records the stream as fully read so a rerun skips it.
			if err := w.Page(ctx, scope, pageRaw, oldest, done); err != nil {
				return err
			}
		}

		if done {
			b.stats.note(scope, oldest, streamEvents, true)
			return nil
		}
		token = out.NextToken
		streamEvents = 0
		b.stats.note(scope, oldest, 0, false)
	}
}

// isThrottle reports whether err is a CloudTrail throttling error.
func isThrottle(err error) bool {
	var te *cttypes.ThrottlingException
	if errors.As(err, &te) {
		return true
	}
	var ae interface{ ErrorCode() string }
	if errors.As(err, &ae) {
		switch ae.ErrorCode() {
		case "ThrottlingException", "Throttling", "TooManyRequestsException":
			return true
		}
	}
	return false
}

// isTransient reports whether err is worth retrying although it is not a
// throttle: a 5xx, a dropped connection, or an error the SDK marks retryable.
// The SDK's own retryer is off for the CloudTrail clients (AssumeRoleClients),
// so this is where those retries live.
func isTransient(err error) bool {
	return retry.IsErrorRetryables(retry.DefaultRetryables).IsErrorRetryable(err) == aws.TrueTernary
}

// isExpiredToken reports whether err is CloudTrail's expired-pagination-token error.
func isExpiredToken(err error) bool {
	var te *cttypes.InvalidNextTokenException
	if errors.As(err, &te) {
		return true
	}
	var ae interface{ ErrorCode() string }
	if errors.As(err, &ae) && ae.ErrorCode() == "InvalidNextTokenException" {
		return true
	}
	return false
}

func nextBackoff(d time.Duration) time.Duration {
	d *= 2
	if d > maxBackoff {
		d = maxBackoff
	}
	return d
}
