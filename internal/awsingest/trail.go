package awsingest

import (
	"bufio"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	awshttp "github.com/aws/aws-sdk-go-v2/aws/transport/http"
	"github.com/aws/aws-sdk-go-v2/service/cloudtrail"
	"github.com/aws/aws-sdk-go-v2/service/s3"

	"github.com/LuD1161/SimpleChange/internal/source"
)

// This file reads CloudTrail history from the log files a trail delivers to
// S3, the alternative to walking LookupEvents. A trail's files hold every
// event it logs (data events too, when the trail records them), cover every
// account of an organization trail, and reading them is not bound by
// LookupEvents' ~2 calls per second per region.
//
// CloudTrail delivers each file under a fixed layout (see
// https://docs.aws.amazon.com/awscloudtrail/latest/userguide/get-and-view-cloudtrail-log-files.html):
//
//	<prefix>/AWSLogs/<account>/CloudTrail/<region>/YYYY/MM/DD/<file>.json.gz
//	<prefix>/AWSLogs/<o-org-id>/<account>/CloudTrail/<region>/YYYY/MM/DD/<file>.json.gz   (organization trail)
//
// and names each file <account>_CloudTrail_<region>_<YYYYMMDDTHHmmZ>_<random>.json.gz,
// so within one account and region the keys sort by delivery time. The reader
// walks each (account, region) day by day from the newest day back, and each
// day's files newest key first, emitting every record of every file. The key
// of the last file it finished is the stream's read position.

// TrailDescriber is the slice of the CloudTrail API trail discovery needs. The
// AWS SDK *cloudtrail.Client satisfies it.
type TrailDescriber interface {
	DescribeTrails(ctx context.Context, in *cloudtrail.DescribeTrailsInput, opts ...func(*cloudtrail.Options)) (*cloudtrail.DescribeTrailsOutput, error)
}

// Objects is the slice of the S3 API the trail reader needs. The AWS SDK
// *s3.Client satisfies it; tests supply a fake bucket.
type Objects interface {
	ListObjectsV2(ctx context.Context, in *s3.ListObjectsV2Input, opts ...func(*s3.Options)) (*s3.ListObjectsV2Output, error)
	GetObject(ctx context.Context, in *s3.GetObjectInput, opts ...func(*s3.Options)) (*s3.GetObjectOutput, error)
}

// Trail is where a trail delivers its log files.
type Trail struct {
	Name         string `json:"name,omitempty"`
	ARN          string `json:"arn,omitempty"`
	Bucket       string `json:"bucket"`
	Prefix       string `json:"prefix,omitempty"`
	HomeRegion   string `json:"home_region,omitempty"`
	Organization bool   `json:"organization,omitempty"`
	MultiRegion  bool   `json:"multi_region,omitempty"`
}

// DiscoverTrail asks CloudTrail which trails exist (shadow trails included, so
// one call in any region sees trails homed elsewhere and the organization's
// trail) and picks the one to read: one that delivers to S3, an organization
// trail before an account trail, a multi-region trail before a single-region
// one, then by ARN so the choice is stable. ok is false when no trail
// delivers to S3.
func DiscoverTrail(ctx context.Context, api TrailDescriber) (Trail, bool, error) {
	out, err := api.DescribeTrails(ctx, &cloudtrail.DescribeTrailsInput{IncludeShadowTrails: aws.Bool(true)})
	if err != nil {
		return Trail{}, false, fmt.Errorf("describe trails: %w", err)
	}
	var trails []Trail
	for _, t := range out.TrailList {
		if aws.ToString(t.S3BucketName) == "" {
			continue
		}
		trails = append(trails, Trail{
			Name: aws.ToString(t.Name), ARN: aws.ToString(t.TrailARN),
			Bucket: aws.ToString(t.S3BucketName), Prefix: aws.ToString(t.S3KeyPrefix),
			HomeRegion:   aws.ToString(t.HomeRegion),
			Organization: aws.ToBool(t.IsOrganizationTrail), MultiRegion: aws.ToBool(t.IsMultiRegionTrail),
		})
	}
	if len(trails) == 0 {
		return Trail{}, false, nil
	}
	rank := func(t Trail) int {
		r := 0
		if t.Organization {
			r += 2
		}
		if t.MultiRegion {
			r++
		}
		return r
	}
	sort.SliceStable(trails, func(i, j int) bool {
		if ri, rj := rank(trails[i]), rank(trails[j]); ri != rj {
			return ri > rj
		}
		return trails[i].ARN < trails[j].ARN
	})
	return trails[0], true, nil
}

// TrailPosition is how far one trail stream has been read, by S3 key. Keys
// of one account and region sort by delivery time, so everything between Low
// and High (both included) has been committed.
type TrailPosition struct {
	// Low is the oldest file committed by the backward walk ("" for none).
	Low string `json:"key,omitempty"`
	// High is the newest file committed. Files CloudTrail delivers after a
	// run sort above it, so a rerun reads those first.
	High string `json:"high,omitempty"`
	// Done marks the backward walk as having reached the window start.
	Done bool `json:"done"`
}

// ObjectWriter is the trail reader's store-mode consumer (ADR-0008), the
// counterpart of StoreWriter for a stream whose read position is an S3 key
// rather than a time.
type ObjectWriter interface {
	// ResumeKey reports how far scope was read on earlier runs (the zero
	// position for none).
	ResumeKey(ctx context.Context, scope string) (TrailPosition, error)
	// Object persists one file's raw records and scope's new position,
	// atomically. src names the file the records came from
	// (s3://bucket/key), for each record's raw_ref; an empty raw, which
	// still saves the position, has an empty src.
	Object(ctx context.Context, scope, src string, raw [][]byte, pos TrailPosition) error
}

// TrailConfig configures a TrailReader.
type TrailConfig struct {
	Trail Trail
	Days  int // how many UTC days back to read, today included (default 90)
	// Workers is how many (account, region) streams are read at once
	// (default 8). S3 has no LookupEvents-style per-region cap, so the
	// streams share no rate limiter.
	Workers int
	// Rescan is how far below a stream's newest committed file a store-mode
	// rerun reads again, to catch files that landed late, after the time in
	// their name (default DefaultRescan). A file landing later than that
	// behind its name's time is missed; a longer rescan reads more files
	// again on every run.
	Rescan time.Duration
	// Accounts and Regions, when not empty, limit the read to those
	// accounts and regions of the bucket (an organization trail holds
	// every member account). They apply while the streams are found: an
	// excluded account's directory is never listed, and no file of an
	// excluded stream is listed or downloaded.
	Accounts []string
	Regions  []string

	now func() time.Time // injection point for tests
}

// TrailScope is what stream discovery found in the bucket and what the
// filters selected from it.
type TrailScope struct {
	// AccountsFound are the account directories in the bucket;
	// AccountsSelected those the account filter kept.
	AccountsFound, AccountsSelected []string
	// RegionsFound are the region directories of the selected accounts
	// (an excluded account's regions are never listed); RegionsSelected
	// those the region filter kept.
	RegionsFound, RegionsSelected []string
	// Selected is the number of (account, region) streams that will be
	// read; Excluded the streams of the selected accounts the region
	// filter left out.
	Selected, Excluded int
	// MissingAccounts and MissingRegions are filter entries the bucket
	// has no directory for.
	MissingAccounts, MissingRegions []string
}

// ErrNoTrailStreams is returned by Probe and Run when the account or
// region filter selects no stream of the bucket.
var ErrNoTrailStreams = errors.New("the account and region filters select no stream of the trail's bucket")

// regionName matches an AWS region name (us-east-1, us-gov-west-1,
// eu-central-2): lowercase words joined by hyphens, ending in a number.
var regionName = regexp.MustCompile(`^[a-z]+(-[a-z]+)+-[0-9]+$`)

// ValidAccount reports whether s is a 12-digit AWS account id.
func ValidAccount(s string) bool { return accountDir.MatchString(s) }

// ValidRegion reports whether s has the form of an AWS region name.
func ValidRegion(s string) bool { return regionName.MatchString(s) }

// accountDir matches an account directory name under AWSLogs/.
var accountDir = regexp.MustCompile(`^[0-9]{12}$`)

const (
	classTrail     = "trail"
	defaultWorkers = 8
)

// ErrNoTrailFiles is returned by Probe when the bucket holds no CloudTrail
// log file inside the window, so there is nothing to read from it.
var ErrNoTrailFiles = errors.New("no CloudTrail log files in the window")

// TrailReader reads CloudTrail history from a trail's S3 log files and emits
// each raw record, like the Backfiller does from LookupEvents.
type TrailReader struct {
	cfg   TrailConfig
	api   Objects
	sink  Sink
	store ObjectWriter
	stats *Stats

	scopeMu sync.Mutex
	found   TrailScope
}

// NewTrail builds a TrailReader that emits raw records to sink (pipe mode).
// sink is called from several goroutines at once.
func NewTrail(cfg TrailConfig, api Objects, sink Sink) *TrailReader {
	r := newTrailReader(cfg, api)
	r.sink = sink
	return r
}

// NewTrailStore builds a TrailReader that writes through w (store mode): each
// file's records and the stream's read position are persisted together, so a
// rerun resumes each stream after the last file it committed.
func NewTrailStore(cfg TrailConfig, api Objects, w ObjectWriter) *TrailReader {
	r := newTrailReader(cfg, api)
	r.store = w
	return r
}

func newTrailReader(cfg TrailConfig, api Objects) *TrailReader {
	if cfg.Days <= 0 {
		cfg.Days = defaultDays
	}
	if cfg.Workers <= 0 {
		cfg.Workers = defaultWorkers
	}
	if cfg.Rescan <= 0 {
		cfg.Rescan = DefaultRescan
	}
	if cfg.now == nil {
		cfg.now = time.Now
	}
	st := newStats()
	st.source = SourceTrail
	return &TrailReader{cfg: cfg, api: api, stats: st}
}

// Stats exposes the run's counters for telemetry.
func (r *TrailReader) Stats() *Stats { return r.stats }

// trailStream is one (account, region) directory of the trail's files.
type trailStream struct {
	account, region string
	base            string // ".../<account>/CloudTrail/<region>/"
}

func (r *TrailReader) scope(s trailStream) string {
	return s.account + "/" + s.region + "/" + classTrail
}

// root is the "<prefix>/AWSLogs/" directory every log file sits under.
func (r *TrailReader) root() string {
	p := strings.Trim(r.cfg.Trail.Prefix, "/")
	if p != "" {
		p += "/"
	}
	return p + "AWSLogs/"
}

// dirs lists the immediate subdirectory names under prefix.
func (r *TrailReader) dirs(ctx context.Context, prefix string) ([]string, error) {
	var out []string
	var token *string
	for {
		r.stats.ListCalls.Add(1)
		res, err := r.api.ListObjectsV2(ctx, &s3.ListObjectsV2Input{
			Bucket: aws.String(r.cfg.Trail.Bucket), Prefix: aws.String(prefix),
			Delimiter: aws.String("/"), ContinuationToken: token,
		})
		if err != nil {
			return nil, fmt.Errorf("list s3://%s/%s: %w", r.cfg.Trail.Bucket, prefix, err)
		}
		for _, cp := range res.CommonPrefixes {
			name := strings.TrimSuffix(strings.TrimPrefix(aws.ToString(cp.Prefix), prefix), "/")
			if name != "" {
				out = append(out, name)
			}
		}
		if !aws.ToBool(res.IsTruncated) || res.NextContinuationToken == nil {
			return out, nil
		}
		token = res.NextContinuationToken
	}
}

// Scope returns what the last Probe or Run found in the bucket and what the
// account and region filters selected from it.
func (r *TrailReader) Scope() TrailScope {
	r.scopeMu.Lock()
	defer r.scopeMu.Unlock()
	return r.found
}

// streams finds every (account, region) the trail has files for: account
// directories directly under AWSLogs/ and, for an organization trail, under
// AWSLogs/<o-org-id>/. The account filter applies before an account's
// regions are listed and the region filter before any file is listed, so an
// excluded stream costs no S3 call beyond the directory listing that names
// it. It returns ErrNoTrailStreams when a filter is set and selects nothing.
func (r *TrailReader) streams(ctx context.Context) ([]trailStream, error) {
	root := r.root()
	top, err := r.dirs(ctx, root)
	if err != nil {
		return nil, err
	}
	var accountDirs [][2]string // account id, its directory
	for _, d := range top {
		switch {
		case accountDir.MatchString(d):
			accountDirs = append(accountDirs, [2]string{d, root + d + "/"})
		case strings.HasPrefix(d, "o-"):
			members, err := r.dirs(ctx, root+d+"/")
			if err != nil {
				return nil, err
			}
			for _, a := range members {
				if accountDir.MatchString(a) {
					accountDirs = append(accountDirs, [2]string{a, root + d + "/" + a + "/"})
				}
			}
		}
	}
	var sc TrailScope
	foundAcct, foundReg, selReg := map[string]bool{}, map[string]bool{}, map[string]bool{}
	var out []trailStream
	for _, ad := range accountDirs {
		foundAcct[ad[0]] = true
		if len(r.cfg.Accounts) > 0 && !slices.Contains(r.cfg.Accounts, ad[0]) {
			continue
		}
		sc.AccountsSelected = append(sc.AccountsSelected, ad[0])
		regions, err := r.dirs(ctx, ad[1]+"CloudTrail/")
		if err != nil {
			return nil, err
		}
		for _, reg := range regions {
			foundReg[reg] = true
			if len(r.cfg.Regions) > 0 && !slices.Contains(r.cfg.Regions, reg) {
				sc.Excluded++
				continue
			}
			selReg[reg] = true
			out = append(out, trailStream{account: ad[0], region: reg, base: ad[1] + "CloudTrail/" + reg + "/"})
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].account != out[j].account {
			return out[i].account < out[j].account
		}
		return out[i].region < out[j].region
	})
	sc.AccountsFound = sortedKeys(foundAcct)
	sc.AccountsSelected = sortedKeys(setOf(sc.AccountsSelected))
	sc.RegionsFound, sc.RegionsSelected = sortedKeys(foundReg), sortedKeys(selReg)
	sc.Selected = len(out)
	for _, a := range r.cfg.Accounts {
		if !foundAcct[a] && !slices.Contains(sc.MissingAccounts, a) {
			sc.MissingAccounts = append(sc.MissingAccounts, a)
		}
	}
	for _, g := range r.cfg.Regions {
		if !foundReg[g] && !slices.Contains(sc.MissingRegions, g) {
			sc.MissingRegions = append(sc.MissingRegions, g)
		}
	}
	r.scopeMu.Lock()
	r.found = sc
	r.scopeMu.Unlock()
	if len(out) == 0 && (len(r.cfg.Accounts) > 0 || len(r.cfg.Regions) > 0) {
		return nil, ErrNoTrailStreams
	}
	return out, nil
}

func setOf(xs []string) map[string]bool {
	m := make(map[string]bool, len(xs))
	for _, x := range xs {
		m[x] = true
	}
	return m
}

func sortedKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// days returns the UTC day directories of the window, newest first.
func (r *TrailReader) days() []time.Time {
	end := r.cfg.now().UTC()
	today := time.Date(end.Year(), end.Month(), end.Day(), 0, 0, 0, 0, time.UTC)
	out := make([]time.Time, 0, r.cfg.Days)
	for i := 0; i < r.cfg.Days; i++ {
		out = append(out, today.AddDate(0, 0, -i))
	}
	return out
}

func dayDir(base string, d time.Time) string { return base + d.Format("2006/01/02") + "/" }

// keys lists the log files of one day directory, newest key first.
func (r *TrailReader) keys(ctx context.Context, prefix string) ([]string, error) {
	var out []string
	var token *string
	for {
		r.stats.ListCalls.Add(1)
		res, err := r.api.ListObjectsV2(ctx, &s3.ListObjectsV2Input{
			Bucket: aws.String(r.cfg.Trail.Bucket), Prefix: aws.String(prefix), ContinuationToken: token,
		})
		if err != nil {
			return nil, fmt.Errorf("list s3://%s/%s: %w", r.cfg.Trail.Bucket, prefix, err)
		}
		for _, o := range res.Contents {
			if k := aws.ToString(o.Key); strings.HasSuffix(k, ".json.gz") || strings.HasSuffix(k, ".json") {
				out = append(out, k)
			}
		}
		if !aws.ToBool(res.IsTruncated) || res.NextContinuationToken == nil {
			break
		}
		token = res.NextContinuationToken
	}
	slices.Sort(out)
	slices.Reverse(out)
	return out, nil
}

// Probe checks that the trail's bucket can be used: its directories can be
// listed and the newest log file inside the window can be read and decoded as
// a CloudTrail log file. Files that are not log files are passed over, up to
// maxProbeMalformed of them. It returns ErrNoTrailFiles (possibly wrapped)
// when the bucket is readable but holds no log file to read.
func (r *TrailReader) Probe(ctx context.Context) error {
	streams, err := r.streams(ctx)
	if err != nil {
		return err
	}
	malformed := 0
	for _, d := range r.days() {
		for _, s := range streams {
			keys, err := r.keys(ctx, dayDir(s.base, d))
			if err != nil {
				return err
			}
			for _, k := range keys {
				_, ok, err := r.read(ctx, k)
				if err != nil || ok {
					return err
				}
				if malformed++; malformed >= maxProbeMalformed {
					return fmt.Errorf("%w: the newest %d files are not CloudTrail log files", ErrNoTrailFiles, malformed)
				}
			}
		}
	}
	return ErrNoTrailFiles
}

// DefaultRescan is TrailConfig.Rescan's default. A file's key carries the
// minute CloudTrail named it, which can be minutes before the file lands; an
// hour covers that with a margin while rereading only about 12 files per
// account and region on each run.
const DefaultRescan = time.Hour

// keyTime is the time in a log file's name
// (<account>_CloudTrail_<region>_<YYYYMMDDTHHmmZ>_<random>.json.gz).
func keyTime(key string) (time.Time, bool) {
	name := key[strings.LastIndexByte(key, '/')+1:]
	parts := strings.Split(name, "_")
	if len(parts) < 5 {
		return time.Time{}, false
	}
	t, err := time.Parse("20060102T1504Z", parts[3])
	return t, err == nil
}

// inOverlap reports whether key, at or below high, was named within window
// before high.
func inOverlap(key, high string, window time.Duration) bool {
	kt, ok1 := keyTime(key)
	ht, ok2 := keyTime(high)
	return ok1 && ok2 && !kt.Before(ht.Add(-window))
}

// maxProbeMalformed is how many files that are not CloudTrail log files Probe
// reads before it gives up on the bucket.
const maxProbeMalformed = 5

// Run reads every (account, region) stream, Workers at a time. The first
// stream error cancels the rest and is returned; in store mode the saved read
// positions let a rerun resume.
func (r *TrailReader) Run(ctx context.Context) error {
	return r.run(ctx, r.store)
}

// Name is the source's name, SourceTrail (source.Source).
func (r *TrailReader) Name() string { return SourceTrail }

// Read runs the reader as a source.Source: each log file goes to c as one
// batch, with the stream's TrailPosition saved with it, and a stream
// resumes from the position c returns for it. A consumer with no saved
// positions (pipe mode) reads every stream's window backward, newest first.
func (r *TrailReader) Read(ctx context.Context, c source.Consumer) error {
	return r.run(ctx, trailWriter{c})
}

// run reads every stream, writing through w; a nil w emits each record to
// the sink.
func (r *TrailReader) run(ctx context.Context, w ObjectWriter) error {
	began := r.cfg.now()
	streams, err := r.streams(ctx)
	if err != nil {
		return err
	}
	r.stats.Streams.Add(int64(len(streams)))
	sc := r.Scope()
	r.stats.StreamsExcluded.Add(int64(sc.Excluded))
	r.stats.AccountsExcluded.Add(int64(len(sc.AccountsFound) - len(sc.AccountsSelected)))
	for _, s := range streams {
		r.stats.region(s.account, s.region) // created before the workers start
	}

	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	var (
		wg       sync.WaitGroup
		mu       sync.Mutex
		firstErr error
	)
	work := make(chan trailStream)
	for i := 0; i < r.cfg.Workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for s := range work {
				if ctx.Err() != nil {
					continue // the run failed or was cancelled: start no new stream
				}
				rs := r.stats.region(s.account, s.region)
				start := r.cfg.now()
				err := r.runStream(ctx, w, rs, s)
				rs.addDuration(r.cfg.now().Sub(start))
				if err != nil {
					mu.Lock()
					if firstErr == nil {
						firstErr = fmt.Errorf("trail %s: %w", r.scope(s), err)
						cancel()
					}
					mu.Unlock()
				}
			}
		}()
	}
feed:
	for _, s := range streams {
		select {
		case work <- s:
		case <-ctx.Done():
			break feed
		}
	}
	close(work)
	wg.Wait()
	r.stats.trailNanos.Add(int64(r.cfg.now().Sub(began)))
	if firstErr != nil {
		return firstErr
	}
	return ctx.Err()
}

// runStream reads one (account, region). In pipe mode it walks the window
// backward: newest day first, each day's files newest key first.
//
// In store mode it starts from the saved position. Files above its High key
// were delivered after the last run (CloudTrail delivers late, and a new day
// adds files), so they are read first, oldest first, each advancing High.
// Then, unless an earlier run finished it, the backward walk continues below
// Low. Each file's records commit with the new position, so a failure at any
// point loses nothing and repeats nothing.
func (r *TrailReader) runStream(ctx context.Context, w ObjectWriter, rs *RegionStats, s trailStream) error {
	scope := r.scope(s)
	var pos TrailPosition
	if w != nil {
		var err error
		if pos, err = w.ResumeKey(ctx, scope); err != nil {
			return err
		}
		if pos.High != "" {
			r.stats.StoreResumed.Add(1)
		}
	}
	emit := func(key string, raw [][]byte, next TrailPosition) error {
		if w != nil {
			if err := w.Object(ctx, scope, "s3://"+r.cfg.Trail.Bucket+"/"+key, raw, next); err != nil {
				return err
			}
		} else {
			for _, rec := range raw {
				if err := r.sink(ctx, rec); err != nil {
					return err
				}
			}
		}
		n := int64(len(raw))
		r.stats.Events.Add(n)
		rs.Events.Add(n)
		r.stats.Pages.Add(1)
		rs.Pages.Add(1)
		return nil
	}

	days := r.days() // newest first

	// Files delivered since the last run, read oldest first: everything above
	// High, and again the files of the Rescan window before High. A file's
	// key carries the time CloudTrail named it, which can be a little before
	// it landed, so a file can appear below High after High was saved, even
	// during the scan that saved it. Rereading the overlap catches it; the
	// store replaces an event's rows by event id, so the reread changes
	// nothing for files already committed.
	if pos.High != "" {
		from := pos.High
		if t, ok := keyTime(pos.High); ok {
			from = s.base + t.Add(-r.cfg.Rescan).Format("2006/01/02") + "/"
		}
		// days and keys are newest first, so both loops run backward: oldest
		// day first, each day's oldest key first. High only ever grows.
		for i := len(days) - 1; i >= 0; i-- {
			dir := dayDir(s.base, days[i])
			if dir < from && !strings.HasPrefix(from, dir) {
				continue // the whole day is older than the overlap
			}
			keys, err := r.keys(ctx, dir)
			if err != nil {
				return err
			}
			for j := len(keys) - 1; j >= 0; j-- {
				k := keys[j]
				// Below Low is the backward walk's to read, not the overlap's.
				newer := k > pos.High
				if !newer && (k < pos.Low || !inOverlap(k, pos.High, r.cfg.Rescan)) {
					continue
				}
				raw, _, err := r.read(ctx, k)
				if err != nil {
					return err
				}
				next := pos
				if newer {
					next.High = k
				}
				if err := emit(k, raw, next); err != nil {
					return err
				}
				pos = next
				if newer {
					r.stats.ObjectsSinceLastRun.Add(1)
				} else {
					r.stats.ObjectsOverlapReread.Add(1)
				}
			}
		}
	}

	if pos.Done {
		r.stats.StoreSkipped.Add(1) // the backward walk finished on an earlier run
		r.stats.note(scope, time.Time{}, 0, true)
		return nil
	}

	// The backward walk: below Low, newest first.
	var (
		oldest time.Time
		events int64
	)
	for _, d := range days {
		dir := dayDir(s.base, d)
		if pos.Low != "" && dir > pos.Low {
			continue // the whole day is newer than Low
		}
		keys, err := r.keys(ctx, dir)
		if err != nil {
			return err
		}
		for _, k := range keys {
			if pos.Low != "" && k >= pos.Low {
				r.stats.ObjectsResumeSkipped.Add(1)
				continue
			}
			raw, _, err := r.read(ctx, k)
			if err != nil {
				return err
			}
			next := pos
			next.Low = k
			if next.High == "" {
				next.High = k
			}
			if err := emit(k, raw, next); err != nil {
				return err
			}
			pos = next
			events += int64(len(raw))
		}
		oldest = d
		r.stats.note(scope, oldest, events, false)
		events = 0
	}
	if w != nil {
		pos.Done = true
		if err := w.Object(ctx, scope, "", nil, pos); err != nil {
			return err
		}
	}
	r.stats.note(scope, oldest, 0, true)
	return nil
}

// read fetches one log file and returns its records, each as the raw JSON of
// one event. The body is decompressed as it streams in, so only the
// decompressed file is held, never the compressed copy too. A file that is
// not a CloudTrail log file is counted and comes back with ok false and no
// error, so it is skipped rather than failing a long run. A file over the
// size cap, or a failed read, is an error: skipping either would lose its
// records without a trace.
func (r *TrailReader) read(ctx context.Context, key string) (recs [][]byte, ok bool, err error) {
	where := "s3://" + r.cfg.Trail.Bucket + "/" + key
	res, err := r.api.GetObject(ctx, &s3.GetObjectInput{Bucket: aws.String(r.cfg.Trail.Bucket), Key: aws.String(key)})
	if err != nil {
		return nil, false, fmt.Errorf("get %s: %w", where, err)
	}
	defer func() { _ = res.Body.Close() }()
	body := &countingReader{r: res.Body}
	recs, derr := decodeTrailFile(body)
	r.stats.ObjectBytes.Add(body.n)
	r.stats.ObjectsRead.Add(1)
	switch {
	case body.err != nil:
		return nil, false, fmt.Errorf("get %s: %w", where, body.err)
	case errors.Is(derr, errTooLarge):
		return nil, false, fmt.Errorf("%s: %w", where, derr)
	case derr != nil:
		r.stats.ObjectsMalformed.Add(1)
		return nil, false, nil
	}
	return recs, true, nil
}

// countingReader counts the bytes read through it and keeps the underlying
// reader's first error other than EOF, so a failed download is told apart
// from a file that does not decode.
type countingReader struct {
	r   io.Reader
	n   int64
	err error
}

func (c *countingReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n += int64(n)
	if err != nil && err != io.EOF && c.err == nil {
		c.err = err
	}
	return n, err
}

// maxTrailFile caps the decompressed size of one log file. CloudTrail
// delivers a file per account and region every few minutes, far below the
// cap; the cap keeps a stray or hostile object from exhausting memory. A
// worker holds one decompressed file and its records at a time, so peak
// memory stays near Workers times twice the cap.
var maxTrailFile = 64 << 20

var errTooLarge = errors.New("log file over the size cap")

// decodeTrailFile returns the records of one CloudTrail log file
// ({"Records": [...]}) read from r, gunzipping it on the way when it is gzip.
func decodeTrailFile(r io.Reader) ([][]byte, error) {
	br := bufio.NewReader(r)
	var src io.Reader = br
	if magic, _ := br.Peek(2); len(magic) == 2 && magic[0] == 0x1f && magic[1] == 0x8b {
		zr, err := gzip.NewReader(br)
		if err != nil {
			return nil, err
		}
		src = zr
	}
	b, err := io.ReadAll(io.LimitReader(src, int64(maxTrailFile)+1))
	if err != nil {
		return nil, err
	}
	if len(b) > maxTrailFile {
		return nil, errTooLarge
	}
	var f struct {
		Records *[]json.RawMessage `json:"Records"`
	}
	if err := json.Unmarshal(b, &f); err != nil {
		return nil, err
	}
	if f.Records == nil {
		return nil, errors.New("no Records array")
	}
	out := make([][]byte, len(*f.Records))
	for i, rec := range *f.Records {
		out[i] = rec
	}
	return out, nil
}

// BucketRegion reports the bucket region S3 names in the response to a
// request sent to the wrong region (the x-amz-bucket-region header of its
// 301 redirect or 400 error), so the caller can retry there.
func BucketRegion(err error) (string, bool) {
	var re *awshttp.ResponseError
	if err == nil || !errors.As(err, &re) || re.Response == nil {
		return "", false
	}
	r := re.Response.Header.Get("X-Amz-Bucket-Region")
	return r, r != ""
}
