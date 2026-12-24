package awsingest

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	awshttp "github.com/aws/aws-sdk-go-v2/aws/transport/http"
	"github.com/aws/aws-sdk-go-v2/service/cloudtrail"
	cttypes "github.com/aws/aws-sdk-go-v2/service/cloudtrail/types"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	s3types "github.com/aws/aws-sdk-go-v2/service/s3/types"
	smithyhttp "github.com/aws/smithy-go/transport/http"
)

// fakeBucket is an in-memory Objects: ListObjectsV2 honours Prefix,
// Delimiter and paging (pageSize entries per response), GetObject serves the
// stored bytes, and err, when set, fails every call.
type fakeBucket struct {
	mu       sync.Mutex
	objects  map[string][]byte
	pageSize int
	err      error
	gets     []string
	lists    int
	listed   []string // the prefix of every list call
}

func newFakeBucket() *fakeBucket { return &fakeBucket{objects: map[string][]byte{}, pageSize: 2} }

func (f *fakeBucket) ListObjectsV2(_ context.Context, in *s3.ListObjectsV2Input, _ ...func(*s3.Options)) (*s3.ListObjectsV2Output, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.lists++
	f.listed = append(f.listed, aws.ToString(in.Prefix))
	if f.err != nil {
		return nil, f.err
	}
	prefix, delim := aws.ToString(in.Prefix), aws.ToString(in.Delimiter)
	keys := make([]string, 0, len(f.objects))
	for k := range f.objects {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	type entry struct {
		key    string
		common bool
	}
	var entries []entry
	seen := map[string]bool{}
	for _, k := range keys {
		if !strings.HasPrefix(k, prefix) {
			continue
		}
		rest := k[len(prefix):]
		if delim != "" {
			if i := strings.Index(rest, delim); i >= 0 {
				if cp := prefix + rest[:i+1]; !seen[cp] {
					seen[cp] = true
					entries = append(entries, entry{cp, true})
				}
				continue
			}
		}
		entries = append(entries, entry{k, false})
	}
	start, _ := strconv.Atoi(aws.ToString(in.ContinuationToken))
	end := min(start+f.pageSize, len(entries))
	out := &s3.ListObjectsV2Output{IsTruncated: aws.Bool(end < len(entries))}
	if end < len(entries) {
		out.NextContinuationToken = aws.String(strconv.Itoa(end))
	}
	for _, e := range entries[start:end] {
		if e.common {
			out.CommonPrefixes = append(out.CommonPrefixes, s3types.CommonPrefix{Prefix: aws.String(e.key)})
		} else {
			out.Contents = append(out.Contents, s3types.Object{Key: aws.String(e.key)})
		}
	}
	return out, nil
}

func (f *fakeBucket) GetObject(_ context.Context, in *s3.GetObjectInput, _ ...func(*s3.Options)) (*s3.GetObjectOutput, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.err != nil {
		return nil, f.err
	}
	k := aws.ToString(in.Key)
	f.gets = append(f.gets, k)
	b, ok := f.objects[k]
	if !ok {
		return nil, errors.New("NoSuchKey")
	}
	return &s3.GetObjectOutput{Body: io.NopCloser(bytes.NewReader(b))}, nil
}

func gz(t *testing.T, b []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	if _, err := zw.Write(b); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// logFile is a gzipped CloudTrail log file holding one record per id.
func logFile(t *testing.T, ids ...string) []byte {
	t.Helper()
	recs := make([]json.RawMessage, len(ids))
	for i, id := range ids {
		recs[i] = json.RawMessage(fmt.Sprintf(`{"eventVersion":"1.08","eventID":%q,"eventName":"PutObject"}`, id))
	}
	b, err := json.Marshal(map[string]any{"Records": recs})
	if err != nil {
		t.Fatal(err)
	}
	return gz(t, b)
}

// trailKey is where CloudTrail delivers a file of account/region at t, under
// an organization directory when org is set.
func trailKey(prefix, org, account, region string, t time.Time, n int) string {
	dir := "AWSLogs/"
	if prefix != "" {
		dir = prefix + "/" + dir
	}
	if org != "" {
		dir += org + "/"
	}
	return fmt.Sprintf("%s%s/CloudTrail/%s/%s/%s_CloudTrail_%s_%s_%04d.json.gz",
		dir, account, region, t.Format("2006/01/02"), account, region, t.Format("20060102T1504Z"), n)
}

var trailNow = time.Date(2026, 6, 10, 12, 0, 0, 0, time.UTC)

// orgBucket is an organization trail's bucket: two accounts, two regions in
// the first, files over three days, one file outside a 3-day window, a digest
// and a non-log object that must be ignored, and a file that is not a log.
func orgBucket(t *testing.T) *fakeBucket {
	f := newFakeBucket()
	const org = "o-exampleorg1"
	day := func(d int) time.Time { return trailNow.AddDate(0, 0, -d) }
	f.objects[trailKey("logs", org, "111111111111", "us-east-1", day(0).Add(-time.Hour), 2)] = logFile(t, "a-use1-d0-2a", "a-use1-d0-2b")
	f.objects[trailKey("logs", org, "111111111111", "us-east-1", day(0).Add(-2*time.Hour), 1)] = logFile(t, "a-use1-d0-1")
	f.objects[trailKey("logs", org, "111111111111", "us-east-1", day(2), 1)] = logFile(t, "a-use1-d2-1")
	f.objects[trailKey("logs", org, "111111111111", "us-east-1", day(3), 1)] = logFile(t, "a-use1-d3-outside")
	f.objects[trailKey("logs", org, "111111111111", "eu-west-1", day(1), 1)] = logFile(t, "a-euw1-d1-1")
	f.objects[trailKey("logs", org, "222222222222", "us-east-1", day(1), 1)] = logFile(t, "b-use1-d1-1")
	f.objects["logs/AWSLogs/"+org+"/111111111111/CloudTrail-Digest/us-east-1/2026/06/10/digest.json.gz"] = []byte("digest")
	f.objects["logs/AWSLogs/"+org+"/111111111111/CloudTrail/us-east-1/2026/06/09/notes.txt"] = []byte("not a log file")
	f.objects[trailKey("logs", org, "222222222222", "us-east-1", day(2), 9)] = gz(t, []byte(`{"not":"a log file"}`))
	return f
}

func trailCfg() TrailConfig {
	return TrailConfig{Trail: Trail{Bucket: "trail-bucket", Prefix: "logs/"}, Days: 3, Workers: 2, now: func() time.Time { return trailNow }}
}

// ids pulls the eventIDs out of raw records.
func ids(t *testing.T, raw [][]byte) []string {
	t.Helper()
	out := make([]string, len(raw))
	for i, r := range raw {
		var v struct {
			EventID string `json:"eventID"`
		}
		if err := json.Unmarshal(r, &v); err != nil {
			t.Fatal(err)
		}
		out[i] = v.EventID
	}
	return out
}

func TestTrailReaderReadsEveryAccountAndRegionNewestFirst(t *testing.T) {
	f := orgBucket(t)
	var mu sync.Mutex
	var got [][]byte
	r := NewTrail(trailCfg(), f, func(_ context.Context, raw []byte) error {
		mu.Lock()
		defer mu.Unlock()
		got = append(got, raw)
		return nil
	})
	if err := r.Run(context.Background()); err != nil {
		t.Fatal(err)
	}
	all := ids(t, got)
	// Per stream, records come newest file first; streams interleave.
	byStream := map[string][]string{}
	for _, id := range all {
		byStream[id[:6]] = append(byStream[id[:6]], id)
	}
	want := map[string][]string{
		"a-use1": {"a-use1-d0-2a", "a-use1-d0-2b", "a-use1-d0-1", "a-use1-d2-1"},
		"a-euw1": {"a-euw1-d1-1"},
		"b-use1": {"b-use1-d1-1"},
	}
	for k, w := range want {
		if !slices.Equal(byStream[k], w) {
			t.Errorf("stream %s = %v, want %v", k, byStream[k], w)
		}
	}
	if len(all) != 6 {
		t.Fatalf("records = %v, want 6 (the file outside the window is not read)", all)
	}
	st := r.Stats()
	if st.Streams.Load() != 3 || st.ObjectsRead.Load() != 6 || st.ObjectsMalformed.Load() != 1 || st.Events.Load() != 6 || st.Pages.Load() != 6 {
		t.Fatalf("stats: streams %d read %d malformed %d events %d pages %d",
			st.Streams.Load(), st.ObjectsRead.Load(), st.ObjectsMalformed.Load(), st.Events.Load(), st.Pages.Load())
	}
	snap := st.Snapshot()
	if snap["source"] != SourceTrail || snap["objects_read"] != int64(6) || snap["object_bytes"].(int64) <= 0 {
		t.Fatalf("snapshot = %v", snap)
	}
	cov := st.Coverage()
	if len(cov) != 3 || !cov[0].Complete || cov[0].Scope != "111111111111/eu-west-1/trail" {
		t.Fatalf("coverage = %+v", cov)
	}
	if want := trailNow.AddDate(0, 0, -2).Truncate(24 * time.Hour); !cov[0].OldestSeen.Equal(want) {
		t.Fatalf("oldest seen = %v, want the window's first day %v", cov[0].OldestSeen, want)
	}
	for _, k := range f.gets {
		if strings.Contains(k, "outside") || strings.Contains(k, "Digest") || strings.HasSuffix(k, ".txt") {
			t.Fatalf("read %s, which is outside the window or not a log file", k)
		}
	}
}

func TestTrailReaderAccountTrailWithoutPrefix(t *testing.T) {
	f := newFakeBucket()
	f.objects[trailKey("", "", "111111111111", "us-east-1", trailNow, 1)] = logFile(t, "one")
	f.objects["AWSLogs/not-an-account/CloudTrail/us-east-1/2026/06/10/x.json.gz"] = logFile(t, "ignored")
	cfg := trailCfg()
	cfg.Trail.Prefix = ""
	var got [][]byte
	r := NewTrail(cfg, f, func(_ context.Context, raw []byte) error { got = append(got, raw); return nil })
	if err := r.Run(context.Background()); err != nil {
		t.Fatal(err)
	}
	if g := ids(t, got); !slices.Equal(g, []string{"one"}) {
		t.Fatalf("records = %v", g)
	}
}

// fakeObjectWriter is an ObjectWriter double that keeps each scope's saved
// position, and can fail a chosen Object call.
type fakeObjectWriter struct {
	mu      sync.Mutex
	pos     map[string]TrailPosition
	records []string
	srcs    []string // the src of every Object call that carried records
	failAt  int      // fail the failAt-th Object call (1-based); 0 never
	calls   int
	t       *testing.T
}

func newFakeObjectWriter(t *testing.T) *fakeObjectWriter {
	return &fakeObjectWriter{pos: map[string]TrailPosition{}, t: t}
}

func (w *fakeObjectWriter) ResumeKey(_ context.Context, scope string) (TrailPosition, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.pos[scope], nil
}

func (w *fakeObjectWriter) Object(_ context.Context, scope, src string, raw [][]byte, pos TrailPosition) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.calls++
	if w.failAt > 0 && w.calls == w.failAt {
		return errors.New("store unavailable")
	}
	if len(raw) > 0 && src == "" {
		w.t.Errorf("Object(%s): %d records without the object they came from", scope, len(raw))
	}
	if len(raw) > 0 {
		w.srcs = append(w.srcs, src)
	}
	w.records = append(w.records, ids(w.t, raw)...)
	w.pos[scope] = pos
	return nil
}

func TestTrailStoreResumesAfterTheLastCommittedFile(t *testing.T) {
	f := orgBucket(t)
	cfg := trailCfg()
	cfg.Workers = 1
	w := newFakeObjectWriter(t)
	w.failAt = 4 // us-east-1's second file fails, after its first is committed
	err := NewTrailStore(cfg, f, w).Run(context.Background())
	if err == nil || !strings.Contains(err.Error(), "store unavailable") {
		t.Fatalf("first run err = %v, want the store failure", err)
	}
	first := append([]string(nil), w.records...)
	// One worker, streams in order: eu-west-1's file and its done mark, then
	// us-east-1's newest file; its next file fails.
	if want := []string{"a-euw1-d1-1", "a-use1-d0-2a", "a-use1-d0-2b"}; !slices.Equal(first, want) {
		t.Fatalf("first run committed %v, want %v", first, want)
	}
	use1 := w.pos["111111111111/us-east-1/trail"]
	if use1.Done || use1.Low != use1.High || !strings.Contains(use1.High, "_0002.json.gz") {
		t.Fatalf("us-east-1 position after the failure = %+v, want its newest file as both ends, not done", use1)
	}

	w.failAt = 0
	r := NewTrailStore(cfg, f, w)
	if err := r.Run(context.Background()); err != nil {
		t.Fatal(err)
	}
	// Each file's records name the object they were read from.
	for _, src := range w.srcs {
		if !strings.HasPrefix(src, "s3://trail-bucket/logs/AWSLogs/") || !strings.HasSuffix(src, ".json.gz") {
			t.Fatalf("Object src %q, want s3://trail-bucket/<key>", src)
		}
	}
	all := slices.Compact(slices.Sorted(slices.Values(w.records)))
	want := []string{"a-euw1-d1-1", "a-use1-d0-1", "a-use1-d0-2a", "a-use1-d0-2b", "a-use1-d2-1", "b-use1-d1-1"}
	if !slices.Equal(all, want) {
		t.Fatalf("records over both runs = %v, want %v", all, want)
	}
	// The rerun reads each stream's newest committed file again (the overlap
	// below High); nothing else is read twice.
	if n := len(w.records); n != len(want)+3 {
		t.Fatalf("records written over both runs = %d, want %d plus the 3 of the two reread files", n, len(want))
	}
	st := r.Stats()
	if st.StoreResumed.Load() != 2 || st.StoreSkipped.Load() != 1 || st.ObjectsResumeSkipped.Load() != 1 ||
		st.ObjectsSinceLastRun.Load() != 0 || st.ObjectsOverlapReread.Load() != 2 {
		t.Fatalf("resumed %d streams, skipped %d, passed %d committed files, read %d new and %d again; want 2, 1, 1, 0, 2",
			st.StoreResumed.Load(), st.StoreSkipped.Load(), st.ObjectsResumeSkipped.Load(), st.ObjectsSinceLastRun.Load(), st.ObjectsOverlapReread.Load())
	}
	for scope, p := range w.pos {
		if !p.Done {
			t.Fatalf("stream %s not marked done", scope)
		}
	}

	r = NewTrailStore(cfg, f, w)
	if err := r.Run(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := slices.Compact(slices.Sorted(slices.Values(w.records))); !slices.Equal(got, want) || r.Stats().StoreSkipped.Load() != 3 ||
		r.Stats().ObjectsSinceLastRun.Load() != 0 {
		t.Fatalf("third run: records %v, %d streams skipped, %d new files; want no new record, all 3 skipped, 0 new",
			got, r.Stats().StoreSkipped.Load(), r.Stats().ObjectsSinceLastRun.Load())
	}
	// us-east-1 rereads its two files within the hour below High, the others one each.
	if n := r.Stats().ObjectsOverlapReread.Load(); n != 4 {
		t.Fatalf("third run reread %d files, want 4", n)
	}
}

// TestTrailStoreReadsFilesDeliveredAfterARun: a stream whose backward walk is
// done still picks up files CloudTrail delivered since, oldest first, and
// never rereads what it committed.
func TestTrailStoreReadsFilesDeliveredAfterARun(t *testing.T) {
	f := orgBucket(t)
	cfg := trailCfg()
	w := newFakeObjectWriter(t)
	if err := NewTrailStore(cfg, f, w).Run(context.Background()); err != nil {
		t.Fatal(err)
	}
	before := len(w.records)

	// Two late files for today, and one for a new day after the first run.
	f.objects[trailKey("logs", "o-exampleorg1", "111111111111", "us-east-1", trailNow.Add(-time.Minute), 3)] = logFile(t, "late-1")
	f.objects[trailKey("logs", "o-exampleorg1", "111111111111", "us-east-1", trailNow, 4)] = logFile(t, "late-2")
	tomorrow := trailNow.AddDate(0, 0, 1)
	f.objects[trailKey("logs", "o-exampleorg1", "111111111111", "us-east-1", tomorrow, 1)] = logFile(t, "next-day")
	cfg.now = func() time.Time { return tomorrow }

	r := NewTrailStore(cfg, f, w)
	if err := r.Run(context.Background()); err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for _, id := range w.records[:before] {
		seen[id] = true
	}
	var fresh []string
	for _, id := range w.records[before:] {
		if !seen[id] {
			fresh = append(fresh, id)
		}
	}
	if !slices.Equal(fresh, []string{"late-1", "late-2", "next-day"}) {
		t.Fatalf("rerun wrote new records %v, want the three new files, oldest first", fresh)
	}
	if n := r.Stats().ObjectsSinceLastRun.Load(); n != 3 {
		t.Fatalf("objects since last run = %d, want 3", n)
	}
	if p := w.pos["111111111111/us-east-1/trail"]; !p.Done || !strings.Contains(p.High, tomorrow.Format("20060102T1504Z")) {
		t.Fatalf("position = %+v, want done with High at the newest file", p)
	}
}

func TestTrailProbe(t *testing.T) {
	ctx := context.Background()
	if err := NewTrail(trailCfg(), orgBucket(t), nil).Probe(ctx); err != nil {
		t.Fatalf("probe of a readable bucket: %v", err)
	}
	if err := NewTrail(trailCfg(), newFakeBucket(), nil).Probe(ctx); !errors.Is(err, ErrNoTrailFiles) {
		t.Fatalf("probe of an empty bucket = %v, want ErrNoTrailFiles", err)
	}
	denied := orgBucket(t)
	denied.err = errors.New("AccessDenied")
	if err := NewTrail(trailCfg(), denied, nil).Probe(ctx); err == nil || !strings.Contains(err.Error(), "AccessDenied") {
		t.Fatalf("probe of a denied bucket = %v", err)
	}
	if err := NewTrail(trailCfg(), denied, nil).Run(ctx); err == nil {
		t.Fatal("run over a denied bucket succeeded")
	}

	// A newest file that is not a log file is passed over for the next one.
	mixed := newFakeBucket()
	mixed.objects[trailKey("", "", "111111111111", "us-east-1", trailNow, 2)] = gz(t, []byte(`{"not":"a log"}`))
	mixed.objects[trailKey("", "", "111111111111", "us-east-1", trailNow.Add(-time.Hour), 1)] = logFile(t, "ok")
	cfg := trailCfg()
	cfg.Trail.Prefix = ""
	if err := NewTrail(cfg, mixed, nil).Probe(ctx); err != nil {
		t.Fatalf("probe past one malformed file: %v", err)
	}
	// Only files that are not log files: the bucket is not usable.
	bad := newFakeBucket()
	for i := range maxProbeMalformed + 1 {
		bad.objects[trailKey("", "", "111111111111", "us-east-1", trailNow.Add(-time.Duration(i)*time.Minute), i)] = []byte("junk")
	}
	if err := NewTrail(cfg, bad, nil).Probe(ctx); !errors.Is(err, ErrNoTrailFiles) || !strings.Contains(err.Error(), "not CloudTrail log files") {
		t.Fatalf("probe of a bucket of junk = %v, want ErrNoTrailFiles naming the junk", err)
	}
	if n := len(bad.gets); n != maxProbeMalformed {
		t.Fatalf("probe read %d junk files, want it to stop at %d", n, maxProbeMalformed)
	}
}

func TestTrailRunStopsOnSinkError(t *testing.T) {
	boom := errors.New("sink full")
	err := NewTrail(trailCfg(), orgBucket(t), func(context.Context, []byte) error { return boom }).Run(context.Background())
	if !errors.Is(err, boom) {
		t.Fatalf("err = %v, want the sink's", err)
	}
}

type fakeDescriber struct {
	trails []cttypes.Trail
	err    error
	in     *cloudtrail.DescribeTrailsInput
}

func (f *fakeDescriber) DescribeTrails(_ context.Context, in *cloudtrail.DescribeTrailsInput, _ ...func(*cloudtrail.Options)) (*cloudtrail.DescribeTrailsOutput, error) {
	f.in = in
	return &cloudtrail.DescribeTrailsOutput{TrailList: f.trails}, f.err
}

func TestDiscoverTrailPrefersOrganizationThenMultiRegion(t *testing.T) {
	ctx := context.Background()
	d := &fakeDescriber{trails: []cttypes.Trail{
		{Name: aws.String("no-bucket"), TrailARN: aws.String("arn:aws:cloudtrail:us-east-1:111111111111:trail/a"), IsOrganizationTrail: aws.Bool(true)},
		{Name: aws.String("single"), TrailARN: aws.String("arn:aws:cloudtrail:us-east-1:111111111111:trail/b"), S3BucketName: aws.String("b1")},
		{Name: aws.String("multi"), TrailARN: aws.String("arn:aws:cloudtrail:us-east-1:111111111111:trail/c"), S3BucketName: aws.String("b2"), IsMultiRegionTrail: aws.Bool(true)},
		{Name: aws.String("org"), TrailARN: aws.String("arn:aws:cloudtrail:us-west-2:111111111111:trail/d"), S3BucketName: aws.String("b3"),
			S3KeyPrefix: aws.String("p"), HomeRegion: aws.String("us-west-2"), IsOrganizationTrail: aws.Bool(true), IsMultiRegionTrail: aws.Bool(true)},
	}}
	tr, ok, err := DiscoverTrail(ctx, d)
	if err != nil || !ok {
		t.Fatalf("discover: ok %v err %v", ok, err)
	}
	if tr.Name != "org" || tr.Bucket != "b3" || tr.Prefix != "p" || tr.HomeRegion != "us-west-2" || !tr.Organization {
		t.Fatalf("picked %+v, want the organization trail", tr)
	}
	if !aws.ToBool(d.in.IncludeShadowTrails) {
		t.Fatal("DescribeTrails without shadow trails misses trails homed in other regions")
	}
	d.trails = d.trails[1:3]
	if tr, _, _ := DiscoverTrail(ctx, d); tr.Name != "multi" {
		t.Fatalf("picked %q, want the multi-region trail", tr.Name)
	}
	d.trails = d.trails[:0]
	if _, ok, err := DiscoverTrail(ctx, d); ok || err != nil {
		t.Fatalf("no trails: ok %v err %v", ok, err)
	}
	d.err = errors.New("AccessDenied")
	if _, _, err := DiscoverTrail(ctx, d); err == nil {
		t.Fatal("a DescribeTrails error was swallowed")
	}
}

func TestBucketRegionFromRedirect(t *testing.T) {
	h := http.Header{}
	h.Set("X-Amz-Bucket-Region", "eu-west-1")
	err := fmt.Errorf("list: %w", &awshttp.ResponseError{ResponseError: &smithyhttp.ResponseError{
		Response: &smithyhttp.Response{Response: &http.Response{StatusCode: 301, Header: h}}, Err: errors.New("PermanentRedirect")}})
	if r, ok := BucketRegion(err); !ok || r != "eu-west-1" {
		t.Fatalf("BucketRegion = %q %v", r, ok)
	}
	if _, ok := BucketRegion(errors.New("plain")); ok {
		t.Fatal("a plain error named a region")
	}
	if _, ok := BucketRegion(nil); ok {
		t.Fatal("nil named a region")
	}
}

func TestDecodeTrailFile(t *testing.T) {
	plain := []byte(`{"Records":[{"eventID":"x"},{"eventID":"y"}]}`)
	for name, in := range map[string][]byte{"plain": plain, "gzip": gz(t, plain)} {
		recs, err := decodeTrailFile(bytes.NewReader(in))
		if err != nil || len(recs) != 2 {
			t.Fatalf("%s: %d records, err %v", name, len(recs), err)
		}
	}
	for name, in := range map[string][]byte{
		"no records": []byte(`{"Events":[]}`),
		"not json":   []byte(`nope`),
		"bad gzip":   {0x1f, 0x8b, 0x00},
		"empty":      {},
	} {
		if _, err := decodeTrailFile(bytes.NewReader(in)); err == nil {
			t.Fatalf("%s decoded", name)
		}
	}
	orig := maxTrailFile
	t.Cleanup(func() { maxTrailFile = orig })
	maxTrailFile = len(plain) - 1
	if _, err := decodeTrailFile(bytes.NewReader(plain)); !errors.Is(err, errTooLarge) {
		t.Fatalf("oversized file: %v", err)
	}
	// A small gzip that inflates past the cap (a decompression bomb) is refused.
	if _, err := decodeTrailFile(bytes.NewReader(gz(t, plain))); !errors.Is(err, errTooLarge) {
		t.Fatalf("file inflating past the cap: %v", err)
	}
}

// TestTrailReadFailsLoudly: an oversized file or a download that breaks off
// fails the run instead of being skipped as malformed, which would lose its
// records silently.
func TestTrailReadFailsLoudly(t *testing.T) {
	orig := maxTrailFile
	t.Cleanup(func() { maxTrailFile = orig })
	maxTrailFile = 40
	f := newFakeBucket()
	f.objects[trailKey("", "", "111111111111", "us-east-1", trailNow, 1)] = logFile(t, "a-record-id-long-enough-to-pass-the-cap")
	cfg := trailCfg()
	cfg.Trail.Prefix = ""
	r := NewTrail(cfg, f, func(context.Context, []byte) error { return nil })
	if err := r.Run(context.Background()); !errors.Is(err, errTooLarge) {
		t.Fatalf("oversized file: err = %v, want errTooLarge", err)
	}
	if r.Stats().ObjectsMalformed.Load() != 0 {
		t.Fatal("an oversized file was counted as malformed")
	}

	broken := &countingReader{r: io.MultiReader(bytes.NewReader([]byte{0x1f, 0x8b}), iotestErr{})}
	if _, err := decodeTrailFile(broken); err == nil || broken.err == nil {
		t.Fatalf("a broken download: decode err %v, kept err %v; want both", err, broken.err)
	}
}

// iotestErr is a reader whose read fails, as a dropped connection would.
type iotestErr struct{}

func (iotestErr) Read([]byte) (int, error) { return 0, errors.New("connection reset") }

// TestTrailOverlapCatchesALateLandingBelowHigh: a file named a few minutes
// before the saved High, but landing after the run that saved it, is read on
// the next run; one named before the overlap is not reread.
func TestTrailOverlapCatchesALateLandingBelowHigh(t *testing.T) {
	f := newFakeBucket()
	cfg := trailCfg()
	cfg.Trail.Prefix = ""
	key := func(at time.Time, n int) string { return trailKey("", "", "111111111111", "us-east-1", at, n) }
	f.objects[key(trailNow.Add(-3*time.Hour), 1)] = logFile(t, "old")
	f.objects[key(trailNow, 2)] = logFile(t, "high")
	w := newFakeObjectWriter(t)
	if err := NewTrailStore(cfg, f, w).Run(context.Background()); err != nil {
		t.Fatal(err)
	}
	f.objects[key(trailNow.Add(-10*time.Minute), 3)] = logFile(t, "landed-late")
	r := NewTrailStore(cfg, f, w)
	if err := r.Run(context.Background()); err != nil {
		t.Fatal(err)
	}
	olds := 0
	for _, id := range w.records {
		if id == "old" {
			olds++
		}
	}
	if !slices.Contains(w.records, "landed-late") || olds != 1 {
		t.Fatalf("records = %v, want landed-late read and old read once", w.records)
	}
	if n := r.Stats().ObjectsOverlapReread.Load(); n != 2 {
		t.Fatalf("overlap reads = %d, want 2 (landed-late and high)", n)
	}

	// A longer rescan reaches a file named 3 hours before High.
	f.objects[key(trailNow.Add(-2*time.Hour), 4)] = logFile(t, "landed-very-late")
	r = NewTrailStore(cfg, f, w)
	if err := r.Run(context.Background()); err != nil {
		t.Fatal(err)
	}
	if slices.Contains(w.records, "landed-very-late") {
		t.Fatal("the default rescan reached a file named 2 hours before High")
	}
	cfg.Rescan = 3 * time.Hour
	if err := NewTrailStore(cfg, f, w).Run(context.Background()); err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(w.records, "landed-very-late") {
		t.Fatal("a 3-hour rescan missed a file named 2 hours before High")
	}
	for k, want := range map[string]bool{key(trailNow, 1): true, key(trailNow.Add(-61*time.Minute), 1): false, "x/notakey.json.gz": false} {
		if got := inOverlap(k, key(trailNow, 2), DefaultRescan); got != want {
			t.Fatalf("inOverlap(%s) = %v, want %v", k, got, want)
		}
	}
}

// TestTrailFiltersSelectStreamsBeforeListing limits an organization trail
// read to one account and one region: no file of another account or region
// is listed or downloaded, the excluded account's directory is never
// listed, and the scope says what was found and selected.
func TestTrailFiltersSelectStreamsBeforeListing(t *testing.T) {
	f := orgBucket(t)
	cfg := trailCfg()
	cfg.Accounts = []string{"111111111111", "333333333333"}
	cfg.Regions = []string{"us-east-1", "ap-south-1"}
	var mu sync.Mutex
	var got [][]byte
	r := NewTrail(cfg, f, func(_ context.Context, raw []byte) error {
		mu.Lock()
		defer mu.Unlock()
		got = append(got, raw)
		return nil
	})
	if err := r.Run(context.Background()); err != nil {
		t.Fatal(err)
	}
	read := ids(t, got)
	slices.Sort(read)
	if want := []string{"a-use1-d0-1", "a-use1-d0-2a", "a-use1-d0-2b", "a-use1-d2-1"}; !slices.Equal(read, want) {
		t.Fatalf("read %v, want only account 111111111111 in us-east-1: %v", read, want)
	}
	for _, p := range f.listed {
		if strings.Contains(p, "222222222222") || strings.Contains(p, "/eu-west-1/") {
			t.Fatalf("listed %q, an excluded account or region", p)
		}
	}
	for _, k := range f.gets {
		if !strings.Contains(k, "/111111111111/CloudTrail/us-east-1/") {
			t.Fatalf("downloaded %q, outside the selected stream", k)
		}
	}
	sc := r.Scope()
	if !slices.Equal(sc.AccountsFound, []string{"111111111111", "222222222222"}) || !slices.Equal(sc.AccountsSelected, []string{"111111111111"}) ||
		!slices.Equal(sc.RegionsFound, []string{"eu-west-1", "us-east-1"}) || !slices.Equal(sc.RegionsSelected, []string{"us-east-1"}) ||
		sc.Selected != 1 || sc.Excluded != 1 ||
		!slices.Equal(sc.MissingAccounts, []string{"333333333333"}) || !slices.Equal(sc.MissingRegions, []string{"ap-south-1"}) {
		t.Fatalf("scope = %+v", sc)
	}
	snap := r.Stats().Snapshot()
	if snap["streams_selected"] != int64(1) || snap["streams_excluded"] != int64(1) || snap["accounts_excluded"] != int64(1) {
		t.Fatalf("telemetry = streams_selected %v, streams_excluded %v, accounts_excluded %v; want 1, 1, 1",
			snap["streams_selected"], snap["streams_excluded"], snap["accounts_excluded"])
	}
}

// TestTrailFiltersInProbeAndStoreMode: the probe reads only a selected
// stream's file, a filter that selects nothing is ErrNoTrailStreams before
// any file is listed, and a store-mode run leaves excluded streams' read
// positions alone.
func TestTrailFiltersInProbeAndStoreMode(t *testing.T) {
	f := orgBucket(t)
	cfg := trailCfg()
	cfg.Accounts = []string{"222222222222"}
	if err := NewTrail(cfg, f, nil).Probe(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(f.gets) == 0 {
		t.Fatal("the probe read no file")
	}
	for _, k := range f.gets {
		if !strings.Contains(k, "/222222222222/") {
			t.Fatalf("the probe read %q, outside the selected account", k)
		}
	}

	none := trailCfg()
	none.Regions = []string{"ap-south-1"}
	f.gets = nil
	pr := NewTrail(none, f, nil)
	if err := pr.Probe(context.Background()); !errors.Is(err, ErrNoTrailStreams) {
		t.Fatalf("probe with a filter matching nothing = %v, want ErrNoTrailStreams", err)
	}
	if len(f.gets) != 0 || pr.Scope().Selected != 0 || len(pr.Scope().MissingRegions) != 1 {
		t.Fatalf("gets %v, scope %+v", f.gets, pr.Scope())
	}
	if err := NewTrail(none, f, func(context.Context, []byte) error { return nil }).Run(context.Background()); !errors.Is(err, ErrNoTrailStreams) {
		t.Fatalf("run with a filter matching nothing = %v, want ErrNoTrailStreams", err)
	}

	w := newFakeObjectWriter(t)
	excluded := "111111111111/eu-west-1/" + classTrail
	w.pos[excluded] = TrailPosition{Low: "saved-low", High: "saved-high"}
	sel := trailCfg()
	sel.Regions = []string{"us-east-1"}
	if err := NewTrailStore(sel, f, w).Run(context.Background()); err != nil {
		t.Fatal(err)
	}
	if p := w.pos[excluded]; p.Low != "saved-low" || p.High != "saved-high" || p.Done {
		t.Fatalf("excluded stream's position = %+v, want it untouched", p)
	}
	if !w.pos["111111111111/us-east-1/"+classTrail].Done || !w.pos["222222222222/us-east-1/"+classTrail].Done {
		t.Fatalf("selected streams not finished: %+v", w.pos)
	}
}

func TestValidAccountAndRegion(t *testing.T) {
	for s, want := range map[string]bool{"111111111111": true, "11111111111": false, "11111111111a": false} {
		if ValidAccount(s) != want {
			t.Fatalf("ValidAccount(%q) != %v", s, want)
		}
	}
	for s, want := range map[string]bool{"us-east-1": true, "us-gov-west-1": true, "eu-central-2": true, "us-east": false, "US-EAST-1": false, "us-east-1a": false} {
		if ValidRegion(s) != want {
			t.Fatalf("ValidRegion(%q) != %v", s, want)
		}
	}
}
