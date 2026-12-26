package awsingest

import (
	"context"
	"fmt"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/cloudtrail"
	cttypes "github.com/aws/aws-sdk-go-v2/service/cloudtrail/types"

	"github.com/LuD1161/SimpleChange/internal/source"
	"github.com/LuD1161/SimpleChange/internal/source/sourcetest"
)

// windowLookup serves the management stream's events (ReadOnly=false)
// newest first, honouring the call's time window as LookupEvents does
// (both ends included), in pages of MaxResults. Every other stream is
// empty. Like the SDK, it fails on a cancelled context.
type windowLookup struct {
	mu     sync.Mutex
	events []cttypes.Event
}

func (f *windowLookup) LookupEvents(ctx context.Context, in *cloudtrail.LookupEventsInput, _ ...func(*cloudtrail.Options)) (*cloudtrail.LookupEventsOutput, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if aws.ToString(in.LookupAttributes[0].AttributeValue) != "false" {
		return &cloudtrail.LookupEventsOutput{}, nil
	}
	var match []cttypes.Event
	for _, e := range f.events {
		if e.EventTime != nil && (e.EventTime.Before(*in.StartTime) || e.EventTime.After(*in.EndTime)) {
			continue
		}
		match = append(match, e)
	}
	off, _ := strconv.Atoi(aws.ToString(in.NextToken))
	end := min(off+int(aws.ToInt32(in.MaxResults)), len(match))
	out := &cloudtrail.LookupEventsOutput{Events: match[off:end]}
	if end < len(match) {
		out.NextToken = aws.String(strconv.Itoa(end))
	}
	return out, nil
}

func TestLookupSourceConformance(t *testing.T) {
	sourcetest.Run(t, sourcetest.Fixture{Records: 120, Positions: true, Overlap: 1,
		New: func(t *testing.T, recs []sourcetest.Rec, opt sourcetest.Options) (source.Source, []string) {
			f := &windowLookup{}
			var want []string
			for i, r := range recs {
				if opt.Malformed && i == len(recs)/2 {
					// An event with no record body is skipped.
					f.events = append(f.events, cttypes.Event{EventId: aws.String("no-body"), EventTime: aws.Time(r.Time)})
				}
				f.events = append(f.events, cttypes.Event{EventId: aws.String(r.ID), EventTime: aws.Time(r.Time), CloudTrailEvent: aws.String(string(r.Raw()))})
				want = append(want, r.ID)
			}
			clock := &fakeClock{t: time.Date(2026, 6, 10, 12, 0, 0, 0, time.UTC)}
			return New(testConfig(clock), func(string) Lookup { return f }, nil), want
		}})
}

func TestTrailSourceConformance(t *testing.T) {
	sourcetest.Run(t, sourcetest.Fixture{Records: 9, Gzip: true, Positions: true, Overlap: 2, Reread: true,
		New: func(t *testing.T, recs []sourcetest.Rec, opt sourcetest.Options) (source.Source, []string) {
			f := newFakeBucket()
			var want []string
			put := func(at time.Time, n int, body []byte) {
				key := trailKey("", "", "111111111111", "us-east-1", at, n)
				if !opt.Gzip {
					key = key[:len(key)-len(".gz")]
				} else {
					body = gz(t, body)
				}
				f.objects[key] = body
			}
			// Two records per file, the newer first; files one per
			// record pair, so newest key first keeps the records' order.
			for i := 0; i < len(recs); i += 2 {
				pair := recs[i:min(i+2, len(recs))]
				body := []byte(`{"Records":[`)
				for j, r := range pair {
					if j > 0 {
						body = append(body, ',')
					}
					body = append(body, r.Raw()...)
					want = append(want, r.ID)
				}
				body = append(body, "]}"...)
				put(pair[0].Time, 1, body)
				if opt.Malformed && i == 2 {
					// Not a CloudTrail log file: skipped, the run goes on.
					put(pair[0].Time, 2, []byte(`{"not":"a log file"}`))
				}
			}
			if len(recs) == 0 {
				put(time.Date(2026, 6, 10, 11, 0, 0, 0, time.UTC), 1, []byte(`{"Records":[]}`))
			}
			cfg := TrailConfig{Trail: Trail{Bucket: "trail-bucket"}, Days: 3, Workers: 1, Rescan: time.Nanosecond,
				now: func() time.Time { return trailNow }}
			return NewTrail(cfg, f, nil), want
		}})
}

// TestReadPositionsKeepTheCursorText checks that a source read saves each
// stream's position as the JSON earlier releases stored, so cursors saved
// before the source interface still resume.
func TestReadPositionsKeepTheCursorText(t *testing.T) {
	r := sourcetest.NewRecorder()
	f := &windowLookup{events: makeEvents("p", 3, time.Date(2026, 6, 10, 11, 0, 0, 0, time.UTC))}
	clock := &fakeClock{t: time.Date(2026, 6, 10, 12, 0, 0, 0, time.UTC)}
	if err := New(testConfig(clock), func(string) Lookup { return f }, nil).Read(context.Background(), r); err != nil {
		t.Fatal(err)
	}
	got, _ := r.Resume(context.Background(), testAccount+"/us-east-1/management")
	want := `{"oldest":"2026-06-10T10:58:00Z","done":true}`
	if got != want {
		t.Errorf("lookup cursor = %s, want %s", got, want)
	}
	// A cursor that is not JSON fails the stream it belongs to.
	bad := badCursor{}
	err := New(testConfig(clock), func(string) Lookup { return f }, nil).Read(context.Background(), bad)
	if err == nil {
		t.Fatal("a bad lookup cursor was accepted")
	}
	err = NewTrail(trailCfg(), orgBucket(t), nil).Read(context.Background(), bad)
	if err == nil {
		t.Fatal("a bad trail cursor was accepted")
	}
}

type badCursor struct{ source.Batches }

func (badCursor) Resume(context.Context, string) (string, error) { return "{", nil }
func (badCursor) Batch(context.Context, source.Batch) error {
	return fmt.Errorf("unexpected batch")
}
