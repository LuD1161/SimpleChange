package ingest

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/LuD1161/SimpleChange/internal/normalize"
	"github.com/LuD1161/SimpleChange/internal/rules"
	"github.com/LuD1161/SimpleChange/internal/source"
	"github.com/LuD1161/SimpleChange/internal/store"
	"github.com/LuD1161/SimpleChange/internal/telemetry"
	"github.com/LuD1161/SimpleChange/internal/timeline"
)

// assumeRec is an AssumeRole record that issues key, at minute m of
// 2026-10-01, for session name name.
func assumeRec(id, key, name string, m int) string {
	ts := time.Date(2026, 10, 1, 0, m, 0, 0, time.UTC)
	return fmt.Sprintf(`{"eventVersion":"1.11","eventID":"%s","eventTime":"%s","eventSource":"sts.amazonaws.com","eventName":"AssumeRole",`+
		`"awsRegion":"us-east-1","recipientAccountId":"111111111111","readOnly":true,"userIdentity":{"type":"AWSService","invokedBy":"ecs-tasks.amazonaws.com"},`+
		`"requestParameters":{"roleArn":"arn:aws:iam::111111111111:role/app","roleSessionName":"%s"},`+
		`"responseElements":{"credentials":{"accessKeyId":"%s","expiration":"%s"},"assumedRoleUser":{"arn":"arn:aws:sts::111111111111:assumed-role/app/%s"}}}`,
		id, ts.Format(time.RFC3339), name, key, ts.Add(time.Hour).Format(time.RFC3339), name)
}

// sessionCorpus writes files mixing sessions and writes: some sessions
// are delivered twice, once with a different session name, so the order
// in which a store applies them matters.
func sessionCorpus(t *testing.T) []string {
	t.Helper()
	dir := t.TempDir()
	var paths []string
	for f := range 4 {
		var recs []string
		for i := range 9 {
			n := f*9 + i
			recs = append(recs, assumeRec(fmt.Sprintf("s-%02d", n), fmt.Sprintf("ASIAEXAMPLE%09d", n), fmt.Sprintf("job-%d", n), n))
			if i%3 == 0 {
				recs = append(recs, ctRecord(fmt.Sprintf("w-%02d", n), fmt.Sprintf("2026-10-01T00:%02d:30Z", n), "us-east-1", "PutBucketPolicy", `,"bucketPolicy":{}`))
			}
		}
		if f > 0 { // a re-delivery of an earlier file's session, changed
			recs = append(recs, assumeRec("s-01", "ASIAEXAMPLE000000001", fmt.Sprintf("renamed-%d", f), 1))
		}
		p := filepath.Join(dir, fmt.Sprintf("f%d.jsonl", f))
		if err := os.WriteFile(p, []byte(strings.Join(recs, "\n")+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		paths = append(paths, p)
	}
	return paths
}

// stagingStore stages sessions as the SQLite store does with staging on:
// ReplaceEvents writes everything but the sessions, which wait, in order,
// until merge writes them.
type stagingStore struct {
	store.Store
	mu     sync.Mutex
	staged []store.EventBatch
	merges int
}

func (s *stagingStore) ReplaceEvents(ctx context.Context, batch []store.EventBatch) ([]store.Result, error) {
	rest := make([]store.EventBatch, 0, len(batch))
	s.mu.Lock()
	for _, b := range batch {
		if len(b.Sessions) > 0 {
			s.staged = append(s.staged, store.EventBatch{Key: b.Key, SessionsOnly: true, Sessions: b.Sessions})
			b.Sessions = nil
		}
		rest = append(rest, b)
	}
	s.mu.Unlock()
	return s.Store.ReplaceEvents(ctx, rest)
}

func (s *stagingStore) merge(ctx context.Context) error {
	s.mu.Lock()
	staged := s.staged
	s.staged = nil
	s.merges++
	s.mu.Unlock()
	if len(staged) == 0 {
		return nil
	}
	_, err := s.Store.ReplaceEvents(ctx, staged)
	return err
}

// ingestSessions ingests paths with the given worker count, batch size and
// session batch, and returns the stored snapshot, the ingest counters, the
// store's batch count and the run's error.
func ingestSessions(t *testing.T, paths []string, workers, batch, sessionBatch int) (string, map[string]uint64, uint64, error) {
	t.Helper()
	tel := telemetry.NewIngest(now)
	st := &telemetry.Store{}
	m := store.NewMemory()
	var w store.Store = m
	var merge func(context.Context) error
	if sessionBatch > 0 {
		ss := &stagingStore{Store: m}
		w, merge = ss, ss.merge
	}
	r := New(Options{Normalizer: &normalize.Normalizer{Rules: rules.MustDefault(), Org: "o", Mode: timeline.ModeBackfill, Tel: tel},
		Store: store.Instrumented(w, st), Now: func() time.Time { return now }, StoreTel: st, Workers: workers, BatchSize: batch,
		SessionMerge: merge, SessionBatch: sessionBatch})
	src, err := source.Paths(paths, nil, false)
	if err != nil {
		t.Fatal(err)
	}
	runErr := src.Read(ctx, r.Consumer(nil))
	if runErr == nil {
		runErr = r.Finish(ctx)
	}
	var buf bytes.Buffer
	if err := m.Save(&buf); err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(buf.String(), "\n")
	sort.Strings(lines)
	s := telemetry.Summarize(telemetry.Run{}, now, "", "", "", tel, nil)
	return strings.Join(lines, "\n"), s.Ingest, st.Batches.Load(), runErr
}

// Staging sessions and merging them moves transaction boundaries only: the
// stored sessions (a changed re-delivery included, last one wins), rows,
// coverage and counters are the same at every session batch size and
// worker count as when each batch writes its own sessions.
func TestSessionBatchDoesNotChangeResults(t *testing.T) {
	paths := sessionCorpus(t)
	want, wantIngest, wantBatches, err := ingestSessions(t, paths, 1, 4, 0)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(want, "renamed-3") || strings.Contains(want, "renamed-1") || !strings.Contains(want, `"kind":"session"`) {
		t.Fatalf("the corpus does not exercise sessions and their last re-delivery:\n%s", want)
	}
	if wantIngest["session_merges"] != 0 {
		t.Errorf("session_merges %d with sessions written in their batches", wantIngest["session_merges"])
	}
	for _, sb := range []int{1, 2, 5, 1000} {
		for _, w := range []int{1, 4} {
			got, ingest, batches, err := ingestSessions(t, paths, w, 4, sb)
			if err != nil {
				t.Fatalf("session batch %d, workers %d: %v", sb, w, err)
			}
			if got != want {
				t.Errorf("session batch %d, workers %d stored a different result", sb, w)
			}
			if ingest["session_merges"] == 0 {
				t.Errorf("session batch %d, workers %d: no session batch counted", sb, w)
			}
			if !reflect.DeepEqual(maps0(ingest), maps0(wantIngest)) {
				t.Errorf("session batch %d, workers %d counters differ:\n%v\n%v", sb, w, wantIngest, ingest)
			}
			// Merges are not store batches: the batch count is the same,
			// and at 1000 the run merges once, at the end.
			if batches != wantBatches {
				t.Errorf("session batch %d counted %d store batches, want %d", sb, batches, wantBatches)
			}
			if sb == 1000 && ingest["session_merges"] != 1 {
				t.Errorf("session batch 1000: %d merges, want 1", ingest["session_merges"])
			}
		}
	}
}

func maps0(m map[string]uint64) map[string]uint64 {
	out := map[string]uint64{}
	for k, v := range m {
		if k != "session_merges" && k != "session_merge_us_sum" {
			out[k] = v
		}
	}
	return out
}

// A run that stops on a damaged file still stores the sessions of every
// batch it wrote, as when each batch wrote its own: the staged sessions
// are merged before the error is returned.
func TestSessionBatchKeptWhenAFileFails(t *testing.T) {
	paths := sessionCorpus(t)
	var recs []string
	for i := range 7 {
		recs = append(recs, assumeRec(fmt.Sprintf("bad-%d", i), fmt.Sprintf("ASIAEXAMPLEBAD%06d", i), "bad", 40+i))
	}
	bad := filepath.Join(t.TempDir(), "z-bad.jsonl.gz")
	truncatedGzip(t, bad, recs)
	paths = append(paths, bad)
	want, wantIngest, _, wantErr := ingestSessions(t, paths, 1, 3, 0)
	if wantErr == nil {
		t.Fatal("the truncated file did not fail the run")
	}
	if !strings.Contains(want, "ASIAEXAMPLEBAD000000") {
		t.Fatal("the damaged file's written prefix holds no session; the test is vacuous")
	}
	for _, w := range []int{1, 4} {
		got, ingest, _, err := ingestSessions(t, paths, w, 3, 1000)
		var dmg *DamagedInputError
		if !errors.As(err, &dmg) {
			t.Errorf("workers %d: err %v, want the damaged input's", w, err)
		}
		if got != want {
			t.Errorf("workers %d: a failed run with staged sessions stored a different result:\n%s\nwant\n%s", w, got, want)
		}
		if !reflect.DeepEqual(maps0(ingest), maps0(wantIngest)) {
			t.Errorf("workers %d: counters differ", w)
		}
	}
}

// Every checkpoint of a stream merges the staged sessions before it claims
// coverage and saves: at each save the store holds what it holds without
// staging.
func TestSessionBatchWrittenAtCheckpoints(t *testing.T) {
	var lines []string
	for i := range 12 {
		lines = append(lines, assumeRec(fmt.Sprintf("c-%02d", i), fmt.Sprintf("ASIAEXAMPLECP%07d", i), "cp", i))
	}
	snaps := func(sessionBatch int) []string {
		m := store.NewMemory()
		opt := Options{Normalizer: &normalize.Normalizer{Rules: rules.MustDefault(), Org: "o", Mode: timeline.ModeBackfill},
			Store: m, Now: func() time.Time { return now }, BatchSize: 2}
		if sessionBatch > 0 {
			ss := &stagingStore{Store: m}
			opt.Store, opt.SessionMerge, opt.SessionBatch = ss, ss.merge, sessionBatch
		}
		r := New(opt)
		var out []string
		save := func() error {
			var buf bytes.Buffer
			if err := m.Save(&buf); err != nil {
				return err
			}
			out = append(out, buf.String())
			return nil
		}
		if err := r.Stream(ctx, strings.NewReader(strings.Join(lines, "\n")+"\n"), "stdin", false, &Checkpoints{Records: 5, Save: save}); err != nil {
			t.Fatal(err)
		}
		if err := r.Finish(ctx); err != nil {
			t.Fatal(err)
		}
		if err := save(); err != nil {
			t.Fatal(err)
		}
		return out
	}
	want := snaps(0)
	if len(want) < 3 {
		t.Fatalf("only %d saves", len(want))
	}
	if got := snaps(1000); !reflect.DeepEqual(got, want) {
		t.Errorf("the store at each checkpoint differs with staged sessions")
	}
}

// A merge that fails stops the run with its error: in the middle of the
// read, at Finish, and joined to the error of a failed input, so neither is
// lost. Nothing is claimed after a failed merge.
func TestSessionMergeErrors(t *testing.T) {
	paths := sessionCorpus(t)
	boom := errors.New("merge failed")
	run := func(t *testing.T, paths []string, sessionBatch int) (*Run, error) {
		t.Helper()
		m := store.NewMemory()
		ss := &stagingStore{Store: m}
		r := New(Options{Normalizer: &normalize.Normalizer{Rules: rules.MustDefault(), Org: "o", Mode: timeline.ModeBackfill},
			Store: ss, Now: func() time.Time { return now }, BatchSize: 3,
			SessionMerge: func(context.Context) error { return boom }, SessionBatch: sessionBatch})
		src, err := source.Paths(paths, nil, false)
		if err != nil {
			t.Fatal(err)
		}
		err = src.Read(ctx, r.Consumer(nil))
		if err == nil {
			err = r.Finish(ctx)
		}
		if cov, _ := m.Coverage(ctx, "o"); len(cov) != 0 {
			t.Errorf("coverage claimed after a failed merge: %v", cov)
		}
		return r, err
	}
	t.Run("during the read", func(t *testing.T) {
		if _, err := run(t, paths, 1); !errors.Is(err, boom) {
			t.Errorf("err %v, want the merge's", err)
		}
	})
	t.Run("at finish", func(t *testing.T) {
		if _, err := run(t, paths, 1_000_000); !errors.Is(err, boom) {
			t.Errorf("err %v, want the merge's", err)
		}
	})
	t.Run("after a damaged input", func(t *testing.T) {
		bad := filepath.Join(t.TempDir(), "z-bad.jsonl.gz")
		truncatedGzip(t, bad, []string{assumeRec("bad-0", "ASIAEXAMPLEBAD000000", "bad", 40), assumeRec("bad-1", "ASIAEXAMPLEBAD000001", "bad", 41)})
		_, err := run(t, append(append([]string(nil), paths...), bad), 1_000_000)
		var dmg *DamagedInputError
		if !errors.Is(err, boom) || !errors.As(err, &dmg) {
			t.Errorf("err %v, want the damaged input's and the merge's", err)
		}
	})
}
