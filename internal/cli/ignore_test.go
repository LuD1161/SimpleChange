package cli

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/LuD1161/SimpleChange/internal/ingest"
	"github.com/LuD1161/SimpleChange/internal/source"
)

// callRec is one successful management write by an assumed role. Records
// are synthetic.
func callRec(id, source, name string, at time.Time) string {
	return fmt.Sprintf(`{"eventVersion":"1.11","eventTime":%q,"eventSource":%q,"eventName":%q,"awsRegion":"us-east-1","eventID":%q,"eventType":"AwsApiCall","readOnly":false,"managementEvent":true,"recipientAccountId":"111111111111","sourceIPAddress":"198.51.100.10","userAgent":"aws-sdk-go-v2/1.30.0",`+
		`"userIdentity":{"type":"AssumedRole","principalId":"AROAEXAMPLEWORKER:w","arn":"arn:aws:sts::111111111111:assumed-role/worker/w","accountId":"111111111111","accessKeyId":"ASIAEXAMPLEWORKER01","sessionContext":{"sessionIssuer":{"type":"Role","principalId":"AROAEXAMPLEWORKER","arn":"arn:aws:iam::111111111111:role/worker","accountId":"111111111111","userName":"worker"},"attributes":{"creationDate":%q,"mfaAuthenticated":"false"}}},`+
		`"requestParameters":{"name":"example"}}`, at.Format(time.RFC3339), source, name, id, at.Add(-time.Minute).Format(time.RFC3339))
}

func noiseRecs() []string {
	at := time.Date(2026, 11, 1, 10, 0, 0, 0, time.UTC)
	return []string{
		callRec("e-1", "states.amazonaws.com", "SendTaskSuccess", at),
		callRec("e-2", "states.amazonaws.com", "SendTaskSuccess", at.Add(time.Second)),
		callRec("e-3", "states.amazonaws.com", "SendTaskSuccess", at.Add(2*time.Second)),
		callRec("e-4", "ecr.amazonaws.com", "UploadLayerPart", at.Add(3*time.Second)),
		callRec("e-5", "states.amazonaws.com", "StartExecution", at.Add(4*time.Second)),
		callRec("e-6", "ecr.amazonaws.com", "PutImage", at.Add(5*time.Second)),
	}
}

// exportCalls returns how many exported rows name each call.
func exportCalls(t *testing.T, state string) map[string]int {
	t.Helper()
	r := sc(t, "timeline", "export", "--state", state, "--telemetry", "off")
	if r.code != 0 {
		t.Fatalf("export: %s", r.stderr)
	}
	got := map[string]int{}
	for _, n := range []string{"SendTaskSuccess", "UploadLayerPart", "StartExecution", "PutImage"} {
		got[n] = strings.Count(r.stdout, `"`+n+`"`)
	}
	return got
}

// Ignored calls leave no row, are listed by name after the run's summary
// line and in telemetry, and the config file adds to the list or keeps a
// call on it.
func TestIgnoredCallsAndConfig(t *testing.T) {
	dir := t.TempDir()
	in := writeRecs(t, dir, "in.jsonl", noiseRecs()...)
	state := filepath.Join(dir, "a", "state.jsonl")
	tel := filepath.Join(dir, "tel.jsonl")
	r := sc(t, "timeline", "ingest", "--state", state, "--telemetry", tel, "--in", in)
	if r.code != 0 {
		t.Fatalf("ingest: %s", r.stderr)
	}
	if !strings.Contains(r.stderr, "4 ignored as noise") ||
		!strings.Contains(r.stderr, "ignored as noise, by call: states.amazonaws.com/SendTaskSuccess 3, ecr.amazonaws.com/UploadLayerPart 1 (") ||
		!strings.Contains(r.stderr, "to store who sent the 3 ignored here, add") {
		t.Errorf("summary:\n%s", r.stderr)
	}
	s := readSummaries(t, tel)
	last := s[len(s)-1]
	if last.Ingest["events_ignored"] != 4 || last.Ignored["states.amazonaws.com/SendTaskSuccess"] != 3 || last.Ignored["ecr.amazonaws.com/UploadLayerPart"] != 1 || len(last.Ignored) != 2 {
		t.Errorf("telemetry: %d %v", last.Ingest["events_ignored"], last.Ignored)
	}
	if got := exportCalls(t, state); got["SendTaskSuccess"] != 0 || got["UploadLayerPart"] != 0 || got["StartExecution"] == 0 || got["PutImage"] == 0 {
		t.Errorf("default export calls: %v", got)
	}

	// The config adds StartExecution and keeps UploadLayerPart.
	cfg := filepath.Join(dir, "config.json")
	if err := os.WriteFile(cfg, []byte(`{"ignored_calls":{"add":[{"event_source":"states.amazonaws.com","event_name":"StartExecution"}],"keep":[{"event_source":"ecr.amazonaws.com","event_name":"UploadLayerPart"},{"event_source":"ecr.amazonaws.com","event_name":"PutImage"}]}}`), 0o644); err != nil {
		t.Fatal(err)
	}
	state2 := filepath.Join(dir, "b", "state.jsonl")
	r = sc(t, "timeline", "ingest", "--state", state2, "--telemetry", filepath.Join(dir, "tel2.jsonl"), "--config", cfg, "--in", in)
	if r.code != 0 {
		t.Fatalf("ingest with config: %s", r.stderr)
	}
	if !strings.Contains(r.stderr, "by call: states.amazonaws.com/SendTaskSuccess 3, states.amazonaws.com/StartExecution 1 (") {
		t.Errorf("summary with config:\n%s", r.stderr)
	}
	if !strings.Contains(r.stderr, "ecr.amazonaws.com PutImage is not ignored by the rule set") {
		t.Errorf("no warning for keeping a call that is not ignored:\n%s", r.stderr)
	}
	if got := exportCalls(t, state2); got["SendTaskSuccess"] != 0 || got["UploadLayerPart"] == 0 || got["StartExecution"] != 0 || got["PutImage"] == 0 {
		t.Errorf("export calls with config: %v", got)
	}

	// A call with a detailed rule cannot be ignored, and a malformed entry
	// is refused before anything runs.
	for body, want := range map[string]string{
		`{"ignored_calls":{"add":[{"event_source":"iam.amazonaws.com","event_name":"CreateRole"}]}}`: "has a detailed rule",
		`{"ignored_calls":{"add":[{"event_source":"iam","event_name":"CreateRole"}]}}`:               "event_source",
	} {
		if err := os.WriteFile(cfg, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
		r = sc(t, "timeline", "ingest", "--state", filepath.Join(dir, "c", "state.jsonl"), "--telemetry", "off", "--config", cfg, "--in", in)
		if r.code != 1 || !strings.Contains(r.stderr, want) {
			t.Errorf("%s: %d %s", body, r.code, r.stderr)
		}
	}
}

// cancelAtEOF reads b, then cancels the run's context as the read hits the
// end: a pipe whose writer the same Ctrl-C ended.
type cancelAtEOF struct {
	r      io.Reader
	cancel context.CancelFunc
}

func (c *cancelAtEOF) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	if err == io.EOF {
		c.cancel()
	}
	return n, err
}

// cancelAfter delivers the first n bytes, then cancels the context, and
// would go on delivering the rest: a stop while the writer is still
// writing.
type cancelAfter struct {
	r         io.Reader
	n         int
	cancel    context.CancelFunc
	cancelled bool
}

func (c *cancelAfter) Read(p []byte) (int, error) {
	if c.n <= 0 && !c.cancelled {
		c.cancel()
		c.cancelled = true
		return 0, nil
	}
	if len(p) > c.n && c.n > 0 {
		p = p[:c.n]
	}
	n, err := c.r.Read(p)
	c.n -= n
	return n, err
}

func ingestStdinCtx(t *testing.T, r io.Reader, ctx context.Context, args ...string) result {
	t.Helper()
	old := stdin
	stdin = r
	defer func() { stdin = old }()
	var out, errb bytes.Buffer
	code := run(ctx, append([]string{"timeline", "ingest", "--telemetry", "off", "--in", "-"}, args...), &out, &errb, fixedNow)
	return result{code, out.String(), errb.String()}
}

// Ctrl-C that ends a pipe's writer: stdin reaches its end, the run is
// finished and saved, and the command says so and exits 130, with or
// without checkpoints and on either store. A stop in the middle of the
// read says what was kept.
func TestInterruptMessages(t *testing.T) {
	recs := noiseRecs()
	body := []byte(strings.Join(recs, "\n") + "\n")
	for _, tc := range []struct {
		name       string
		args, read []string
	}{
		{"default store", nil, nil},
		{"default store, checkpoints", []string{"--checkpoint", "1h"}, nil},
		{"jsonl", []string{"--db", "jsonl"}, []string{"--db", "jsonl"}},
		{"jsonl, checkpoints", []string{"--db", "jsonl", "--checkpoint", "1h"}, []string{"--db", "jsonl"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			state := filepath.Join(t.TempDir(), "state.jsonl")
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			args := append([]string{"--state", state}, tc.args...)
			r := ingestStdinCtx(t, &cancelAtEOF{r: bytes.NewReader(body), cancel: cancel}, ctx, args...)
			if r.code != 130 {
				t.Fatalf("exit %d, want 130: %s", r.code, r.stderr)
			}
			if strings.Contains(r.stderr, "context canceled") || !strings.Contains(r.stderr, "interrupted after every input was read to its end: all of it is saved in ") {
				t.Errorf("message:\n%s", r.stderr)
			}
			got := sc(t, append([]string{"timeline", "export", "--state", state, "--telemetry", "off"}, tc.read...)...)
			if got.code != 0 || !strings.Contains(got.stdout, `"StartExecution"`) || !strings.Contains(got.stdout, `"PutImage"`) {
				t.Errorf("rows not saved: %d %s %s", got.code, got.stdout, got.stderr)
			}
		})
	}

	// The stop comes while stdin is still being read, with one record per
	// batch and no checkpoints: the read stops at the next read call, the
	// batches written are kept and say so, and nothing fails on the
	// cancelled context.
	t.Run("stopped while reading stdin", func(t *testing.T) {
		state := filepath.Join(t.TempDir(), "state.jsonl")
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		r := ingestStdinCtx(t, &cancelAfter{r: bytes.NewReader(body), n: len(recs[0]) + len(recs[1]) + 2, cancel: cancel}, ctx, "--state", state, "--batch-size", "1")
		if r.code != 130 || strings.Contains(r.stderr, "context canceled") || !strings.Contains(r.stderr, "interrupted while reading: the batches written before the stop are kept in ") {
			t.Fatalf("exit %d: %s", r.code, r.stderr)
		}
		got := sc(t, "timeline", "export", "--state", state, "--telemetry", "off")
		if strings.Contains(got.stdout, `"PutImage"`) {
			t.Errorf("records after the stop were stored: %s", got.stdout)
		}
	})
}

// failingSource fails its read with err, as a file read whose store call
// saw the cancelled context does.
type failingSource struct{ err error }

func (f failingSource) Name() string { return "file" }
func (f failingSource) Read(context.Context, source.Consumer) error {
	return f.err
}

// A stop that cuts a file input off is reported as an interruption that
// says what was kept, not as the store call's "context canceled".
func TestInterruptMidInput(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	e := &env{ctx: ctx}
	saved := false
	save := func() error { saved = true; return nil }
	for in, want := range map[error]string{
		fmt.Errorf("sqlitestore: replace: %w", context.Canceled): "interrupted while reading: the batches written before the stop are kept in d.db",
		io.ErrUnexpectedEOF: "(while stopping: unexpected EOF)",
	} {
		err := ingestAll(e, nil, failingSource{err: in}, nil, save)
		if !errors.Is(err, ingest.ErrInterrupted) {
			t.Fatalf("%v: %v is not an interruption", in, err)
		}
		msg := interruptedError(err, "d.db", true).Error()
		if !strings.Contains(msg, want) || strings.Contains(msg, "context canceled") {
			t.Errorf("%v: %s", in, msg)
		}
	}
	if saved {
		t.Error("a run cut off mid-input was saved")
	}
	// Without a stop, a read error is returned as it is.
	plain := errors.New("bad gzip")
	if err := ingestAll(&env{ctx: context.Background()}, nil, failingSource{err: plain}, nil, save); !errors.Is(err, plain) || errors.Is(err, ingest.ErrInterrupted) {
		t.Errorf("plain error: %v", err)
	}
}

func TestInterruptedErrorWording(t *testing.T) {
	if err := interruptedError(&interrupted{kind: interruptedAtCheckpoint}, "x.db", true); !strings.Contains(err.Error(), "saved in x.db") || !strings.Contains(err.Error(), "resume") {
		t.Errorf("checkpoint: %v", err)
	}
	if err := interruptedError(&interrupted{kind: interruptedMidInput}, "state.jsonl", false); !strings.Contains(err.Error(), "nothing was saved, state.jsonl is as it was") {
		t.Errorf("jsonl mid-read: %v", err)
	}
	if err := interruptedError(&interrupted{kind: interruptedMidInput, cause: io.ErrUnexpectedEOF}, "d", true); !strings.Contains(err.Error(), "while stopping: unexpected EOF") || !strings.Contains(err.Error(), "no coverage is claimed for this run's inputs") {
		t.Errorf("cause: %v", err)
	}
	if err := interruptedError(&interrupted{kind: interruptedMidInput, checkpoints: true}, "state.jsonl", false); !strings.Contains(err.Error(), "what the last checkpoint saved is kept in state.jsonl") {
		t.Errorf("jsonl mid-read after checkpoints: %v", err)
	}
	if err := interruptedError(&interrupted{kind: interruptedMidInput, checkpoints: true}, "d.db", true); !strings.Contains(err.Error(), "only up to the last checkpoint") {
		t.Errorf("database mid-read after checkpoints: %v", err)
	}
	if err := interruptedError(errors.New("other"), "d.db", true); !strings.Contains(err.Error(), "saved in d.db") {
		t.Errorf("plain interruption: %v", err)
	}
}
