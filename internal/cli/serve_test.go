package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/LuD1161/SimpleChange/internal/server"
	"github.com/LuD1161/SimpleChange/internal/telemetry"
)

type syncBuffer struct {
	mu chan struct{}
	b  bytes.Buffer
}

func newSyncBuffer() *syncBuffer { return &syncBuffer{mu: make(chan struct{}, 1)} }

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu <- struct{}{}
	defer func() { <-s.mu }()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu <- struct{}{}
	defer func() { <-s.mu }()
	return s.b.String()
}

func TestServe(t *testing.T) {
	dir := t.TempDir()
	state := filepath.Join(dir, "timeline.jsonl")
	tel := filepath.Join(dir, "telemetry.jsonl")
	args := append([]string{"timeline", "ingest", "--state", state, "--telemetry", tel, "--org", "org-a"}, fixtureInputs(t)...)
	if r := sc(t, args...); r.code != 0 {
		t.Fatalf("ingest: %d %s", r.code, r.stderr)
	}
	// The first ingest of an org records when it connected; a second does not.
	if r := sc(t, "timeline", "ingest", "--state", state, "--telemetry", tel, "--org", "org-a", "--in", fixtureInputs(t)[1]); r.code != 0 {
		t.Fatal(r.stderr)
	}
	ob, err := os.ReadFile(filepath.Join(dir, OnboardingFile))
	if err != nil || strings.Count(string(ob), `"event":"connected"`) != 1 {
		t.Fatalf("onboarding log: %v\n%s", err, ob)
	}

	ready := make(chan string, 1)
	serveReady = func(addr string) { ready <- addr }
	defer func() { serveReady = func(string) {} }()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	stderr := newSyncBuffer()
	code := make(chan int, 1)
	go func() {
		code <- run(ctx, []string{"serve", "--addr", "127.0.0.1:0", "--state", state, "--telemetry", tel, "--org", "org-a", "--reload", "10ms"},
			io.Discard, stderr, fixedNow)
	}()
	var addr string
	select {
	case addr = <-ready:
	case c := <-code:
		t.Fatalf("serve exited %d: %s", c, stderr.String())
	case <-time.After(10 * time.Second):
		t.Fatal("serve did not start")
	}
	resp, err := http.Get("http://" + addr + "/sec/change/unexplained")
	if err != nil {
		t.Fatal(err)
	}
	var page server.UnexplainedResponse
	err = json.NewDecoder(resp.Body).Decode(&page)
	_ = resp.Body.Close()
	if err != nil || resp.StatusCode != http.StatusOK || page.Org != "org-a" || page.Matched == 0 {
		t.Fatalf("GET: %d %v %+v", resp.StatusCode, err, page)
	}
	if resp, err := http.Get("http://" + addr + "/classic/unexplained"); err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("page: %v", err)
	} else {
		_ = resp.Body.Close()
	}
	// An open connection that never sends a request must not hold up or fail
	// the stop (Shutdown treats it as busy for five seconds).
	idle, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = idle.Close() }()
	shutdownGrace = 100 * time.Millisecond
	defer func() { shutdownGrace = 2 * time.Second }()
	cancel()
	select {
	case c := <-code:
		if c != 0 {
			t.Fatalf("serve exited %d: %s", c, stderr.String())
		}
	case <-time.After(10 * time.Second):
		t.Fatal("serve did not stop")
	}
	if !strings.Contains(stderr.String(), "serving http://") {
		t.Errorf("stderr %q", stderr.String())
	}

	// Telemetry: the serve line has the routes and the org's % unexplained.
	b, _ := os.ReadFile(tel)
	lines := strings.Split(strings.TrimSpace(string(b)), "\n")
	var s telemetry.Summary
	if err := json.Unmarshal([]byte(lines[len(lines)-1]), &s); err != nil {
		t.Fatal(err)
	}
	if s.Run.Command != "serve" || s.Serve == nil || s.Serve.Routes["api_unexplained"].Requests != 1 ||
		s.Serve.Routes["page_unexplained"].Requests != 1 || s.Serve.Orgs["org-a"].UnexplainedShare == nil {
		t.Errorf("serve summary %+v", s.Serve)
	}
	ob, _ = os.ReadFile(filepath.Join(dir, OnboardingFile))
	if !strings.Contains(string(ob), `"event":"first_unexplained_shown"`) || !strings.Contains(string(ob), `"time_to_first_insight_ms"`) {
		t.Errorf("onboarding log lacks first shown:\n%s", ob)
	}
}

func TestServeUsage(t *testing.T) {
	dir := t.TempDir()
	state := filepath.Join(dir, "timeline.jsonl")
	defer func() { getenv = os.Getenv }()
	getenv = func(string) string { return "" }
	for _, c := range []struct {
		args []string
		want string
	}{
		{[]string{"--addr", "0.0.0.0:0"}, "not a loopback address"},
		{[]string{"--addr", "nohostport"}, "not a loopback address"},
		{[]string{"--min-confidence", "none"}, "--min-confidence"},
		{[]string{"--backfill-days", "0"}, "must be positive"},
		{[]string{"--reload", "0s"}, "must be positive"},
	} {
		r := sc(t, append([]string{"serve", "--state", state, "--telemetry", "off"}, c.args...)...)
		if r.code != 2 || !strings.Contains(r.stderr, c.want) {
			t.Errorf("%v: %d %q", c.args, r.code, r.stderr)
		}
	}
	getenv = func(string) string { return "org-a=short" }
	if r := sc(t, "serve", "--state", state, "--telemetry", "off"); r.code != 2 || strings.Contains(r.stderr, "short") {
		t.Errorf("bad tokens: %d %q", r.code, r.stderr)
	}
	// With tokens, a non-loopback address is allowed; a bad one still fails to listen.
	getenv = func(string) string { return "org-a=test-token-org-a-0000" }
	if r := sc(t, "serve", "--state", state, "--telemetry", "off", "--addr", "203.0.113.1:bad"); r.code != 1 {
		t.Errorf("bad addr: %d %q", r.code, r.stderr)
	}
	getenv = func(string) string { return "" }
	if err := os.WriteFile(state, []byte("{\"schema\":\"other\"}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if r := sc(t, "serve", "--db", "jsonl", "--state", state, "--telemetry", filepath.Join(dir, "tel.jsonl")); r.code != 1 || !strings.Contains(r.stderr, "schema") {
		t.Errorf("damaged state: %d %q", r.code, r.stderr)
	}
	if r := sc(t, "serve", "--state", state, "--telemetry", filepath.Join(dir, "tel.jsonl"), "--org", "x", "extra"); r.code != 2 {
		t.Errorf("extra argument: %d", r.code)
	}
	// An onboarding log that cannot be read fails serve, and only warns ingest.
	if err := os.Mkdir(filepath.Join(dir, OnboardingFile), 0o755); err != nil {
		t.Fatal(err)
	}
	if r := sc(t, "serve", "--state", state, "--telemetry", filepath.Join(dir, "tel.jsonl")); r.code != 1 {
		t.Errorf("unreadable onboarding log: %d %q", r.code, r.stderr)
	}
	if !loopback("localhost:1") || !loopback("[::1]:1") || loopback("example.com:1") {
		t.Error("loopback")
	}
	if describeAuth(&server.Tokens{}, "x") == "x" {
		t.Error("describeAuth")
	}
}

func TestIngestOnboardingWarns(t *testing.T) {
	dir := t.TempDir()
	state := filepath.Join(dir, "timeline.jsonl")
	if err := os.Mkdir(filepath.Join(dir, OnboardingFile), 0o755); err != nil {
		t.Fatal(err)
	}
	r := sc(t, "timeline", "ingest", "--state", state, "--telemetry", filepath.Join(dir, "t.jsonl"), "--in", fixtureInputs(t)[1])
	if r.code != 0 || !strings.Contains(r.stderr, "onboarding log not written") {
		t.Errorf("ingest: %d %q", r.code, r.stderr)
	}
}

// The Unexplained changes API's "not in code" view with a real Terraform
// state: without a config every resource is unknown, so the view is empty;
// with one, changes in covered accounts are split into in code and not.
func TestServeNotInCode(t *testing.T) {
	dir := t.TempDir()
	state := filepath.Join(dir, "timeline.jsonl")
	args := append([]string{"timeline", "ingest", "--state", state, "--telemetry", "off", "--org", "org-a"}, fixtureInputs(t)...)
	args = append(args, "--in", "testdata/console_managed_bucket.json")
	if r := sc(t, args...); r.code != 0 {
		t.Fatalf("ingest: %d %s", r.code, r.stderr)
	}
	matched := func(extra ...string) map[string]int {
		ready := make(chan string, 1)
		serveReady = func(addr string) { ready <- addr }
		defer func() { serveReady = func(string) {} }()
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		stderr := newSyncBuffer()
		code := make(chan int, 1)
		go func() {
			code <- run(ctx, append([]string{"serve", "--addr", "127.0.0.1:0", "--state", state, "--telemetry", "off", "--org", "org-a"}, extra...),
				io.Discard, stderr, fixedNow)
		}()
		var addr string
		select {
		case addr = <-ready:
		case c := <-code:
			t.Fatalf("serve exited %d: %s", c, stderr.String())
		case <-time.After(10 * time.Second):
			t.Fatal("serve did not start")
		}
		out := map[string]int{}
		for _, v := range []string{"", "yes", "no", "unknown"} {
			resp, err := http.Get("http://" + addr + "/sec/change/unexplained?managed_in_code=" + v)
			if err != nil {
				t.Fatal(err)
			}
			var page server.UnexplainedResponse
			err = json.NewDecoder(resp.Body).Decode(&page)
			_ = resp.Body.Close()
			if err != nil || resp.StatusCode != http.StatusOK {
				t.Fatalf("GET %s: %d %v", v, resp.StatusCode, err)
			}
			out[v] = page.Matched
		}
		cancel()
		<-code
		return out
	}
	without := matched()
	with := matched("--config", writeConfig(t, dir, seState))
	t.Logf("without config %v, with config %v", without, with)
	if without["no"] != 0 || without["yes"] != 0 || without[""] == 0 || without["unknown"] != without[""] {
		t.Errorf("without config: %v", without)
	}
	if with["no"] == 0 || with["yes"] == 0 || with[""] != without[""] || with["yes"]+with["no"]+with["unknown"] != with[""] {
		t.Errorf("with config: %v", with)
	}
}
