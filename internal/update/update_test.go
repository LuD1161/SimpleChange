package update

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// recorded is what the test server saw of one request.
type recorded struct {
	method, path, rawQuery, ua string
	header                     http.Header
	body                       []byte
}

// server answers /v1/latest with body after delay and records every request.
func server(t *testing.T, body string, delay time.Duration) (*httptest.Server, func() []recorded) {
	t.Helper()
	var mu sync.Mutex
	var got []recorded
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		mu.Lock()
		got = append(got, recorded{r.Method, r.URL.Path, r.URL.RawQuery, r.UserAgent(), r.Header.Clone(), b})
		mu.Unlock()
		if delay > 0 {
			select {
			case <-time.After(delay):
			case <-r.Context().Done():
				return
			}
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, body)
	}))
	t.Cleanup(srv.Close)
	return srv, func() []recorded {
		mu.Lock()
		defer mu.Unlock()
		return append([]recorded(nil), got...)
	}
}

func noEnv(string) string { return "" }

func opts(t *testing.T, endpoint string, log *bytes.Buffer) Options {
	t.Helper()
	return Options{
		Endpoint: endpoint, Version: "1.2.3", GOOS: "linux", GOARCH: "amd64",
		Getenv: noEnv, CacheDir: filepath.Join(t.TempDir(), "simple-change"),
		Now:    func() time.Time { return time.Date(2026, 11, 24, 12, 0, 0, 0, time.UTC) },
		Stderr: log,
	}
}

const newer = `{"latest":"1.3.0","min_supported":"1.0.0","url":"https://example.com/releases/1.3.0"}`

// The request is GET /v1/latest with the exact User-Agent, no query, no body, no cookie and no other
// identifying header; the notice and the first-run line go to the logger.
func TestRequestShapeAndNotice(t *testing.T) {
	srv, got := server(t, newer, 0)
	var log bytes.Buffer
	o := opts(t, srv.URL+"/", &log)
	Run(context.Background(), o).Finish()
	reqs := got()
	if len(reqs) != 1 {
		t.Fatalf("want 1 request, got %d", len(reqs))
	}
	r := reqs[0]
	if r.method != http.MethodGet || r.path != "/v1/latest" || r.rawQuery != "" || len(r.body) != 0 {
		t.Fatalf("request: %+v", r)
	}
	if r.ua != "simple-change/1.2.3 (linux/amd64)" {
		t.Fatalf("User-Agent %q", r.ua)
	}
	for k := range r.header {
		switch k {
		case "User-Agent", "Accept-Encoding": // Go's transport adds Accept-Encoding: gzip
		default:
			t.Errorf("unexpected header %s: %v", k, r.header[k])
		}
	}
	out := log.String()
	want := FirstRunNotice + "\nsimple-change: update available: 1.3.0 (you have 1.2.3): https://example.com/releases/1.3.0\n"
	if out != want {
		t.Errorf("stderr = %q, want %q", out, want)
	}
}

func TestUserAgent(t *testing.T) {
	if ua := UserAgent("0.0.0-20261101000000-abcdef123456", "darwin", "arm64"); ua != "simple-change/0.0.0-20261101000000-abcdef123456 (darwin/arm64)" {
		t.Fatal(ua)
	}
}

// An empty endpoint means no request at all, and nothing logged.
func TestEmptyEndpointSendsNothing(t *testing.T) {
	var log bytes.Buffer
	o := opts(t, "", &log)
	var calls atomic.Int32
	o.Client = &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
		calls.Add(1)
		return nil, io.EOF
	})}
	p := Run(context.Background(), o)
	if p != nil {
		t.Fatal("a check started without an endpoint")
	}
	p.Finish() // safe on nil
	if calls.Load() != 0 || log.Len() != 0 {
		t.Fatalf("calls=%d log=%q", calls.Load(), log.String())
	}
	if _, err := os.Stat(o.CacheDir); !os.IsNotExist(err) {
		t.Fatal("cache dir touched")
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// Each environment switch turns the check off before anything is sent.
func TestEnvSkipRules(t *testing.T) {
	for _, c := range []struct {
		env  map[string]string
		skip bool
	}{
		{nil, false},
		{map[string]string{"CI": "true"}, true},
		{map[string]string{"CI": "1"}, true},
		{map[string]string{"CI": "woodpecker"}, true},
		{map[string]string{"CI": ""}, false},
		{map[string]string{"CI": "false"}, false},
		{map[string]string{"SIMPLE_CHANGE_NO_UPDATE_CHECK": "1"}, true},
		{map[string]string{"SIMPLE_CHANGE_NO_UPDATE_CHECK": "0"}, false},
		{map[string]string{"DO_NOT_TRACK": "1"}, true},
		{map[string]string{"DO_NOT_TRACK": "true"}, true},
	} {
		srv, got := server(t, newer, 0)
		var log bytes.Buffer
		o := opts(t, srv.URL, &log)
		o.Getenv = func(k string) string { return c.env[k] }
		if DisabledByEnv(o.Getenv) != c.skip {
			t.Errorf("%v: DisabledByEnv = %v", c.env, !c.skip)
		}
		Run(context.Background(), o).Finish()
		if n := len(got()); (n == 0) != c.skip {
			t.Errorf("%v: %d requests", c.env, n)
		}
		if c.skip && log.Len() != 0 {
			t.Errorf("%v: logged %q", c.env, log.String())
		}
	}
}

// A slow endpoint never holds the caller past the timeout, and prints nothing.
func TestTimeout(t *testing.T) {
	srv, _ := server(t, newer, 5*time.Second)
	var log bytes.Buffer
	o := opts(t, srv.URL, &log)
	o.Timeout = 100 * time.Millisecond
	start := time.Now()
	p := Run(context.Background(), o)
	if d := time.Since(start); d > 50*time.Millisecond {
		t.Fatalf("Run blocked for %v", d)
	}
	p.Finish()
	if d := time.Since(start); d > time.Second {
		t.Fatalf("Finish held the caller for %v", d)
	}
	if strings.Contains(log.String(), "update available") {
		t.Fatal("notice after a timeout")
	}
}

// Finish called after the timeout has passed returns at once.
func TestFinishAfterDeadlineDoesNotWait(t *testing.T) {
	srv, _ := server(t, newer, 5*time.Second)
	var log bytes.Buffer
	o := opts(t, srv.URL, &log)
	o.Timeout = 50 * time.Millisecond
	p := Run(context.Background(), o)
	time.Sleep(100 * time.Millisecond)
	start := time.Now()
	p.Finish()
	if d := time.Since(start); d > 20*time.Millisecond {
		t.Fatalf("Finish waited %v after the deadline", d)
	}
}

// Server errors, bad JSON and unsafe URLs are ignored silently.
func TestErrorsAreSilent(t *testing.T) {
	for _, body := range []string{
		"not json",
		`{"latest":"1.3.0","url":"http://example.com/plain-http"}`,
		`{"latest":"1.3.0","url":"https://example.com/\u001b[31mred"}`,
		`{"latest":"garbage","url":"https://example.com/"}`,
	} {
		srv, _ := server(t, body, 0)
		var log bytes.Buffer
		o := opts(t, srv.URL, &log)
		Run(context.Background(), o).Finish()
		if strings.Contains(log.String(), "WARN") {
			t.Errorf("%s: %s", body, log.String())
		}
	}
	// Unreachable endpoint.
	var log bytes.Buffer
	o := opts(t, "http://127.0.0.1:1", &log)
	Run(context.Background(), o).Finish()
	if strings.Contains(log.String(), "WARN") {
		t.Error(log.String())
	}
}

// The notice is printed at most once per 24 hours, but the request goes out on every run.
func TestNoticeOncePerDay(t *testing.T) {
	srv, got := server(t, newer, 0)
	var log bytes.Buffer
	o := opts(t, srv.URL, &log)
	now := time.Date(2026, 11, 24, 12, 0, 0, 0, time.UTC)
	o.Now = func() time.Time { return now }
	count := func() int { return strings.Count(log.String(), "update available") }

	Run(context.Background(), o).Finish()
	now = now.Add(23 * time.Hour)
	Run(context.Background(), o).Finish()
	if count() != 1 {
		t.Fatalf("want 1 notice within 24h, got %d", count())
	}
	now = now.Add(time.Hour)
	Run(context.Background(), o).Finish()
	if count() != 2 {
		t.Fatalf("want a second notice after 24h, got %d", count())
	}
	if n := len(got()); n != 3 {
		t.Fatalf("every run checks: %d requests", n)
	}
	if strings.Count(log.String(), FirstRunNotice) != 1 {
		t.Fatalf("first-run line not exactly once: %s", log.String())
	}
}

// With warnings hidden (--log-level error) nothing is printed and no notice time is recorded.
func TestMinSupportedNotice(t *testing.T) {
	srv, _ := server(t, `{"latest":"2.0.0","min_supported":"1.5.0","url":"https://example.com/r"}`, 0)
	var log bytes.Buffer
	o := opts(t, srv.URL, &log)
	Run(context.Background(), o).Finish()
	want := "update available: 2.0.0 (you have 1.2.3, which is no longer supported; the oldest supported version is 1.5.0): https://example.com/r"
	if !strings.Contains(log.String(), want) {
		t.Fatalf("got %s", log.String())
	}
}

func TestNoticeText(t *testing.T) {
	r := Response{Latest: "1.3.0", MinSupported: "1.0.0", URL: "https://example.com/r"}
	for _, c := range []struct{ current, want string }{
		{"1.3.0", ""},
		{"1.4.0", ""},
		{"1.2.9", "update available: 1.3.0 (you have 1.2.9): https://example.com/r"},
		{"0.0.0-20261101000000-abcdef123456", "update available: 1.3.0 (you have 0.0.0-20261101000000-abcdef123456, which is no longer supported; the oldest supported version is 1.0.0): https://example.com/r"},
		{"1.2.4-0.20261101000000-abcdef123456", "update available: 1.3.0 (you have 1.2.4-0.20261101000000-abcdef123456): https://example.com/r"},
		{"1.3.1-0.20261101000000-abcdef123456", ""},
		{"dev", ""},
	} {
		if got := Notice(c.current, r); got != c.want {
			t.Errorf("%s: got %q, want %q", c.current, got, c.want)
		}
	}
}

func TestCompare(t *testing.T) {
	for _, c := range []struct {
		a, b string
		want int
	}{
		{"1.2.3", "1.2.3", 0},
		{"v1.2.3", "1.2.3", 0},
		{"1.2.3+dirty", "1.2.3", 0},
		{"1.2.3", "1.2.4", -1},
		{"1.10.0", "1.9.0", 1},
		{"2.0.0", "1.99.99", 1},
		{"1.0.0-rc.1", "1.0.0", -1},
		{"1.0.0-alpha", "1.0.0-alpha.1", -1},
		{"1.0.0-alpha.1", "1.0.0-alpha.beta", -1},
		{"1.0.0-beta.2", "1.0.0-beta.11", -1},
		{"1.0.0-rc.1", "1.0.0-beta.11", 1},
		// Pseudo-versions: before any release, or between the tag they follow and the next patch.
		{"0.0.0-20261101000000-abcdef123456", "0.0.1", -1},
		{"0.0.0-20261101000000-abcdef123456", "0.0.0", -1},
		{"1.2.4-0.20261101000000-abcdef123456", "1.2.3", 1},
		{"1.2.4-0.20261101000000-abcdef123456", "1.2.4", -1},
		{"1.2.4-0.20261101000000-abcdef123456", "1.2.4-0.20261102000000-0123456789ab", -1},
		{"1.2.4-0.20261101000000-abcdef123456+dirty", "1.2.4", -1},
		// Non-versions sort first.
		{"dev", "0.0.1", -1},
		{"1.2", "1.2.0", -1},
		{"01.2.3", "1.2.3", -1},
		{"dev", "junk", 0},
	} {
		if got := Compare(c.a, c.b); got != c.want {
			t.Errorf("Compare(%q, %q) = %d, want %d", c.a, c.b, got, c.want)
		}
		if got := Compare(c.b, c.a); got != -c.want {
			t.Errorf("Compare(%q, %q) = %d, want %d", c.b, c.a, got, -c.want)
		}
	}
}

// The check writes nothing to stdout.
func TestNothingOnStdout(t *testing.T) {
	srv, _ := server(t, newer, 0)
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	orig := os.Stdout
	os.Stdout = w
	var log bytes.Buffer
	Run(context.Background(), opts(t, srv.URL, &log)).Finish()
	os.Stdout = orig
	_ = w.Close()
	b, _ := io.ReadAll(r)
	if len(b) != 0 {
		t.Fatalf("stdout: %q", b)
	}
	if !strings.Contains(log.String(), "update available") {
		t.Fatal("the check did not run")
	}
}

func TestDefaultCacheDir(t *testing.T) {
	t.Setenv("XDG_CACHE_HOME", "/cache-test")
	t.Setenv("HOME", "/home-test")
	if d := DefaultCacheDir(); !strings.HasSuffix(d, "simple-change") {
		t.Fatal(d)
	}
}
