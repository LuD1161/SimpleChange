package update

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestParseRejectsMalformed(t *testing.T) {
	t.Parallel()
	for _, s := range []string{
		"", "dev", "1.2", "1.2.3.4", "01.2.3", "1.02.3", "1.2.x", "1..3", "1.2.3-", "1.2.3-a..b", "1.2.3-a_b",
		"1.2.3-é", "99999999999999999999.0.0",
	} {
		if _, ok := parse(s); ok {
			t.Errorf("parse(%q) accepted a malformed version", s)
		}
	}
	for s, want := range map[string]semver{
		"v1.2.3":            {num: [3]uint64{1, 2, 3}},
		"0.0.0":             {num: [3]uint64{0, 0, 0}},
		"1.2.3+build.7":     {num: [3]uint64{1, 2, 3}},
		"1.2.3-rc.1+meta":   {num: [3]uint64{1, 2, 3}, pre: []string{"rc", "1"}},
		"10.20.30-alpha-x":  {num: [3]uint64{10, 20, 30}, pre: []string{"alpha-x"}},
		"1.0.0-0A.is.legal": {num: [3]uint64{1, 0, 0}, pre: []string{"0A", "is", "legal"}},
	} {
		got, ok := parse(s)
		if !ok || got.num != want.num || strings.Join(got.pre, ".") != strings.Join(want.pre, ".") {
			t.Errorf("parse(%q) = %+v %v, want %+v", s, got, ok, want)
		}
	}
}

// Precedence follows semver.org section 11, including the example chain from the spec.
func TestComparePrereleasePrecedence(t *testing.T) {
	t.Parallel()
	chain := []string{"1.0.0-alpha", "1.0.0-alpha.1", "1.0.0-alpha.beta", "1.0.0-beta", "1.0.0-beta.2", "1.0.0-beta.11", "1.0.0-rc.1", "1.0.0"}
	for i := range chain {
		for j := range chain {
			want := 0
			if i < j {
				want = -1
			} else if i > j {
				want = 1
			}
			if got := Compare(chain[i], chain[j]); got != want {
				t.Errorf("Compare(%s, %s) = %d, want %d", chain[i], chain[j], got, want)
			}
		}
	}
	for _, c := range []struct {
		a, b string
		want int
	}{
		{"junk", "1.0.0", -1}, {"1.0.0", "junk", 1}, {"junk", "other", 0},
		{"1.0.0-2", "1.0.0-10", -1}, {"1.0.0-10", "1.0.0-9", 1}, {"1.0.0-5", "1.0.0-5", 0},
		{"1.0.0-a.b", "1.0.0-a.b", 0}, {"2.0.0", "1.9.9", 1}, {"1.0.0+x", "1.0.0+y", 0},
	} {
		if got := Compare(c.a, c.b); got != c.want {
			t.Errorf("Compare(%s, %s) = %d, want %d", c.a, c.b, got, c.want)
		}
	}
}

func TestDisabledByEnvDefaultsToProcessEnv(t *testing.T) {
	t.Setenv("CI", "")
	t.Setenv("SIMPLE_CHANGE_NO_UPDATE_CHECK", "")
	t.Setenv("DO_NOT_TRACK", "")
	if DisabledByEnv(nil) {
		t.Fatal("empty environment should not disable the check")
	}
	t.Setenv("CI", "true")
	if !DisabledByEnv(nil) {
		t.Fatal("CI=true in the process environment should disable the check")
	}
}

func TestDefaultCacheDirWithoutHome(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("the cache directory rules differ by OS")
	}
	t.Setenv("XDG_CACHE_HOME", "")
	t.Setenv("HOME", "")
	if d := DefaultCacheDir(); d != "" {
		t.Fatalf("no user cache directory should give \"\", got %q", d)
	}
}

// Run fills in the defaults: no context, clock, client or timeout given. It sends the request and, with no logger,
// prints nothing.
func TestRunFillsDefaults(t *testing.T) {
	t.Parallel()
	srv, got := server(t, newer, 0)
	//nolint:staticcheck // a nil context is part of Run's contract
	p := Run(nil, Options{Endpoint: srv.URL, Version: "1.2.3", Getenv: noEnv})
	if p == nil {
		t.Fatal("Run returned nil with an endpoint set")
	}
	if p.o.Timeout != Timeout || p.o.Now == nil || p.o.Client == nil {
		t.Fatalf("defaults not filled: %+v", p.o)
	}
	p.Finish()
	if len(got()) != 1 {
		t.Fatalf("%d requests, want 1", len(got()))
	}
	if p.resp == nil || p.resp.Latest != "1.3.0" {
		t.Fatalf("response %+v", p.resp)
	}
	// The default client does not follow redirects.
	redir := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, srv.URL+"/v1/latest", http.StatusFound)
	}))
	t.Cleanup(redir.Close)
	p = Run(context.Background(), Options{Endpoint: redir.URL, Version: "1.2.3", Getenv: noEnv})
	p.Finish()
	if p.resp != nil || len(got()) != 1 {
		t.Fatalf("a redirect should not be followed: resp %+v, %d requests", p.resp, len(got()))
	}
}

func TestFetchErrors(t *testing.T) {
	t.Parallel()
	notFound := httptest.NewServer(http.NotFoundHandler())
	t.Cleanup(notFound.Close)
	o := Options{Endpoint: notFound.URL, Client: http.DefaultClient}
	if _, err := fetch(context.Background(), o); err == nil || !strings.Contains(err.Error(), "status 404") {
		t.Fatalf("404 should be an error naming the status, got %v", err)
	}
	o.Endpoint = "http://bad host\x7f"
	if _, err := fetch(context.Background(), o); err == nil {
		t.Fatal("an endpoint that is not a URL should fail")
	}
}

func TestSafeURLLimits(t *testing.T) {
	t.Parallel()
	for s, want := range map[string]bool{
		"":                        false,
		"https://example.com/r":   true,
		"https://":                false,
		"https://example.com/a b": false,
		"https://example.com/" + strings.Repeat("a", 181): false, // 201 bytes
		"https://example.com/" + strings.Repeat("a", 180): true,  // 200 bytes
		"ftp://example.com/r":                             false,
		"https://example.com/%zz":                         false,
	} {
		if got := safeURL(s); got != want {
			t.Errorf("safeURL(%q) = %v, want %v", s, got, want)
		}
	}
}

func TestDueAndRecordWithoutCache(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 11, 24, 12, 0, 0, 0, time.UTC)
	o := Options{Now: func() time.Time { return now }}
	if !due(o) {
		t.Fatal("without a cache directory a notice is always due")
	}
	record(o) // no cache directory: nothing to write, and no panic

	o.CacheDir = t.TempDir()
	if err := os.WriteFile(filepath.Join(o.CacheDir, cacheFile), []byte("not a time\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if !due(o) {
		t.Fatal("an unreadable last-notice time should count as due")
	}
	record(o)
	b, err := os.ReadFile(filepath.Join(o.CacheDir, cacheFile))
	if err != nil || strings.TrimSpace(string(b)) != "2026-11-24T12:00:00Z" {
		t.Fatalf("recorded %q, %v", b, err)
	}
	if due(o) {
		t.Fatal("a notice just recorded is not due")
	}
}

// firstRun needs a logger and a cache directory, and stays quiet once the last-notice file exists.
func TestFirstRunConditions(t *testing.T) {
	t.Parallel()
	var log bytes.Buffer
	lg := &log
	firstRun(Options{Stderr: lg}) // no cache directory
	firstRun(Options{CacheDir: t.TempDir()})
	if log.Len() != 0 {
		t.Fatalf("first-run line without a cache directory: %q", log.String())
	}
	dir := filepath.Join(t.TempDir(), "nested", "simple-change")
	firstRun(Options{Stderr: lg, CacheDir: dir})
	firstRun(Options{Stderr: lg, CacheDir: dir})
	if strings.Count(log.String(), FirstRunNotice) != 1 {
		t.Fatalf("first-run line should show once, log %q", log.String())
	}
	if _, err := os.Stat(filepath.Join(dir, cacheFile)); err != nil {
		t.Fatalf("last-notice file not created: %v", err)
	}
}
