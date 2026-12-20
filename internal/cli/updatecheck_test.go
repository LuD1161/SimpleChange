package cli

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/LuD1161/SimpleChange/internal/telemetry"
	updatecheck "github.com/LuD1161/SimpleChange/internal/update"
)

// updateServer answers /v1/latest with a version newer than any build and
// counts requests; the endpoint and cache dir are pointed at it and a temp
// folder for the test.
func updateServer(t *testing.T, env map[string]string) *atomic.Int32 {
	t.Helper()
	var n atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n.Add(1)
		_, _ = io.WriteString(w, `{"latest":"999.0.0","url":"https://example.com/releases"}`)
	}))
	t.Cleanup(srv.Close)
	cache := filepath.Join(t.TempDir(), "simple-change")
	oldE, oldC, oldG, oldV := updatecheck.Endpoint, updateCacheDir, updateGetenv, telemetry.Version
	updatecheck.Endpoint, telemetry.Version = srv.URL, "1.0.0"
	updateCacheDir = func() string { return cache }
	updateGetenv = func(k string) string { return env[k] }
	t.Cleanup(func() { updatecheck.Endpoint, updateCacheDir, updateGetenv, telemetry.Version = oldE, oldC, oldG, oldV })
	return &n
}

func ingestArgs(t *testing.T, extra ...string) []string {
	dir := t.TempDir()
	return append([]string{"timeline", "ingest", "--in", "../../fixtures/cloudtrail/asg_run_instances.json",
		"--state", filepath.Join(dir, "s.jsonl"), "--telemetry", "off", "--config", filepath.Join(dir, "none.json")}, extra...)
}

func runQuiet(args []string) (int, string, string) {
	var out, errb bytes.Buffer
	code := run(context.Background(), args, &out, &errb, fixedNow)
	return code, out.String(), errb.String()
}

func TestUpdateCheckRunsOnceAndNoticeOnStderr(t *testing.T) {
	n := updateServer(t, nil)
	args := ingestArgs(t)
	// A missing explicit --config turns the check off (a broken config
	// never sends), so give it an empty one.
	_ = os.WriteFile(args[len(args)-1], []byte(`{}`), 0o600)
	code, stdout, stderr := runQuiet(args)
	if code != 0 {
		t.Fatalf("code %d: %s", code, stderr)
	}
	if n.Load() != 1 {
		t.Fatalf("requests = %d, want 1", n.Load())
	}
	if strings.Contains(stdout, "update") {
		t.Errorf("stdout mentions the update: %q", stdout)
	}
	if !strings.Contains(stderr, updatecheck.FirstRunNotice) || !strings.Contains(stderr, "simple-change: update available: 999.0.0") {
		t.Errorf("stderr = %q", stderr)
	}
	// Second run the same day: a request, but no notice and no first-run line.
	_, _, stderr = runQuiet(args)
	if n.Load() != 2 || strings.Contains(stderr, "update available") || strings.Contains(stderr, "release builds check") {
		t.Errorf("second run: requests %d, stderr %q", n.Load(), stderr)
	}
}

func TestUpdateCheckOptOuts(t *testing.T) {
	cases := []struct {
		name   string
		env    map[string]string
		config string // "" leaves the explicit config missing
		args   []string
	}{
		{name: "SIMPLE_CHANGE_NO_UPDATE_CHECK", env: map[string]string{"SIMPLE_CHANGE_NO_UPDATE_CHECK": "1"}, config: "{}"},
		{name: "DO_NOT_TRACK", env: map[string]string{"DO_NOT_TRACK": "1"}, config: "{}"},
		{name: "CI", env: map[string]string{"CI": "true"}, config: "{}"},
		{name: "config false", config: `{"update_check": false}`},
		{name: "config unreadable", config: ""},
		{name: "config broken", config: `{"update_check": `},
		{name: "version", config: "{}", args: []string{"version"}},
		{name: "help", config: "{}", args: []string{"--help"}},
		{name: "command help", config: "{}", args: []string{"timeline", "ingest", "-h"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			n := updateServer(t, c.env)
			args := ingestArgs(t)
			if c.config != "" {
				_ = os.WriteFile(args[len(args)-1], []byte(c.config), 0o600)
			}
			if c.args != nil {
				args = c.args
			}
			_, _, stderr := runQuiet(args)
			if n.Load() != 0 {
				t.Errorf("requests = %d, want 0", n.Load())
			}
			if strings.Contains(stderr, "update") {
				t.Errorf("stderr = %q", stderr)
			}
		})
	}
}

func TestUpdateCheckNoEndpointNoRequest(t *testing.T) {
	n := updateServer(t, nil)
	updatecheck.Endpoint = ""
	args := ingestArgs(t)
	_ = os.WriteFile(args[len(args)-1], []byte(`{}`), 0o600)
	if code, _, stderr := runQuiet(args); code != 0 || n.Load() != 0 || strings.Contains(stderr, "update") {
		t.Errorf("code %d, requests %d, stderr %q", code, n.Load(), stderr)
	}
}
