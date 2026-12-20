// Package update asks the release endpoint, once per run, whether a newer simple-change exists.
//
// The request is GET <endpoint>/v1/latest with no query, no body and no cookies. The only identifying header is
// the User-Agent "simple-change/<version> (<goos>/<goarch>)", and nothing else is sent. The endpoint is set at
// release build time (see Endpoint); a binary built without it never makes the request.
//
// The check never delays or breaks a run: it runs in the background with a short timeout, every error is
// ignored, and it writes nothing to stdout. A notice ("update available") goes to stderr
// at most once per 24 hours; the time of the last notice lives in <user cache dir>/simple-change/update-check.
//
// It is off when CI is set, when SIMPLE_CHANGE_NO_UPDATE_CHECK=1 or DO_NOT_TRACK=1, and when the config file in
// use says "update_check": false. The command line also skips it for commands that need no check (see internal/cli).
package update

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Endpoint is the base URL of the update service, for example https://updates.example.com. Release builds set it
// with -ldflags "-X github.com/LuD1161/SimpleChange/internal/update.Endpoint=https://..."; left empty (source
// builds, tests) the check does nothing at all.
var Endpoint = ""

// Timeout bounds the whole check, connection to response body.
const Timeout = time.Second

// NoticeInterval is the least time between two update notices.
const NoticeInterval = 24 * time.Hour

// FirstRunNotice is printed on stderr the first time a check runs on a machine.
const FirstRunNotice = "simple-change: release builds check once per run for a newer version (sending only version and OS/arch); turn off with SIMPLE_CHANGE_NO_UPDATE_CHECK=1 or \"update_check\": false in the config file"

// cacheFile is the name of the file, inside the cache directory, that holds the last notice time.
const cacheFile = "update-check"

// maxBody caps how much of the response is read.
const maxBody = 4 << 10

// Response is the endpoint's answer.
type Response struct {
	Latest       string `json:"latest"`
	MinSupported string `json:"min_supported"`
	URL          string `json:"url"`
}

// Options are the inputs of one check. Everything outside the process is injectable for tests.
type Options struct {
	Endpoint string // base URL; "" disables the check
	Version  string // the running version, as telemetry.BuildVersion() reports it
	GOOS     string
	GOARCH   string
	// Client sends the request; nil uses a client that follows no redirects and keeps no cookies.
	Client *http.Client
	// Now is the clock; nil uses time.Now.
	Now func() time.Time
	// CacheDir holds the last-notice file (normally <os.UserCacheDir()>/simple-change); "" keeps no record.
	CacheDir string
	// Getenv reads the environment; nil uses os.Getenv.
	Getenv func(string) string
	// Timeout bounds the check; 0 uses Timeout.
	Timeout time.Duration
	// Stderr receives the first-run line and the update notice; nil prints nothing. Nothing ever goes to stdout.
	Stderr io.Writer
}

// DefaultCacheDir is <os.UserCacheDir()>/simple-change, or "" when the system has no user cache directory.
func DefaultCacheDir() string {
	d, err := os.UserCacheDir()
	if err != nil {
		return ""
	}
	return filepath.Join(d, "simple-change")
}

// UserAgent is the one header that describes the client: "simple-change/<version> (<goos>/<goarch>)".
func UserAgent(version, goos, goarch string) string {
	return "simple-change/" + version + " (" + goos + "/" + goarch + ")"
}

// DisabledByEnv reports whether the environment turns the check off: CI set to anything but "" or "false"/"0",
// SIMPLE_CHANGE_NO_UPDATE_CHECK or DO_NOT_TRACK set to a true value.
func DisabledByEnv(getenv func(string) string) bool {
	if getenv == nil {
		getenv = os.Getenv
	}
	ci := strings.ToLower(strings.TrimSpace(getenv("CI")))
	if ci != "" && ci != "false" && ci != "0" {
		return true
	}
	return truthy(getenv("SIMPLE_CHANGE_NO_UPDATE_CHECK")) || truthy(getenv("DO_NOT_TRACK"))
}

func truthy(s string) bool {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "1", "true", "yes", "on":
		return true
	}
	return false
}

// Pending is a check running in the background. Its zero value (and nil) is a check that never started.
type Pending struct {
	o        Options
	done     chan struct{}
	deadline <-chan struct{}
	cancel   context.CancelFunc
	resp     *Response
	once     sync.Once
}

// Run starts the check in the background and returns at once; Finish prints its notice. It returns nil, and
// sends nothing, when the endpoint is empty or the environment turns the check off. The first time a check runs
// (no last-notice file yet) it logs FirstRunNotice before sending.
func Run(ctx context.Context, o Options) *Pending {
	if o.Endpoint == "" || DisabledByEnv(o.Getenv) {
		return nil
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if o.Timeout <= 0 {
		o.Timeout = Timeout
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	if o.Client == nil {
		o.Client = &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	}
	firstRun(o)
	cctx, cancel := context.WithTimeout(ctx, o.Timeout)
	p := &Pending{o: o, done: make(chan struct{}), deadline: cctx.Done(), cancel: cancel}
	go func() {
		defer close(p.done)
		r, err := fetch(cctx, o)
		if err == nil {
			p.resp = r
		}
	}()
	return p
}

// firstRun logs FirstRunNotice when no last-notice file exists yet, and creates the file so the line shows once.
func firstRun(o Options) {
	if o.Stderr == nil || o.CacheDir == "" {
		return
	}
	path := filepath.Join(o.CacheDir, cacheFile)
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		return
	}
	_, _ = fmt.Fprintln(o.Stderr, FirstRunNotice)
	_ = os.MkdirAll(o.CacheDir, 0o700)
	_ = os.WriteFile(path, nil, 0o600)
}

// Finish waits for the check, but never past its deadline, then logs the notice when one is due. Errors are
// ignored. Only the first call does anything, so serve can call it from a goroutine at start and the
// command line again at exit. It is safe on a nil Pending.
func (p *Pending) Finish() {
	if p == nil {
		return
	}
	p.once.Do(p.finish)
}

func (p *Pending) finish() {
	select {
	case <-p.done:
	case <-p.deadline:
	}
	p.cancel()
	select {
	case <-p.done:
	default:
		return // timed out: the goroutine ends on its own once the cancelled request returns
	}
	if p.resp == nil || p.o.Stderr == nil {
		return
	}
	msg := Notice(p.o.Version, *p.resp)
	if msg == "" || !due(p.o) {
		return
	}
	_, _ = fmt.Fprintln(p.o.Stderr, "simple-change: "+msg)
	record(p.o)
}

// fetch sends the one request and decodes the answer.
func fetch(ctx context.Context, o Options) (*Response, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimSuffix(o.Endpoint, "/")+"/v1/latest", nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", UserAgent(o.Version, o.GOOS, o.GOARCH))
	res, err := o.Client.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = res.Body.Close() }()
	if res.StatusCode != http.StatusOK {
		return nil, errors.New("update: status " + strconv.Itoa(res.StatusCode))
	}
	var r Response
	if err := json.NewDecoder(io.LimitReader(res.Body, maxBody)).Decode(&r); err != nil {
		return nil, err
	}
	return &r, nil
}

// Notice is the line to print for answer r when running version current, or "" when there is nothing to say:
// the running version is current, either version does not parse, or the URL is not a plain https URL (the
// answer is printed on a terminal, so nothing else is trusted).
func Notice(current string, r Response) string {
	if _, ok := parse(current); !ok || !safeURL(r.URL) {
		return ""
	}
	if _, ok := parse(r.Latest); !ok {
		return ""
	}
	if r.MinSupported != "" {
		if _, ok := parse(r.MinSupported); ok && Compare(current, r.MinSupported) < 0 {
			return "update available: " + strings.TrimPrefix(r.Latest, "v") + " (you have " + current +
				", which is no longer supported; the oldest supported version is " + strings.TrimPrefix(r.MinSupported, "v") + "): " + r.URL
		}
	}
	if Compare(current, r.Latest) < 0 {
		return "update available: " + strings.TrimPrefix(r.Latest, "v") + " (you have " + current + "): " + r.URL
	}
	return ""
}

// safeURL accepts an absolute https URL of printable ASCII without spaces, at most 200 bytes.
func safeURL(s string) bool {
	if s == "" || len(s) > 200 {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] <= ' ' || s[i] >= 0x7f {
			return false
		}
	}
	u, err := url.Parse(s)
	return err == nil && u.Scheme == "https" && u.Host != ""
}

// due reports whether no notice was printed in the last NoticeInterval.
func due(o Options) bool {
	if o.CacheDir == "" {
		return true
	}
	b, err := os.ReadFile(filepath.Join(o.CacheDir, cacheFile))
	if err != nil {
		return true
	}
	last, err := time.Parse(time.RFC3339, strings.TrimSpace(string(b)))
	if err != nil {
		return true
	}
	return o.Now().Sub(last) >= NoticeInterval
}

// record stores the time of the notice just printed. Errors are ignored.
func record(o Options) {
	if o.CacheDir == "" {
		return
	}
	_ = os.MkdirAll(o.CacheDir, 0o700)
	_ = os.WriteFile(filepath.Join(o.CacheDir, cacheFile), []byte(o.Now().UTC().Format(time.RFC3339)+"\n"), 0o600)
}
