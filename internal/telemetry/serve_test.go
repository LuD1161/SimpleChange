package telemetry

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestServeCounters(t *testing.T) {
	var none *Serve
	none.Observe(0, 200, time.Millisecond, 10)
	if none.Summary(nil) != nil {
		t.Error("nil Serve must summarize to nil")
	}
	s := NewServe([]string{"a", "b"})
	s.Observe(0, 200, 0, 0)
	s.Observe(0, 302, 3*time.Microsecond, 5)
	s.Observe(0, 404, time.Millisecond, 5)
	s.Observe(0, 500, time.Hour, 5)
	s.Observe(2, 200, 0, 0)  // unknown route: ignored
	s.Observe(-1, 200, 0, 0) // ignored
	sum := s.Summary(map[string]OrgSummary{"o": {Changes: 1}})
	a := sum.Routes["a"]
	if a.Requests != 4 || a.Status["2xx"] != 1 || a.Status["3xx"] != 1 || a.Status["4xx"] != 1 || a.Status["5xx"] != 1 || a.ResponseBytes != 15 {
		t.Errorf("route a %+v", a)
	}
	for _, k := range []string{"lt_1", "lt_4", "lt_1024", "ge_67108864"} {
		if a.LatencyUS[k] != 1 {
			t.Errorf("bucket %s = %d in %v", k, a.LatencyUS[k], a.LatencyUS)
		}
	}
	if b := sum.Routes["b"]; b.Requests != 0 || b.LatencyUS != nil {
		t.Errorf("route b %+v", b)
	}
	if sum.Orgs["o"].Changes != 1 {
		t.Error("orgs")
	}
}

func TestOnboardingLog(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "sub", "onboarding.jsonl")
	o, err := OpenOnboarding(path)
	if err != nil {
		t.Fatal(err)
	}
	t0 := time.Date(2026, 11, 1, 10, 0, 0, 0, time.UTC)
	if _, ok := o.ConnectedAt("org"); ok || o.Shown("org") != nil {
		t.Fatal("empty log")
	}
	if err := o.Connect("org", t0, Run{RunID: "r1"}); err != nil {
		t.Fatal(err)
	}
	if err := o.Connect("org", t0.Add(time.Hour), Run{}); err != nil {
		t.Fatal(err)
	}
	l, err := o.FirstShown("org", OnboardingLine{At: t0.Add(90 * time.Second), Via: "page"})
	if err != nil || l == nil || *l.TimeToFirstInsightMS != 90000 || !l.ConnectedAt.Equal(t0) {
		t.Fatalf("first shown %+v %v", l, err)
	}
	if l, err := o.FirstShown("org", OnboardingLine{At: t0.Add(time.Hour)}); l != nil || err != nil {
		t.Error("second first-shown written")
	}
	// A damaged line and a line of another schema are skipped on reopen.
	f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = f.WriteString("not json\n{\"schema\":\"other\",\"event\":\"connected\",\"org_id\":\"x\"}\n")
	_ = f.Close()
	o2, err := OpenOnboarding(path)
	if err != nil {
		t.Fatal(err)
	}
	if c, ok := o2.ConnectedAt("org"); !ok || !c.Equal(t0) {
		t.Errorf("connected %v %v", c, ok)
	}
	if s := o2.Shown("org"); s == nil || s.Via != "page" {
		t.Errorf("shown %+v", s)
	}
	if _, ok := o2.ConnectedAt("x"); ok {
		t.Error("other schema read")
	}
	b, _ := os.ReadFile(path)
	if n := strings.Count(string(b), OnboardingSchema); n != 2 {
		t.Errorf("%d onboarding lines, want 2:\n%s", n, b)
	}

	// Errors: a directory where the log should be, and a parent that is a file.
	if _, err := OpenOnboarding(dir); err == nil {
		t.Error("reading a directory must fail")
	}
	long := filepath.Join(dir, "long.jsonl")
	if err := os.WriteFile(long, []byte(strings.Repeat("x", 2<<20)), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenOnboarding(long); err == nil {
		t.Error("an over-long line must fail")
	}
	blocker := filepath.Join(dir, "blocker")
	o3, _ := OpenOnboarding(filepath.Join(blocker, "x.jsonl"))
	if err := os.WriteFile(blocker, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := o3.Connect("org", t0, Run{}); err == nil {
		t.Error("unwritable log accepted")
	}
	o4, _ := OpenOnboarding(filepath.Join(dir, "dir.jsonl"))
	if err := os.Mkdir(filepath.Join(dir, "dir.jsonl"), 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := o4.FirstShown("org", OnboardingLine{At: t0}); err == nil {
		t.Error("a directory as log file accepted")
	}
	if len(OnboardingFields()) == 0 {
		t.Error("fields")
	}
}

func TestLatencyBucket(t *testing.T) {
	for _, c := range []struct {
		d    time.Duration
		want string
	}{
		{-time.Second, "lt_1"}, {0, "lt_1"}, {999 * time.Nanosecond, "lt_1"}, {time.Microsecond, "lt_2"},
		{3 * time.Microsecond, "lt_4"}, {time.Millisecond, "lt_1024"}, {time.Hour, "ge_67108864"},
	} {
		if got := LatencyLabel(LatencyBucket(c.d)); got != c.want {
			t.Errorf("%v: %s, want %s", c.d, got, c.want)
		}
	}
}

func TestPeakRSS(t *testing.T) {
	got := PeakRSS()
	if runtime.GOOS == "linux" && got < 1<<20 {
		t.Errorf("peak RSS %d bytes on linux", got)
	}
}
