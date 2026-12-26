package server

import (
	"context"
	"testing"
	"time"
)

// BuildAhead builds the org's index, and the web UI's index from it, before
// any request asks, once per store generation: requests find both ready,
// and the build is counted as ahead in the summary telemetry.
func TestBuildAhead(t *testing.T) {
	s := newServer(t, loadFixtures(t, mustRules(t)), nil)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan struct{})
	go func() { s.BuildAhead(ctx, "org-a", 10*time.Millisecond); close(done) }()
	deadline := time.Now().Add(10 * time.Second)
	for !s.ready("org-a", 1) {
		if time.Now().After(deadline) {
			t.Fatal("index not built ahead")
		}
		time.Sleep(5 * time.Millisecond)
	}
	time.Sleep(50 * time.Millisecond) // a few more ticks: same generation, no rebuild
	cancel()
	<-done // the loop finished its iteration, web index included
	s.mu.Lock()
	c := s.cache["org-a"]
	s.mu.Unlock()
	if c.web == nil {
		t.Fatal("web index not built ahead")
	}
	for _, path := range []string{"/sec/change/unexplained", "/api/v2/unexplained"} {
		if r := get(t, s, tokenA, path); r.code != 200 {
			t.Fatalf("%s: %d %s", path, r.code, r.body)
		}
	}
	o := s.OrgSummaries()["org-a"]
	if o.IndexBuilds != 1 || o.IndexBuildsAhead != 1 || o.IndexBuildMSMax < o.IndexBuildMSLast {
		t.Errorf("builds %+v, want one, built ahead", o)
	}
}
