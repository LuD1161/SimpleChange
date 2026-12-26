package server

import (
	"context"
	"net/http"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/LuD1161/SimpleChange/internal/ingest"
	"github.com/LuD1161/SimpleChange/internal/normalize"
	"github.com/LuD1161/SimpleChange/internal/secret"
	"github.com/LuD1161/SimpleChange/internal/store"
	"github.com/LuD1161/SimpleChange/internal/timeline"
)

// Changes stored with redaction off are counted and announced on the
// Unexplained page and the raw view, in the API as in the pages; a store
// written with redaction on shows no such notice.
func TestUnredactedNotice(t *testing.T) {
	rs := mustRules(t)
	paths, err := filepath.Glob("../../fixtures/cloudtrail/*.json")
	if err != nil {
		t.Fatal(err)
	}
	sort.Strings(paths)
	st := store.NewMemory()
	ctx := context.Background()
	r := ingest.New(ingest.Options{Store: st, Now: func() time.Time { return now },
		Normalizer: &normalize.Normalizer{Rules: rs, Org: "org-a", Mode: timeline.ModeBackfill, Hinter: secret.NewVerbatim(nil)}})
	for _, p := range paths {
		if strings.HasSuffix(p, ".expected.json") || strings.Contains(p, orgBFixture) {
			continue
		}
		if err := r.File(ctx, p); err != nil {
			t.Fatal(err)
		}
	}
	if err := r.Finish(ctx); err != nil {
		t.Fatal(err)
	}
	s := newServer(t, st, nil)

	resp := get(t, s, tokenA, "/sec/change/unexplained")
	conforms(t, resp, "UnexplainedPage")
	page := decode[UnexplainedResponse](t, resp)
	if page.Progress.Counts.Unredacted == 0 || page.Progress.Counts.Unredacted != page.Progress.Counts.Changes {
		t.Fatalf("counts %+v: every change was stored unredacted", page.Progress.Counts)
	}
	if b := string(get(t, s, tokenA, "/classic/unexplained").body); !strings.Contains(b, "Unredacted data:") {
		t.Error("the Unexplained page does not say it shows unredacted data")
	}
	id := page.Groups[0].Changes[0].ID
	rr := get(t, s, tokenA, "/sec/change/events/"+id+"/raw")
	if rr.code != http.StatusOK {
		t.Fatalf("raw: %d %s", rr.code, rr.body)
	}
	conforms(t, rr, "RawRecords")
	if raw := decode[RawResponse](t, rr); len(raw.Records) == 0 || !raw.Records[0].Unredacted {
		t.Errorf("raw record not marked unredacted: %+v", raw)
	}
	if p := string(get(t, s, tokenA, "/classic/events/"+id+"/raw").body); !strings.Contains(p, "Unredacted:") || !strings.Contains(p, "<dt>Redaction</dt>") || strings.Contains(p, "never stores the secret") {
		t.Error("the raw page does not say the record is unredacted")
	}

	// Redaction on (the default): no count, no notice.
	d := newServer(t, loadFixtures(t, rs), nil)
	dresp := get(t, d, tokenA, "/sec/change/unexplained")
	if dp := decode[UnexplainedResponse](t, dresp); dp.Progress.Counts.Unredacted != 0 || strings.Contains(string(dresp.body), `"unredacted"`) {
		t.Errorf("redacted store reports unredacted data: %+v", dp.Progress.Counts)
	}
	if b := string(get(t, d, tokenA, "/unexplained").body); strings.Contains(b, "Unredacted") {
		t.Error("the Unexplained page warns about unredacted data in a redacted store")
	}
	draw := get(t, d, tokenA, "/sec/change/events/"+id+"/raw")
	if strings.Contains(string(draw.body), `"unredacted"`) {
		t.Errorf("redacted raw record says unredacted: %s", draw.body)
	}
	if p := string(get(t, d, tokenA, "/events/"+id+"/raw").body); strings.Contains(p, "Unredacted") {
		t.Error("the raw page warns about a redacted record")
	}
}
