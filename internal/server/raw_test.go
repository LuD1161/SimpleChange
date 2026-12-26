package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"html"
	"net/http"
	"regexp"
	"strings"
	"testing"

	"github.com/LuD1161/SimpleChange/internal/store"
)

// The raw record of a change: served as JSON that conforms to OpenAPI,
// shown as a page, linked from every change, and never another org's.
func TestRawRecord(t *testing.T) {
	st := loadFixtures(t, mustRules(t))
	s := newServer(t, st, nil)
	page := decode[UnexplainedResponse](t, get(t, s, tokenA, "/sec/change/unexplained"))
	if len(page.Groups) == 0 {
		t.Fatal("no changes")
	}
	id := page.Groups[0].Changes[0].ID

	r := get(t, s, tokenA, "/sec/change/events/"+id+"/raw")
	if r.code != http.StatusOK {
		t.Fatalf("raw: %d %s", r.code, r.body)
	}
	conforms(t, r, "RawRecords")
	raw := decode[RawResponse](t, r)
	if raw.Org != "org-a" || raw.ID != id || len(raw.Records) != 1 {
		t.Fatalf("raw %+v", raw)
	}
	rec := raw.Records[0]
	var body struct {
		EventID string `json:"eventID"`
	}
	if err := json.Unmarshal(rec.Record, &body); err != nil || body.EventID != id {
		t.Errorf("record %s: %v", rec.Record, err)
	}
	// Read from a fixture document: the file and the record's position.
	if !regexp.MustCompile(`fixtures/cloudtrail/[a-z0-9_]+\.json#\d+$`).MatchString(rec.RawRef) || rec.Source != "aws.cloudtrail" || rec.Tenant != "111111111111" || rec.Bytes < 100 || rec.Truncated {
		t.Errorf("record fields %+v", rec)
	}

	// The page shows the same record, escaped, and where it was read.
	p := get(t, s, tokenA, "/classic/events/"+id+"/raw")
	if p.code != http.StatusOK || !strings.HasPrefix(p.hdr.Get("Content-Type"), "text/html") {
		t.Fatalf("page: %d %s", p.code, p.body)
	}
	ph := string(p.body)
	for _, want := range []string{id, html.EscapeString(rec.RawRef), "Read from", "&#34;eventID&#34;", `href="/sec/change/events/` + id + `/raw"`} {
		if !strings.Contains(ph, want) {
			t.Errorf("page lacks %q", want)
		}
	}
	if strings.Contains(ph, "<script") || strings.Contains(ph, "style=") {
		t.Error("the page needs inline script or style, which the CSP forbids")
	}

	// Every change on the Unexplained and changes pages links to its record.
	for _, target := range []string{"/classic/unexplained", "/classic/changes"} {
		b := string(get(t, s, tokenA, target).body)
		if !strings.Contains(b, `<a href="/classic/events/`+id+`/raw">View raw CloudTrail record</a>`) {
			t.Errorf("%s does not link %s's raw record", target, id)
		}
	}

	// Another org's event, a made-up id, and another org named outright are
	// all the same 404, on the API and on the page.
	b := decode[UnexplainedResponse](t, get(t, s, tokenB, "/sec/change/unexplained"))
	idB := b.Groups[0].Changes[0].ID
	if r := get(t, s, tokenB, "/sec/change/events/"+idB+"/raw"); r.code != http.StatusOK {
		t.Fatalf("org-b's own record: %d", r.code)
	}
	for _, target := range []string{
		"/sec/change/events/" + idB + "/raw",
		"/sec/change/events/" + idB + "/raw?org=org-b",
		"/sec/change/events/00000000-0000-0000-0000-000000000000/raw",
		"/sec/change/events/" + id + "/raw?org=org-b",
	} {
		r := get(t, s, tokenA, target)
		if r.code != http.StatusNotFound || strings.Contains(string(r.body), "org-b") || strings.Contains(string(r.body), idB) && !strings.Contains(target, idB) {
			t.Errorf("%s: %d %s", target, r.code, r.body)
		}
		conforms(t, r, "Error")
	}
	for _, target := range []string{"/classic/events/" + idB + "/raw", "/classic/events/nope/raw"} {
		if r := get(t, s, tokenA, target); r.code != http.StatusNotFound || strings.Contains(string(r.body), "eventID") {
			t.Errorf("%s: %d %s", target, r.code, r.body)
		}
	}
	if r := get(t, s, "", "/sec/change/events/"+id+"/raw"); r.code != http.StatusUnauthorized {
		t.Errorf("no token: %d", r.code)
	}
	if r := get(t, s, "", "/classic/events/"+id+"/raw"); r.code != http.StatusUnauthorized {
		t.Errorf("page without a token: %d", r.code)
	}
}

type rawBrokenStore struct{ store.Store }

func (rawBrokenStore) RawRecords(context.Context, string, string) ([]store.RawRecord, error) {
	return nil, errors.New("raw store down")
}

func TestRawRecordStoreError(t *testing.T) {
	var logs bytes.Buffer
	s := newServer(t, rawBrokenStore{store.NewMemory()}, func(o *Options) { o.Log = slogText(&logs) })
	for _, target := range []string{"/sec/change/events/x/raw", "/classic/events/x/raw"} {
		r := get(t, s, tokenA, target)
		if r.code != http.StatusInternalServerError || strings.Contains(string(r.body), "raw store down") {
			t.Errorf("%s: %d %s", target, r.code, r.body)
		}
	}
	if !strings.Contains(logs.String(), "raw store down") {
		t.Error("the cause must be logged")
	}
}

// A record that is not indented JSON (it always is, but the page must not
// fail on one) is shown as stored.
func TestRawPageShowsUnparsableAsStored(t *testing.T) {
	m := store.NewMemory()
	st := rawFixedStore{Store: m, recs: []store.RawRecord{{Record: json.RawMessage(`{"a":1`), Bytes: 6, Truncated: true}}}
	s := newServer(t, st, nil)
	p := get(t, s, tokenA, "/classic/events/x/raw")
	if p.code != http.StatusOK || !strings.Contains(string(p.body), "{&#34;a&#34;:1") || !strings.Contains(string(p.body), "longer than the stored limit") ||
		!strings.Contains(string(p.body), "not recorded") {
		t.Errorf("page: %d %s", p.code, p.body)
	}
}

type rawFixedStore struct {
	store.Store
	recs []store.RawRecord
}

func (s rawFixedStore) RawRecords(context.Context, string, string) ([]store.RawRecord, error) {
	return s.recs, nil
}
