package server

import (
	"context"
	"encoding/json"
	"html"
	"net/http"
	"strings"
	"testing"

	"github.com/LuD1161/SimpleChange/internal/store"
)

// summaryStore keeps every record as a summary, as pointer mode does.
type summaryStore struct{ store.Store }

func (s summaryStore) RawRecords(ctx context.Context, org, id string) ([]store.RawRecord, error) {
	recs, err := s.Store.RawRecords(ctx, org, id)
	for i := range recs {
		recs[i].Summary = true
		recs[i].Record = json.RawMessage(`{"sourceIPAddress":"192.0.2.77","userAgent":"<b>agent</b>","requestParameters":{"name":"<script>x</script>"},"simplechange_left_out":["policyDocument"]}`)
	}
	return recs, err
}

// A change shows its source IP, user agent and request without opening the
// raw record; the raw view reads the full one, or shows the summary and why.
func TestSummaryViews(t *testing.T) {
	st := loadFixtures(t, mustRules(t))
	why := ""
	s := newServer(t, summaryStore{st}, func(o *Options) {
		o.FullRecord = func(_ context.Context, r store.RawRecord) (store.RawRecord, string) {
			if why == "" {
				r.Summary, r.Record = false, json.RawMessage(`{"eventID":"whole record"}`)
			}
			return r, why
		}
	})
	id := decode[UnexplainedResponse](t, get(t, s, tokenA, "/sec/change/unexplained")).Groups[0].Changes[0].ID
	r := get(t, s, tokenA, "/sec/change/events/"+id)
	conforms(t, r, "Event")
	if ev := decode[EventResponse](t, r); len(ev.Requests) != 1 || ev.Requests[0].SourceIP != "192.0.2.77" || ev.Requests[0].LeftOut[0] != "policyDocument" {
		t.Errorf("%s", r.body)
	}
	for _, page := range []string{"/classic/changes", "/classic/unexplained"} {
		b := string(get(t, s, tokenA, page).body)
		if !strings.Contains(b, "192.0.2.77") || !strings.Contains(b, html.EscapeString("<b>agent</b>")) || !strings.Contains(b, "policyDocument") || strings.Contains(b, "<script>x") {
			t.Errorf("%s does not show the request safely", page)
		}
	}
	for _, why = range []string{"", "the log file is gone"} {
		r := get(t, s, tokenA, "/sec/change/events/"+id+"/raw")
		conforms(t, r, "RawRecords")
		rec := decode[RawResponse](t, r).Records[0]
		if rec.Summary != (why != "") || rec.Unavailable != why {
			t.Errorf("%q: %+v", why, rec)
		}
		p := get(t, s, tokenA, "/classic/events/"+id+"/raw")
		if p.code != http.StatusOK || strings.Contains(string(p.body), "stored summary") != (why != "") || strings.Contains(string(p.body), "whole record") != (why == "") {
			t.Errorf("%q: page %d %s", why, p.code, p.body)
		}
	}
}
