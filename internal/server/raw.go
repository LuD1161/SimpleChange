package server

import (
	"bytes"
	"context"
	_ "embed"
	"encoding/json"
	"html/template"
	"net/http"
	"time"

	"github.com/LuD1161/SimpleChange/internal/rawsource"
	"github.com/LuD1161/SimpleChange/internal/rules"
	"github.com/LuD1161/SimpleChange/internal/store"
)

//go:embed raw.html.tmpl
var rawSrc string

var rawTmpl = template.Must(template.New("raw").Funcs(funcs).Parse(rawSrc))

// RawRecordView is one redacted source record of an event, as the raw API
// answers it.
type RawRecordView struct {
	Source     string    `json:"source"`
	Tenant     string    `json:"source_tenant"`
	OccurredAt time.Time `json:"occurred_at"`
	// RawRef is where SimpleChange read the record: file#L12, stdin#L3,
	// s3://bucket/key#3 or lookupevents:<scope>#3.
	RawRef string `json:"raw_ref,omitempty"`
	// Bytes is the redacted record's size before any truncation.
	Bytes     int  `json:"bytes"`
	Truncated bool `json:"truncated"`
	// Unredacted marks a record stored with redaction off (ingest
	// --no-redact): its values are as logged, secrets included.
	Unredacted bool `json:"unredacted,omitempty"`
	// Summary marks a Record that holds only the source IP, user agent and
	// main request fields, because the full record could not be read back;
	// Unavailable says why.
	Summary     bool            `json:"summary"`
	Unavailable string          `json:"unavailable,omitempty"`
	Record      json.RawMessage `json:"record"`
}

// RawResponse is the body of GET /sec/change/events/{id}/raw.
type RawResponse struct {
	Org     string          `json:"org_id"`
	ID      string          `json:"id"`
	Records []RawRecordView `json:"records"`
}

// raw answers the redacted source records of one event of org, or a 404
// status when it has none: another org's event and a made-up id are the
// same not found.
func (s *Server) raw(r *http.Request, org string) (*RawResponse, int, error) {
	st, _ := s.opt.Source.Current()
	id := r.PathValue("id")
	recs, err := st.RawRecords(r.Context(), org, id)
	if err != nil {
		return nil, http.StatusInternalServerError, err
	}
	if len(recs) == 0 {
		return nil, http.StatusNotFound, nil
	}
	resp := &RawResponse{Org: org, ID: id, Records: make([]RawRecordView, 0, len(recs))}
	for _, rr := range recs {
		var why string
		if rr.Summary {
			rr, why = s.fullRecord(r.Context(), rr)
		}
		v := viewOfRaw(&rr)
		v.Unavailable = why
		resp.Records = append(resp.Records, v)
	}
	return resp, http.StatusOK, nil
}

func viewOfRaw(r *store.RawRecord) RawRecordView {
	return RawRecordView{Source: r.Key.Source, Tenant: r.Key.Tenant, OccurredAt: r.OccurredAt.UTC(), RawRef: r.RawRef,
		Bytes: r.Bytes, Truncated: r.Truncated, Summary: r.Summary, Unredacted: r.Unredacted, Record: r.Record}
}

// fullRecord reads a summary's full record back from its log file, or keeps
// the summary and says why it could not.
func (s *Server) fullRecord(ctx context.Context, r store.RawRecord) (store.RawRecord, string) {
	if s.opt.FullRecord == nil {
		return r, rawsource.Reason(nil)
	}
	return s.opt.FullRecord(ctx, r)
}

// requestsOf is the request of each record kept for an event: one, unless
// two logs hold the same event id.
func requestsOf(ctx context.Context, st store.Store, org, eventID string) ([]rules.Request, error) {
	recs, err := st.RawRecords(ctx, org, eventID)
	if err != nil {
		return nil, err
	}
	var out []rules.Request
	for i := range recs {
		if q, ok := rules.RequestOf(recs[i].Record); ok {
			out = append(out, q)
		}
	}
	return out, nil
}

func (s *Server) apiEventRaw(w http.ResponseWriter, r *http.Request) {
	org, ok := s.scope(w, r)
	if !ok {
		return
	}
	resp, code, err := s.raw(r, org)
	switch {
	case err != nil:
		s.fail(w, code, err)
	case code == http.StatusNotFound:
		writeError(w, code, "not found")
	default:
		writeJSON(w, code, resp)
	}
}

// rawData is what the raw template renders.
type rawData struct {
	Resp    *RawResponse
	Records []rawShown
	// Unredacted is set when any record shown was stored with redaction
	// off; the page then says so above the records.
	Unredacted bool
}

type rawShown struct {
	RawRecordView
	Pretty string
}

func (s *Server) pageEventRaw(w http.ResponseWriter, r *http.Request) {
	org, ok := s.scope(w, r)
	if !ok {
		return
	}
	resp, code, err := s.raw(r, org)
	switch {
	case err != nil:
		s.badPage(w, code, err)
		return
	case code == http.StatusNotFound:
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.WriteHeader(code)
		_, _ = w.Write([]byte("Not found: no record is kept for this event. Records are kept only for changes, from the version that added this view on; re-read the input to keep them for changes ingested before.\n"))
		return
	}
	d := rawData{Resp: resp}
	for _, v := range resp.Records {
		var b bytes.Buffer
		if json.Indent(&b, v.Record, "", "  ") != nil {
			b.Reset()
			b.Write(v.Record)
		}
		d.Records = append(d.Records, rawShown{RawRecordView: v, Pretty: b.String()})
		d.Unredacted = d.Unredacted || v.Unredacted
	}
	s.render(w, r, org, rawTmpl, s.opt.Now(), &d)
}
