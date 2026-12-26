package server

import (
	"encoding/csv"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"
)

// CSV exports of the web UI: the resource list as filtered and sorted on
// screen, every row and not one page (resources.csv), and every change
// unfiltered (changes.csv). Both stream from the in-memory index, flushing
// as they go, so memory stays flat whatever the row count. A cell that is
// not known is empty. Text cells that a spreadsheet would run as a formula
// are prefixed with a quote (csvSafe).

// ResourcesCSVHeader and ChangesCSVHeader are the exports' columns; tests
// pin them, since spreadsheets and scripts depend on their order.
var (
	ResourcesCSVHeader = []string{"type", "type_label", "name", "arn", "subject", "account", "region", "first_seen", "last_changed",
		"last_action", "last_who", "last_who_kind", "last_who_confidence", "changes", "unexplained", "clickops", "listed"}
	ChangesCSVHeader = []string{"event_id", "occurred_at", "account", "region", "resource_type", "resource_type_label", "subject", "arn",
		"action", "call", "who", "who_kind", "who_confidence", "reasons", "clickops", "sentence"}
)

// csvFlushEvery is how many rows are written between flushes.
const csvFlushEvery = 500

// csvSafe defuses CSV injection: a cell starting with =, +, -, @, a tab or a
// carriage return is read as a formula by spreadsheets, so it gets a
// leading quote. Only text cells pass through it, never numbers or times.
func csvSafe(s string) string {
	if s != "" && strings.ContainsRune("=+-@\t\r", rune(s[0])) {
		return "'" + s
	}
	return s
}

func csvTime(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format(time.RFC3339)
}

func startCSV(w http.ResponseWriter, name string) *csv.Writer {
	h := w.Header()
	h.Set("Content-Type", "text/csv; charset=utf-8")
	h.Set("Content-Disposition", `attachment; filename="`+name+`"`)
	h.Set("Cache-Control", "no-store")
	return csv.NewWriter(w)
}

// flushCSV writes buffered rows to the client.
func flushCSV(cw *csv.Writer, w http.ResponseWriter) {
	cw.Flush()
	if f, ok := w.(http.Flusher); ok {
		f.Flush()
	}
}

func (s *Server) apiV2ResourcesCSV(w http.ResponseWriter, r *http.Request) {
	_, _, wi, ok := s.webScope(w, r)
	if !ok {
		return
	}
	kept, _, _, ok := wi.sortedResources(w, r)
	if !ok {
		return
	}
	cw := startCSV(w, "simplechange-resources-"+s.opt.Now().UTC().Format("20060102-150405")+".csv")
	_ = cw.Write(ResourcesCSVHeader)
	for n, rr := range kept {
		last := whoOf(&wi.changes[rr.Changes[0]])
		_ = cw.Write([]string{csvSafe(rr.Type), csvSafe(rr.TypeLabel), csvSafe(rr.Name), csvSafe(rr.ARN), csvSafe(rr.Subject), csvSafe(rr.Account),
			csvSafe(rr.Region), csvTime(rr.FirstSeen), csvTime(rr.LastChanged), csvSafe(rr.LastAction), csvSafe(last.Label), last.Kind,
			last.Confidence, strconv.Itoa(len(rr.Changes)), strconv.Itoa(rr.Unexplained), strconv.Itoa(rr.ClickOps), strconv.FormatBool(rr.Listed)})
		if n%csvFlushEvery == csvFlushEvery-1 {
			flushCSV(cw, w)
		}
	}
	flushCSV(cw, w)
}

func (s *Server) apiV2ChangesCSV(w http.ResponseWriter, r *http.Request) {
	_, _, wi, ok := s.webScope(w, r)
	if !ok {
		return
	}
	resOf := make(map[string]*webResource, len(wi.resources))
	for _, rr := range wi.resources {
		resOf[rr.Key] = rr
	}
	cw := startCSV(w, "simplechange-changes-"+s.opt.Now().UTC().Format("20060102-150405")+".csv")
	_ = cw.Write(ChangesCSVHeader)
	reasons := make([]string, 0, 3)
	for i := range wi.changes {
		c := &wi.changes[i]
		rr := resOf[c.EntityKey]
		who := whoOf(c)
		reasons = reasons[:0]
		for _, rs := range c.Reasons {
			reasons = append(reasons, string(rs))
		}
		slices.Sort(reasons)
		_ = cw.Write([]string{csvSafe(c.ID), csvTime(c.OccurredAt), csvSafe(c.Account), csvSafe(c.Region), csvSafe(rr.Type), csvSafe(rr.TypeLabel),
			csvSafe(c.Subject), csvSafe(c.ResourceARN), csvSafe(c.Action), csvSafe(c.SourceAction), csvSafe(who.Label), who.Kind, who.Confidence,
			strings.Join(reasons, ";"), strconv.FormatBool(c.Attribution.ClickOps), csvSafe(c.Text.Sentence)})
		if i%csvFlushEvery == csvFlushEvery-1 {
			flushCSV(cw, w)
		}
	}
	flushCSV(cw, w)
}
