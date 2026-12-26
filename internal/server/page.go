package server

import (
	"bytes"
	"embed"
	"encoding/json"
	"fmt"
	"html/template"
	"io/fs"
	"maps"
	"math"
	"net/http"
	"net/url"
	"slices"
	"time"

	"github.com/LuD1161/SimpleChange/internal/identity"
	"github.com/LuD1161/SimpleChange/internal/normalize"
	"github.com/LuD1161/SimpleChange/internal/rules"
	"github.com/LuD1161/SimpleChange/internal/unexplained"
)

// The brand files in static/ are copies of docs/brand, made by go generate
// and checked byte for byte by a test: the logo is never redrawn here.
//
//go:generate cp ../../docs/brand/logo-light.svg ../../docs/brand/logo-dark.svg ../../docs/brand/icon.svg static/

//go:embed static
var staticFS embed.FS

//go:embed page.html.tmpl
var pageSrc string

//go:embed changes.html.tmpl
var changesSrc string

//go:embed change.html.tmpl
var changeSrc string

// identityKinds say, in brackets after a caller, what kind of principal the
// record names (identity.Kind*).
var identityKinds = map[string]string{
	identity.KindAssumedRole:   "a session of an IAM role",
	identity.KindIAMUser:       "an IAM user",
	identity.KindRoot:          "the account root user",
	identity.KindFederatedUser: "a federated user",
	identity.KindAWSService:    "an AWS service",
	identity.KindAWSAccount:    "an AWS account, whose own CloudTrail shows who acted",
}

var reasonLabels = map[unexplained.Reason]string{
	unexplained.ReasonClickOps:      "Made in the console",
	unexplained.ReasonUnattributed:  "Nobody linked",
	unexplained.ReasonLowConfidence: "Weak link",
}

// dropReasonLabels say, after a count, why writes made no change
// (normalize.DropReasons).
var dropReasonLabels = map[string]string{
	normalize.DropFailed:          "failed, so they changed nothing",
	normalize.DropReadOnlyUnknown: "have no rule and a record that does not say whether the call was a write (no readOnly flag)",
	normalize.DropServiceEvent:    "are AWS service events with no rule: AWS acted, not a caller",
	normalize.DropNoRow:           "succeeded, but no resource could be named from the record",
	normalize.DropNoRuleOff:       "have no rule, and this rule set keeps no rows for such calls",
}

var funcs = template.FuncMap{
	"pct": func(f float64) string { return fmt.Sprintf("%.0f%%", math.Floor(f*100)) },
	"pctp": func(f *float64) string {
		if f == nil {
			return "n/a"
		}
		return fmt.Sprintf("%.0f%%", math.Round(*f*100))
	},
	"width": func(f float64) string { return fmt.Sprintf("%.1f", math.Max(0, math.Min(1, f))*100) },
	"utc":   func(t any) string { return timeOf(t).UTC().Format(unexplained.TimeLayout) },
	"date":  func(t any) string { return timeOf(t).UTC().Format(time.DateOnly) },
	"ago":   func(any) string { return "" }, // replaced per request with the request's clock
	// replaced per request with a lookup in the org's store
	"requests": func(string) ([]rules.Request, error) { return nil, nil },
	"jsonText": func(m json.RawMessage) string { return string(m) },
	"reason":   func(r unexplained.Reason) string { return reasonLabels[r] },
	"dropReason": func(r string) string {
		if l, ok := dropReasonLabels[r]; ok {
			return l
		}
		return "made no change (" + r + ")"
	},
	"dur": func(ms *int64) string {
		if ms == nil {
			return ""
		}
		return (time.Duration(*ms) * time.Millisecond).Round(time.Second).String()
	},
	"kind": func(k string) string { return identityKinds[k] },
}

var (
	pageTmpl    = template.Must(template.Must(template.New("page").Funcs(funcs).Parse(pageSrc)).Parse(changeSrc))
	changesTmpl = template.Must(template.Must(template.New("changes").Funcs(funcs).Parse(changesSrc)).Parse(changeSrc))
)

// pageData is what the template renders.
type pageData struct {
	Resp      *UnexplainedResponse
	Now       time.Time
	Refresh   int
	Reasons   []unexplained.Reason
	Checked   map[unexplained.Reason]bool
	NotInCode bool
	FromDate  string
	ToDate    string
	NextURL   string
	Regions   int
	Days      int
	Labels    map[unexplained.Reason]string
	Fast      bool // time to first insight met the target
	// DropReasons orders the not-stored reasons, then any the page has no
	// label for.
	DropReasons []string
}

func (s *Server) pageUnexplained(w http.ResponseWriter, r *http.Request) {
	org, ok := s.scope(w, r)
	if !ok {
		return
	}
	resp, c, code, err := s.list(r, org)
	if err != nil {
		s.badPage(w, code, err)
		return
	}
	now := s.opt.Now()
	d := pageData{Resp: resp, Now: now, Reasons: unexplained.Reasons, Checked: map[unexplained.Reason]bool{},
		NotInCode: resp.Filters.ManagedInCode == unexplained.No, Regions: len(resp.Progress.Backfill.Regions),
		Days: s.opt.BackfillDays, Labels: reasonLabels}
	for _, rs := range resp.Filters.Reasons {
		d.Checked[rs] = true
	}
	d.DropReasons = slices.Clone(normalize.DropReasons)
	for _, k := range slices.Sorted(maps.Keys(resp.Progress.NotStored.Reasons)) {
		if !slices.Contains(d.DropReasons, k) {
			d.DropReasons = append(d.DropReasons, k)
		}
	}
	if resp.Partial {
		d.Refresh = RefreshSeconds
	}
	if f := resp.Filters.From; f != nil {
		d.FromDate = f.Format(time.DateOnly)
	}
	if t := resp.Filters.To; t != nil {
		// A date in `to` means "through that day".
		d.ToDate = t.Add(-24 * time.Hour).Format(time.DateOnly)
	}
	if ms := resp.Progress.Onboarding.TimeToFirstInsightMS; ms != nil {
		d.Fast = *ms <= resp.Progress.Onboarding.TargetMS
	}
	if resp.NextCursor != "" {
		q := r.URL.Query()
		q.Set("cursor", resp.NextCursor)
		d.NextURL = (&url.URL{Path: "/classic/unexplained", RawQuery: q.Encode()}).String()
	}
	if s.render(w, r, org, pageTmpl, now, &d) {
		s.noteShown(org, "page", c, len(resp.Groups))
	}
}

// render executes a page template with the request's clock and writes it.
func (s *Server) render(w http.ResponseWriter, r *http.Request, org string, t *template.Template, now time.Time, data any) bool {
	tmpl, err := t.Clone()
	if err != nil {
		s.fail(w, http.StatusInternalServerError, err)
		return false
	}
	st, _ := s.opt.Source.Current()
	tmpl.Funcs(template.FuncMap{
		"ago":      func(t any) string { return unexplained.Ago(now, timeOf(t)) },
		"requests": func(id string) ([]rules.Request, error) { return requestsOf(r.Context(), st, org, id) },
	})
	var buf bytes.Buffer
	if err := tmpl.Execute(&buf, data); err != nil {
		s.fail(w, http.StatusInternalServerError, err)
		return false
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write(buf.Bytes())
	return true
}

// changesData is what the changes template renders.
type changesData struct {
	Resp     *ChangesResponse
	Title    string
	FromDate string
	ToDate   string
	NextURL  string
}

func (s *Server) pageChanges(w http.ResponseWriter, r *http.Request) {
	org, ok := s.scope(w, r)
	if !ok {
		return
	}
	resp, code, err := s.changes(r, org)
	if err != nil {
		s.badPage(w, code, err)
		return
	}
	d := changesData{Resp: resp, Title: "All changes"}
	switch f := resp.Filters; {
	case f.Identity != "" && f.Resource != "":
		d.Title = "Changes by " + f.Identity + " to " + f.Resource
	case f.Identity != "":
		d.Title = "Changes by " + f.Identity
	case f.Resource != "":
		d.Title = "Changes to " + f.Resource
	}
	if f := resp.Filters.From; f != nil {
		d.FromDate = f.Format(time.DateOnly)
	}
	if t := resp.Filters.To; t != nil {
		d.ToDate = t.Add(-24 * time.Hour).Format(time.DateOnly)
	}
	if resp.NextCursor != "" {
		q := r.URL.Query()
		q.Set("cursor", resp.NextCursor)
		d.NextURL = (&url.URL{Path: "/classic/changes", RawQuery: q.Encode()}).String()
	}
	s.render(w, r, org, changesTmpl, s.opt.Now(), &d)
}

// badPage answers a page request that failed.
func (s *Server) badPage(w http.ResponseWriter, code int, err error) {
	if code >= 500 {
		s.opt.Log.Error("page failed", "err", err)
		err = fmt.Errorf("internal error")
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(code)
	_, _ = fmt.Fprintf(w, "Bad request: %v\n", err)
}

var staticTypes = map[string]string{".svg": "image/svg+xml", ".css": "text/css; charset=utf-8"}

func serveStatic(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("file")
	b, err := fs.ReadFile(staticFS, "static/"+name)
	ext := ""
	if i := len(name) - 4; i >= 0 {
		ext = name[i:]
	}
	ct, known := staticTypes[ext]
	if err != nil || !known {
		writeError(w, http.StatusNotFound, "not found")
		return
	}
	w.Header().Set("Content-Type", ct)
	w.Header().Set("Cache-Control", "public, max-age=3600")
	_, _ = w.Write(b)
}

// timeOf accepts a time or a pointer to one (nil is the zero time).
func timeOf(v any) time.Time {
	switch t := v.(type) {
	case time.Time:
		return t
	case *time.Time:
		if t != nil {
			return *t
		}
	}
	return time.Time{}
}
