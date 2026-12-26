package cli

import (
	"bytes"
	"encoding/json"
	"fmt"

	"github.com/LuD1161/SimpleChange/internal/telemetry"
	"github.com/LuD1161/SimpleChange/internal/view"
)

// rawJSON is one record as timeline raw --json prints it: the same fields
// as the API's RawRecord.
type rawJSON struct {
	Source     string `json:"source"`
	Tenant     string `json:"source_tenant"`
	OccurredAt string `json:"occurred_at"`
	RawRef     string `json:"raw_ref,omitempty"`
	Bytes      int    `json:"bytes"`
	Truncated  bool   `json:"truncated"`
	Unredacted bool   `json:"unredacted,omitempty"`
	// Summary and Unavailable: the full record could not be read back, and
	// why.
	Summary     bool            `json:"summary"`
	Unavailable string          `json:"unavailable,omitempty"`
	Record      json.RawMessage `json:"record"`
}

func runRaw(e *env, o any) (err error) {
	opts := o.(*rawOpts)
	if opts.event == "" {
		return usageError{"--event is required"}
	}
	tel := newReadTel(&opts.common)
	if tel != nil {
		e.rawReads = &telemetry.RawReads{}
	}
	defer func() { e.writeTelemetry(&opts.common, "", nil, tel, err) }()
	st, closeStore, err := e.openStore(&opts.common)
	if err != nil {
		return err
	}
	defer closeStore()
	recs, err := st.RawRecords(e.ctx, opts.org, opts.event)
	if err != nil {
		return err
	}
	if len(recs) == 0 {
		return fmt.Errorf("no CloudTrail record is kept for event %s in org %s: records are kept only for events that became changes, from this version on (re-read the input to keep them for older ones)", safe(opts.event), safe(opts.org))
	}
	why := make([]string, len(recs))
	full := e.rawReader(&opts.common)
	for i := range recs {
		recs[i], why[i] = e.fullRecord(e.ctx, full, recs[i])
	}
	if opts.json {
		out := struct {
			Org     string    `json:"org_id"`
			ID      string    `json:"id"`
			Records []rawJSON `json:"records"`
		}{Org: opts.org, ID: opts.event}
		for i, r := range recs {
			out.Records = append(out.Records, rawJSON{Source: r.Key.Source, Tenant: r.Key.Tenant, OccurredAt: view.FormatTime(r.OccurredAt),
				RawRef: r.RawRef, Bytes: r.Bytes, Truncated: r.Truncated, Summary: r.Summary, Unredacted: r.Unredacted, Unavailable: why[i], Record: r.Record})
		}
		enc := json.NewEncoder(e.stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(out)
	}
	for i, r := range recs {
		if i > 0 {
			_, _ = fmt.Fprintln(e.stdout)
		}
		from := r.RawRef
		if from == "" {
			from = "not recorded"
		}
		redaction := "secrets replaced"
		if r.Unredacted {
			redaction = "UNREDACTED: stored with --no-redact, secrets as logged"
		}
		_, _ = fmt.Fprintf(e.stdout, "# event %s  account %s  at %s\n# read from %s  (%d bytes, %s)\n", safe(r.Key.EventID), safe(r.Key.Tenant), view.FormatTime(r.OccurredAt), safe(from), r.Bytes, redaction)
		if r.Truncated {
			_, _ = fmt.Fprintln(e.stdout, "# longer than the stored limit: only its small top-level fields were kept (see simplechange_truncated)")
		}
		if r.Summary {
			_, _ = fmt.Fprintf(e.stdout, "# this is the stored summary, not the full record: %s\n", why[i])
		}
		var b bytes.Buffer
		if json.Indent(&b, r.Record, "", "  ") != nil {
			b.Reset()
			b.Write(r.Record)
		}
		b.WriteByte('\n')
		_, _ = e.stdout.Write(b.Bytes())
	}
	return nil
}
