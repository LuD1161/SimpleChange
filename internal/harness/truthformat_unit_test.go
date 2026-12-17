package harness

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func mustRows(t *testing.T, lines ...string) ([]timelineRow, [][]byte) {
	t.Helper()
	p := filepath.Join(t.TempDir(), "rows.jsonl")
	if err := os.WriteFile(p, []byte(strings.Join(lines, "\n")+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	rows, raws, err := readRows(p)
	if err != nil {
		t.Fatal(err)
	}
	return rows, raws
}

// Synthetic rows in each format: a bucket that existed before the window,
// two policy writes in one second, and an Identity Center actor link.
const (
	tPre  = `{"source":"aws.cloudtrail","source_event_id":"e1","subject":"b","entity_key":"aws:b","occurred_at":"2026-10-01T00:00:00Z","action":"update","incarnation":"pre-window","actor":{"raw_identity":"r","entity_key":"person:p"}}`
	tTieA = `{"source":"aws.cloudtrail","source_event_id":"e2","subject":"b","entity_key":"aws:b","occurred_at":"2026-10-02T00:00:00Z","action":"update","incarnation":"pre-window","changed":[{"path":"bucketPolicy","known":true,"before_known":true,"before_from":"e3"}],"flags":["order_ambiguous"]}`
	tTieB = `{"source":"aws.cloudtrail","source_event_id":"e3","subject":"b","entity_key":"aws:b","occurred_at":"2026-10-02T00:00:00Z","action":"update","incarnation":"pre-window","changed":[{"path":"bucketPolicy","known":true,"before_known":true,"before_from":"e1"}],"flags":["order_ambiguous"]}`

	pPre  = `{"source_event_id":"e1","subject":"b","entity_key":"aws:b","occurred_at":"2026-10-01T00:00:00Z","incarnation":"unknown-start:2026-10-01T00:00:00Z","actor":{"raw_identity":"r"}}`
	pTieA = `{"source_event_id":"e2","subject":"b","entity_key":"aws:b","occurred_at":"2026-10-02T00:00:00Z","incarnation":"unknown-start:2026-10-01T00:00:00Z","changed":[{"path":"bucketPolicy","known":true,"before_known":false,"before_candidates":["e1","e3"]}]}`
	pTieB = `{"source_event_id":"e3","subject":"b","entity_key":"aws:b","occurred_at":"2026-10-02T00:00:00Z","incarnation":"unknown-start:2026-10-01T00:00:00Z","changed":[{"path":"bucketPolicy","known":true,"before_known":false,"before_candidates":["e1","e2"]}]}`
)

func TestDetectFormat(t *testing.T) {
	old, _ := mustRows(t, tPre, tTieA, tTieB)
	if got := detectFormat(old); got != formatRelease020 {
		t.Errorf("v0.2.0 truth detected as %s", got)
	}
	cur, _ := mustRows(t, pPre, pTieA, pTieB)
	if got := detectFormat(cur); got != formatIdentityContext {
		t.Errorf("identity-context truth detected as %s", got)
	}
	// Two adds of one path in one second commute: a known before there is
	// right in every format and must not mark the truth as v0.2.0.
	adds, _ := mustRows(t,
		`{"source_event_id":"a1","subject":"r","entity_key":"aws:r","occurred_at":"2026-10-02T00:00:00Z","changed":[{"path":"attachedPolicies","op":"add","before_known":true,"before_from":"a0"}],"flags":["order_ambiguous"]}`,
		`{"source_event_id":"a2","subject":"r","entity_key":"aws:r","occurred_at":"2026-10-02T00:00:00Z","changed":[{"path":"attachedPolicies","op":"add","before_known":true,"before_from":"a1"}],"flags":["order_ambiguous"]}`)
	if got := detectFormat(adds); got != formatIdentityContext {
		t.Errorf("commuting adds detected as %s", got)
	}
	// A declared format wins over the row heuristics, and an unknown one is
	// reported rather than guessed.
	declared, _ := mustRows(t, strings.Replace(tPre, `{`, `{"truth_format":"timeline-truth/2",`, 1))
	if got := detectFormat(declared); got != formatIdentityContext {
		t.Errorf("timeline-truth/2 detected as %s", got)
	}
	future, _ := mustRows(t, strings.Replace(pPre, `{`, `{"truth_format":"timeline-truth/9",`, 1))
	if got := detectFormat(future); got != formatUnknownPrefix+"timeline-truth/9" {
		t.Errorf("unknown truth_format detected as %s", got)
	}
}

func TestLegacyExplain(t *testing.T) {
	truth, _ := mustRows(t, tPre, tTieA, tTieB)
	preds, _ := mustRows(t, pPre, pTieA, pTieB)
	got := legacyExplain(truth, preds, map[string]bool{})
	if want := (explained{Incarnation: 3, Before: 2, ActorsMissing: 1}); got != want {
		t.Fatalf("explained %+v, want %+v", got, want)
	}
	// With Identity Center context in the record, a missing link is a real
	// miss, not a truth defect.
	if got := legacyExplain(truth, preds, map[string]bool{"e1": true}); got.ActorsMissing != 0 {
		t.Errorf("link with onBehalfOf counted as explained")
	}
	// An unknown-start id at the wrong row is a real incarnation error.
	wrong, _ := mustRows(t, strings.Replace(pPre, "unknown-start:2026-10-01", "unknown-start:2026-10-05", 1))
	if got := legacyExplain(truth, wrong, nil); got.Incarnation != 0 {
		t.Errorf("wrong unknown-start counted as explained")
	}
}

func TestLegacyVerdict(t *testing.T) {
	e := explained{Incarnation: 9, Before: 6, ActorsMissing: 45}
	fails := []string{"incarnation_errors = 9 is over 0", "before_errors = 6 is over 0", "actor_links_missing = 45 is over 0"}
	m := map[string]float64{"incarnation_errors": 9, "before_errors": 6, "actor_links_missing": 45}
	if left := legacyVerdict(fails, m, e); len(left) != 0 {
		t.Errorf("explained run failed: %v", left)
	}
	m["actor_links_missing"] = 46
	if left := legacyVerdict(fails, m, e); len(left) != 1 || !strings.Contains(left[0], "explain 45") {
		t.Errorf("one unexplained missing link: %v", left)
	}
	if left := legacyVerdict(append(fails, "missed = 1 is over 0"), map[string]float64{"incarnation_errors": 9, "before_errors": 6, "actor_links_missing": 45}, e); len(left) != 1 || left[0] != "missed = 1 is over 0" {
		t.Errorf("other gates must still fail: %v", left)
	}
}

func TestCheckKnownFields(t *testing.T) {
	_, raws := mustRows(t, tPre, tTieA)
	if f := checkKnownFields(raws); f != "" {
		t.Errorf("known rows flagged: %s", f)
	}
	// related (ADR-0002 rule 4: an access key's user) and changed[].after (a key's new status) are known fields
	_, raws = mustRows(t, strings.Replace(tPre, `"action"`, `"related":["aws:user/example"],"action"`, 1),
		strings.Replace(tTieA, `"path":`, `"after":"Inactive","path":`, 1))
	if f := checkKnownFields(raws); f != "" {
		t.Errorf("related or after flagged: %s", f)
	}
	for _, c := range []struct{ row, want string }{
		{strings.Replace(tPre, `"action"`, `"confidence":"high","action"`, 1), `field "confidence"`},
		{strings.Replace(tTieA, `"known":true`, `"known":true,"before_hint":"x"`, 1), "changed[].before_hint"},
		{strings.Replace(tPre, `"raw_identity":"r"`, `"raw_identity":"r","via":"x"`, 1), "actor.via"},
		{strings.Replace(tPre, `"pre-window"`, `"gap-start:2026-10-01T00:00:00Z"`, 1), "incarnation"},
	} {
		_, raws := mustRows(t, c.row)
		if f := checkKnownFields(raws); !strings.Contains(f, c.want) {
			t.Errorf("got %q, want it to name %s", f, c.want)
		}
	}
}

func TestIdentityContext(t *testing.T) {
	p := filepath.Join(t.TempDir(), "events.jsonl")
	lines := strings.Join([]string{
		`{"eventID":"e1","userIdentity":{"type":"AssumedRole","onBehalfOf":{"userId":"u-1","identityStoreArn":"arn:aws:identitystore::111111111111:identitystore/d-1111111111"}}}`,
		`{"eventID":"e2","userIdentity":{"type":"AssumedRole"}}`,
		`{"eventID":`, // poison
		`{"actor":{"id":"okta"}}`,
	}, "\n")
	if err := os.WriteFile(p, []byte(lines+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	got, err := identityContext(p, map[string]bool{"e1": true, "e2": true})
	if err != nil {
		t.Fatal(err)
	}
	if !got["e1"] || got["e2"] {
		t.Errorf("identity context %v", got)
	}
}

func TestKnownIncarnationID(t *testing.T) {
	for s, want := range map[string]bool{"": true, "pre-window": true, "2026-10-01T00:00:00Z": true,
		"unknown-start:" + time.Date(2026, 10, 1, 0, 0, 0, 0, time.UTC).Format(time.RFC3339): true, "later": false} {
		if knownIncarnationID(s) != want {
			t.Errorf("knownIncarnationID(%q) != %v", s, want)
		}
	}
}
