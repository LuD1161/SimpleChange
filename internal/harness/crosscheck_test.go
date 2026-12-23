package harness

// The declared-truth cross-check. SimpleEvents declares, per API call, the
// timeline row a successful call writes: the `change:` effect of the action
// in its provider schemas (sources/<provider>/schema/v<N>/schema.yaml):
// the entity it changes, the verb (create, update or delete), and for an
// update the changed path and its op. SimpleChange has a rule per call
// (internal/rules/aws_cloudtrail.json). TestDeclaredChangeEffects compares
// the two call by call, so a disagreement fails before any scoring run,
// instead of surfacing as scattered row errors in a scored corpus.
//
// The schemas are read from the source of the SimpleEvents build under
// test: SIMPLE_EVENTS_SRC_DIR when set, otherwise the module source the
// binary was built from (`go install` records its version, and `go mod
// download` finds it in the module cache, where `go install` left it).

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"debug/buildinfo"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/LuD1161/SimpleChange/internal/ids"
	"github.com/LuD1161/SimpleChange/internal/rules"
	"github.com/LuD1161/SimpleChange/internal/timeline"
)

// simpleEventsModule is SimpleEvents' Go module path.
const simpleEventsModule = "github.com/LuD1161/SimpleEvents"

// awsProvider is the provider schema whose calls SimpleChange reads.
const awsProvider = "aws"

// DefaultCrossCheckOut is where each cross-check run's record is appended,
// relative to the module root. Override with CROSSCHECK_OUT.
const DefaultCrossCheckOut = "out/truth-crosscheck.jsonl"

// declaredEffect is one action's `change:` effect in a provider schema.
type declaredEffect struct {
	Provider string `json:"provider"`
	// SchemaAction is the action's name in the schema (aws.s3.PutBucketAcl).
	SchemaAction string `json:"schema_action"`
	// EventSource and EventName are the call as a CloudTrail record names it.
	EventSource string `json:"event_source"`
	EventName   string `json:"event_name"`
	// Field is the action field or created key that names the entity, and
	// EntityType its type in the schema (aws.s3.bucket).
	Field      string `json:"field"`
	EntityType string `json:"entity_type"`
	Action     string `json:"action"`
	Path       string `json:"path,omitempty"`
	Op         string `json:"op,omitempty"`
}

// schemaFile is one provider schema read, for the record.
type schemaFile struct {
	Path     string `json:"path"`
	Provider string `json:"provider"`
	SHA256   string `json:"sha256"`
	Declared int    `json:"declared"`
}

var (
	schemaProviderRe = regexp.MustCompile(`^provider:\s*([A-Za-z0-9_]+)\s*$`)
	// An action starts on a line indented by exactly two spaces.
	schemaActionRe = regexp.MustCompile(`^  ([A-Za-z0-9_.]+):\s*(.*)$`)
	schemaChangeRe = regexp.MustCompile(`\bchange:\s*\{([^{}]*)\}`)
	schemaCatalog  = regexp.MustCompile(`\bcatalog:\s*([^,{}\s]+)`)
)

// readDeclared reads every provider schema under a SimpleEvents source tree
// and returns the declared change effects, sorted by provider and action.
// It is a reader for the schemas' flow style only. To fail loudly rather
// than read too little when that style changes, every line that mentions
// `change:` outside a comment must yield one effect, and every effect must
// name a field the action types.
func readDeclared(srcDir string) ([]declaredEffect, []schemaFile, error) {
	paths, err := filepath.Glob(filepath.Join(srcDir, "sources", "*", "schema", "v*", "schema.yaml"))
	if err != nil {
		return nil, nil, err
	}
	sort.Strings(paths)
	var all []declaredEffect
	var files []schemaFile
	for _, p := range paths {
		b, err := os.ReadFile(p)
		if err != nil {
			return nil, nil, err
		}
		effects, provider, err := parseSchema(b)
		if err != nil {
			return nil, nil, fmt.Errorf("%s: %w", p, err)
		}
		sum := sha256.Sum256(b)
		rel, _ := filepath.Rel(srcDir, p)
		files = append(files, schemaFile{Path: filepath.ToSlash(rel), Provider: provider, SHA256: hex.EncodeToString(sum[:]), Declared: len(effects)})
		all = append(all, effects...)
	}
	sort.SliceStable(all, func(i, j int) bool {
		if all[i].Provider != all[j].Provider {
			return all[i].Provider < all[j].Provider
		}
		return all[i].SchemaAction < all[j].SchemaAction
	})
	return all, files, nil
}

// parseSchema returns one schema file's declared effects and its provider.
func parseSchema(b []byte) ([]declaredEffect, string, error) {
	var provider string
	type block struct {
		name string
		line int
		text strings.Builder
	}
	var blocks []*block
	var cur *block
	inActions := false
	mentions := 0
	sc := bufio.NewScanner(bytes.NewReader(b))
	sc.Buffer(nil, 1<<20)
	for n := 1; sc.Scan(); n++ {
		line := sc.Text()
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		if strings.Contains(line, "change:") {
			mentions++
		}
		if m := schemaProviderRe.FindStringSubmatch(line); m != nil {
			provider = m[1]
			continue
		}
		if line[0] != ' ' { // a top-level key ends the actions section
			inActions = trimmed == "actions:"
			cur = nil
			continue
		}
		if !inActions {
			continue
		}
		if m := schemaActionRe.FindStringSubmatch(line); m != nil {
			cur = &block{name: m[1], line: n}
			cur.text.WriteString(m[2])
			blocks = append(blocks, cur)
			continue
		}
		if cur != nil {
			cur.text.WriteString(" " + trimmed)
		}
	}
	if err := sc.Err(); err != nil {
		return nil, "", err
	}
	if provider == "" {
		return nil, "", fmt.Errorf("no provider: line")
	}
	var out []declaredEffect
	for _, bl := range blocks {
		text := bl.text.String()
		for _, m := range schemaChangeRe.FindAllStringSubmatch(text, -1) {
			e, err := effectOf(provider, bl.name, text, m[1])
			if err != nil {
				return nil, "", fmt.Errorf("action %s (line %d): %w", bl.name, bl.line, err)
			}
			out = append(out, e)
		}
	}
	if len(out) != mentions {
		return nil, "", fmt.Errorf("%d lines mention change: but %d change effects were read; the schema's layout changed, so teach parseSchema the new one", mentions, len(out))
	}
	return out, provider, nil
}

// effectOf builds one declared effect from an action's text and the body of
// its change: mapping.
func effectOf(provider, action, text, body string) (declaredEffect, error) {
	e := declaredEffect{Provider: provider, SchemaAction: action}
	for _, kv := range strings.Split(body, ",") {
		k, v, ok := strings.Cut(kv, ":")
		if !ok {
			return e, fmt.Errorf("change: %q is not key: value", strings.TrimSpace(kv))
		}
		k, v = strings.TrimSpace(k), strings.Trim(strings.TrimSpace(v), `"'`)
		switch k {
		case "entity":
			e.Field = v
		case "action":
			e.Action = v
		case "path":
			e.Path = v
		case "op":
			e.Op = v
		default:
			return e, fmt.Errorf("change: has key %q, which this cross-check does not know", k)
		}
	}
	if e.Field == "" || e.Action == "" {
		return e, fmt.Errorf("change: needs entity and action")
	}
	typ := regexp.MustCompile(`(?:^|[{,\s])` + regexp.QuoteMeta(e.Field) + `:\s*\{type:\s*([A-Za-z0-9_.]+)`).FindStringSubmatch(text)
	if typ == nil {
		return e, fmt.Errorf("change: names %q, which the action does not type in fields or creates", e.Field)
	}
	e.EntityType = typ[1]
	e.EventName = action[strings.LastIndex(action, ".")+1:]
	if c := schemaCatalog.FindStringSubmatch(text); c != nil {
		e.EventName = c[1][strings.LastIndex(c[1], "/")+1:]
	}
	if provider == awsProvider {
		// aws.<service>.<Call>: the call's eventSource is <service>.amazonaws.com.
		if parts := strings.Split(action, "."); len(parts) == 3 {
			e.EventSource = parts[1] + ".amazonaws.com"
		}
	}
	return e, nil
}

// Cross-check outcomes, per declared call.
const (
	ccMatch      = "match"
	ccMismatch   = "mismatch"
	ccNoRule     = "missing_in_simplechange" // SimpleEvents declares it, SimpleChange has no rule
	ccOutOfScope = "out_of_scope"            // a provider SimpleChange does not read
)

// ccResult is the cross-check of one declared call.
type ccResult struct {
	declaredEffect
	// SimpleChange's side, as compared.
	SCEntityType string   `json:"simplechange_entity_type,omitempty"`
	SCAction     string   `json:"simplechange_action,omitempty"`
	SCChanges    []string `json:"simplechange_changes,omitempty"` // path/op of the row's unconditional changes
	Outcome      string   `json:"outcome"`
	Diffs        []string `json:"diffs,omitempty"`
}

// scEntityType is the SimpleChange entity type for a SimpleEvents AWS type:
// aws.s3.bucket is s3_bucket.
func scEntityType(seType string) string {
	return strings.ReplaceAll(strings.TrimPrefix(seType, awsProvider+"."), ".", "_")
}

func normOp(op string) string {
	if op == "" {
		return timeline.OpSet
	}
	return op
}

// crossCheck compares each declared effect with SimpleChange's rule for the
// same call. Only rows a successful call writes are compared (failed_only
// rows record attempts, which a declared effect does not describe). The
// row must have the declared entity type and verb; a declared path and op
// must be one of its changes, and every change it makes unconditionally
// must be the declared one. Conditional changes (a `when` on the change)
// are allowed beyond the declaration: they apply to some records only, as
// a canned ACL given with CreateBucket.
func crossCheck(set *rules.Set, declared []declaredEffect) []ccResult {
	out := make([]ccResult, 0, len(declared))
	for _, d := range declared {
		r := ccResult{declaredEffect: d}
		if d.Provider != awsProvider {
			r.Outcome = ccOutOfScope
			out = append(out, r)
			continue
		}
		ev := set.Lookup(d.EventSource, d.EventName)
		if ev == nil || !ev.Change {
			r.Outcome = ccNoRule
			if ev != nil {
				r.Diffs = append(r.Diffs, "SimpleChange rule says the call is not a change")
			}
			out = append(out, r)
			continue
		}
		want := scEntityType(d.EntityType)
		var row *rules.Row
		var types []string
		for _, rw := range ev.Rows {
			if rw.FailedOnly {
				continue
			}
			types = append(types, rw.EntityType)
			if rw.EntityType == want && row == nil {
				row = rw
			}
		}
		if row == nil {
			r.Outcome = ccMismatch
			r.SCEntityType = strings.Join(types, ",")
			r.Diffs = append(r.Diffs, fmt.Sprintf("subject type: SimpleEvents %s (%s), SimpleChange %s", d.EntityType, want, r.SCEntityType))
			out = append(out, r)
			continue
		}
		r.SCEntityType = row.EntityType
		r.SCAction = ev.Action
		if row.Action != "" {
			r.SCAction = row.Action
		}
		if r.SCAction != d.Action {
			r.Diffs = append(r.Diffs, fmt.Sprintf("action: SimpleEvents %s, SimpleChange %s", d.Action, r.SCAction))
		}
		found := d.Path == ""
		for _, c := range row.Changes {
			po := c.Path + "/" + normOp(c.Op)
			if c.When == nil {
				r.SCChanges = append(r.SCChanges, po)
			}
			if d.Path == "" {
				continue
			}
			if c.Path == d.Path {
				found = true
				if normOp(c.Op) != normOp(d.Op) {
					r.Diffs = append(r.Diffs, fmt.Sprintf("op on %s: SimpleEvents %s, SimpleChange %s", d.Path, normOp(d.Op), normOp(c.Op)))
				}
			} else if c.When == nil {
				r.Diffs = append(r.Diffs, fmt.Sprintf("path: SimpleChange also changes %s, which SimpleEvents does not declare", c.Path))
			}
		}
		if d.Path == "" && len(r.SCChanges) > 0 {
			r.Diffs = append(r.Diffs, fmt.Sprintf("path: SimpleEvents declares none, SimpleChange changes %s", strings.Join(r.SCChanges, ",")))
		}
		if !found {
			r.Diffs = append(r.Diffs, fmt.Sprintf("path: SimpleEvents %s, SimpleChange has no change on it", d.Path))
		}
		r.Outcome = ccMatch
		if len(r.Diffs) > 0 {
			r.Outcome = ccMismatch
		}
		out = append(out, r)
	}
	return out
}

// ccCounts are the cross-check's totals, for the record and the log.
type ccCounts struct {
	Declared        int            `json:"declared"`
	Compared        int            `json:"compared"`
	Matched         int            `json:"matched"`
	Mismatched      int            `json:"mismatched"`
	MissingInSC     int            `json:"missing_in_simplechange"`
	OutOfScope      map[string]int `json:"out_of_scope_by_provider"`
	RulesUndeclared int            `json:"simplechange_rules_not_declared"` // change rules with no declaration: not compared, not a failure
}

func countCrossCheck(set *rules.Set, res []ccResult) ccCounts {
	c := ccCounts{Declared: len(res), OutOfScope: map[string]int{}}
	declared := map[[2]string]bool{}
	for _, r := range res {
		switch r.Outcome {
		case ccOutOfScope:
			c.OutOfScope[r.Provider]++
			continue
		case ccMatch:
			c.Matched++
		case ccMismatch:
			c.Mismatched++
		case ccNoRule:
			c.MissingInSC++
		}
		c.Compared++
		declared[[2]string{r.EventSource, r.EventName}] = true
	}
	for _, ev := range set.Events {
		if ev.Change && !declared[[2]string{ev.EventSource, ev.EventName}] {
			c.RulesUndeclared++
		}
	}
	return c
}

// byProvider renders per-provider counts as gcp:50,okta:3, or 0.
func byProvider(m map[string]int) string {
	if len(m) == 0 {
		return "0"
	}
	var parts []string
	for _, k := range sortedKeys(m) {
		parts = append(parts, fmt.Sprintf("%s:%d", k, m[k]))
	}
	return strings.Join(parts, ",")
}

// ccTable renders the per-call table.
func ccTable(res []ccResult) string {
	var b strings.Builder
	fmt.Fprintf(&b, "%-26s %-38s %-28s %-8s %-30s %s\n", "outcome", "call", "subject type (SE -> SC)", "action", "path/op", "diffs")
	for _, r := range res {
		if r.Outcome == ccOutOfScope {
			continue
		}
		po := "-"
		if r.Path != "" {
			po = r.Path + "/" + normOp(r.Op)
		}
		l := fmt.Sprintf("%-26s %-38s %-28s %-8s %-30s %s", r.Outcome, r.EventSource+" "+r.EventName,
			r.EntityType+" -> "+r.SCEntityType, r.Action, po, strings.Join(r.Diffs, "; "))
		b.WriteString(strings.TrimRight(l, " ") + "\n")
	}
	return b.String()
}

// CrossCheckLine is one cross-check run's record in the output file.
type CrossCheckLine struct {
	Schema       string         `json:"schema"`
	RunID        string         `json:"run_id"`
	At           time.Time      `json:"at"`
	Commit       string         `json:"commit"`
	SimpleEvents string         `json:"simple_events_version"`
	Source       string         `json:"simple_events_source"`
	Schemas      []schemaFile   `json:"schemas"`
	Normalizer   string         `json:"normalizer_version"`
	Machine      map[string]any `json:"machine"`
	Passed       bool           `json:"passed"`
	Counts       ccCounts       `json:"counts"`
	Calls        []ccResult     `json:"calls"`
	Seconds      float64        `json:"seconds"`
}

// simpleEventsSource finds the source tree of the SimpleEvents build under
// test: SIMPLE_EVENTS_SRC_DIR, else the module version recorded in the
// binary, fetched (in practice, found in the module cache) with `go mod
// download`. It returns "" and a reason when neither works.
func simpleEventsSource(bin string) (string, string) {
	if d := os.Getenv("SIMPLE_EVENTS_SRC_DIR"); d != "" {
		return d, ""
	}
	bi, err := buildinfo.ReadFile(bin)
	if err != nil {
		return "", fmt.Sprintf("cannot read the build info of %s: %v", bin, err)
	}
	if bi.Main.Path != simpleEventsModule || bi.Main.Version == "" || bi.Main.Version == "(devel)" {
		return "", fmt.Sprintf("%s records no released module version (main module %q, version %q); set SIMPLE_EVENTS_SRC_DIR to the source it was built from", bin, bi.Main.Path, bi.Main.Version)
	}
	cmd := exec.Command("go", "mod", "download", "-json", simpleEventsModule+"@"+bi.Main.Version)
	cmd.Dir = os.TempDir() // outside this module, so its go.mod and go.sum stay untouched
	out, err := cmd.Output()
	if err != nil {
		return "", fmt.Sprintf("go mod download %s@%s: %v", simpleEventsModule, bi.Main.Version, err)
	}
	var m struct{ Dir string }
	if err := json.Unmarshal(out, &m); err != nil || m.Dir == "" {
		return "", fmt.Sprintf("go mod download %s@%s gave no source directory", simpleEventsModule, bi.Main.Version)
	}
	return m.Dir, ""
}

// hasScenarioLanguage reports whether a build has provider schemas at all
// (the scenario language, `scenarios check`). Builds before it, such as
// v0.2.0 and v0.3.1, declare nothing to compare.
func hasScenarioLanguage(bin string) bool {
	return exec.Command(bin, "scenarios", "check", "--list").Run() == nil
}

func TestDeclaredChangeEffects(t *testing.T) {
	bin := binary(t)
	start := time.Now()
	src, why := simpleEventsSource(bin)
	if src == "" {
		t.Fatalf("declared-truth cross-check: cannot find the SimpleEvents source: %s", why)
	}
	declared, files, err := readDeclared(src)
	if err != nil {
		t.Fatalf("declared-truth cross-check: %v", err)
	}
	if len(files) == 0 {
		if hasScenarioLanguage(bin) {
			t.Fatalf("declared-truth cross-check: %s has provider schemas, but none were found under %s/sources/*/schema", bin, src)
		}
		t.Skipf("declared-truth cross-check: not applicable: this SimpleEvents build predates provider schemas, so it declares no change effects")
	}
	set := rules.MustDefault()
	res := crossCheck(set, declared)
	counts := countCrossCheck(set, res)
	seVersion, _ := exec.Command(bin, "version").Output()
	line := CrossCheckLine{
		Schema: "simple-change.truth-crosscheck.v1", RunID: ids.New(), At: time.Now().UTC(),
		Commit: gitDescribe(moduleRoot(t)), SimpleEvents: strings.TrimSpace(string(seVersion)), Source: src,
		Schemas: files, Normalizer: set.NormalizerVersion,
		Machine: map[string]any{"goos": runtime.GOOS, "goarch": runtime.GOARCH, "cpus": runtime.NumCPU(), "go": runtime.Version()},
		Passed:  counts.Mismatched == 0 && counts.MissingInSC == 0,
		Counts:  counts, Calls: res, Seconds: time.Since(start).Seconds(),
	}
	out := os.Getenv("CROSSCHECK_OUT")
	if out == "" {
		out = filepath.Join(moduleRoot(t), DefaultCrossCheckOut)
	}
	if err := appendJSON(out, line); err != nil {
		t.Fatal(err)
	}
	t.Logf("cross-check record appended to %s", out)
	t.Logf("declared-truth cross-check: SimpleEvents %s, schemas from %s", line.SimpleEvents, src)
	for _, l := range strings.Split(strings.TrimRight(ccTable(res), "\n"), "\n") {
		t.Logf("crosscheck| %s", l)
	}
	t.Logf("crosscheck| declared=%d compared=%d matched=%d mismatched=%d missing_in_simplechange=%d out_of_scope=%s simplechange_rules_not_declared=%d",
		counts.Declared, counts.Compared, counts.Matched, counts.Mismatched, counts.MissingInSC, byProvider(counts.OutOfScope), counts.RulesUndeclared)
	if !line.Passed {
		var bad []string
		for _, r := range res {
			if r.Outcome == ccMismatch || r.Outcome == ccNoRule {
				bad = append(bad, r.EventName+": "+r.Outcome+" "+strings.Join(r.Diffs, "; "))
			}
		}
		t.Errorf("declared truth and SimpleChange rules disagree on %d of %d calls:\n  %s", counts.Mismatched+counts.MissingInSC, counts.Compared, strings.Join(bad, "\n  "))
	}
	if counts.Compared == 0 {
		t.Errorf("declared-truth cross-check compared no calls: the AWS schema declares no change effects, or none were read")
	}
}
