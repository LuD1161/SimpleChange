package harness

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/LuD1161/SimpleChange/internal/attrib"
	"github.com/LuD1161/SimpleChange/internal/ids"
	"github.com/LuD1161/SimpleChange/internal/rules"
	"github.com/LuD1161/SimpleChange/internal/tfstate"
	"github.com/LuD1161/SimpleChange/internal/timeline"
	"github.com/LuD1161/SimpleChange/internal/view"
)

// attribArgs is the attribution corpus: AWS only, every scenario that
// plants AWS records alone (the attribution cases and the change stories),
// with re-deliveries and late events, so sessions also arrive out of order.
var attribArgs = []string{
	"generate", "-n", "20000", "--seed", "3", "--end", "2026-11-01T00:00:00Z", "--sources", "aws=1", "--scenarios",
	"ci_terraform_apply,clickops_managed_resource,s3_bucket_made_public,cloudtrail_logging_disabled,iam_privilege_escalation," +
		"offboarded_user_active,unattributed_change,change_burst,platform_remediation,root_account_used,role_chaining," +
		"cross_account_role,saml_federation,federation_token,console_session_mfa,username_session,break_glass_used," +
		"ambiguous_iam_user,revoked_key_used,change.s3_bucket_recreated,change.same_second_policy," +
		"change.failed_and_interleaved,change.self_asserted_session",
	"--duplicates", "0.01", "--late", "0.02",
}

// DefaultAttribOut is where each attribution run's score line is appended,
// relative to the module root. Override with ATTRIBUTION_SCORE_OUT.
const DefaultAttribOut = "out/attribution-score.jsonl"

// label is the part of a SimpleEvents label row the attribution harness
// reads (SimpleEvents docs/label.schema.json).
type label struct {
	EventID     *string `json:"event_id"`
	Source      string  `json:"source"`
	Scenario    string  `json:"scenario"`
	Write       *bool   `json:"write"`
	Attribution *struct {
		Kind       string  `json:"kind"`
		Value      *string `json:"value"`
		Confidence string  `json:"confidence"`
	} `json:"attribution"`
	PlannedInCode *bool `json:"planned_in_code"`
	// ClickOpsOnCode is SimpleEvents' "clickops" label. The generator sets
	// it only for a console write to a Terraform-managed resource, so it is
	// scored against ClickOps on code (Result.ClickOpsManaged), not against
	// ClickOps itself, which is any console write.
	ClickOpsOnCode bool `json:"clickops"`
	Duplicate      bool `json:"duplicate"`
}

// truthKind maps SimpleEvents' attribution kinds onto the engine's.
var truthKind = map[string]attrib.ActorKind{
	"person": attrib.KindPerson, "repo": attrib.KindRepo, "aws_service": attrib.KindAutomation,
	"platform": attrib.KindPlatform, "ci_role": attrib.KindAutomation, "root": attrib.KindRoot, "none": attrib.KindUnknown,
}

// loadWorld reads the generator's world: IAM user owner tags, the platform
// role, and its Terraform states through the same index the CLI uses
// (accounts derived from the ARNs in each state).
func loadWorld(t *testing.T, dir string, tel *tfstate.Telemetry) (*tfstate.Index, attrib.OwnerMap, []string) {
	t.Helper()
	var w struct {
		RemediationRole string `json:"remediation_role"`
		IAMUsers        []struct {
			Name     string `json:"name"`
			OwnerTag string `json:"owner_tag"`
		} `json:"iam_users"`
		Accounts map[string]string `json:"aws_accounts"`
	}
	b, err := os.ReadFile(filepath.Join(dir, "world.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(b, &w); err != nil {
		t.Fatal(err)
	}
	owners := attrib.OwnerMap{}
	for _, u := range w.IAMUsers {
		for a := range w.Accounts {
			if u.OwnerTag != "" {
				owners["arn:aws:iam::"+a+":user/"+u.Name] = u.OwnerTag
			}
		}
	}
	paths, _ := filepath.Glob(filepath.Join(dir, "terraform", "*.tfstate"))
	var sources []tfstate.Source
	for _, p := range paths {
		sources = append(sources, tfstate.Source{Source: p})
	}
	idx, err := tfstate.Load(context.Background(), sources, tfstate.Options{Tel: tel})
	if err != nil {
		t.Fatal(err)
	}
	// The remediation role is registered by ARN, one per account of the
	// world (--platform-role).
	var platform []string
	for a := range w.Accounts {
		platform = append(platform, "arn:aws:iam::"+a+":role/"+w.RemediationRole)
	}
	slices.Sort(platform)
	return idx, owners, platform
}

// tally counts one class of results.
type tally struct {
	N       int `json:"n"`
	Correct int `json:"correct"`
}

func (c tally) rate() any {
	if c.N == 0 {
		return nil
	}
	return float64(c.Correct) / float64(c.N)
}

// flagScore is precision and recall of one flag.
type flagScore struct {
	TP, FP, FN int
}

func (f flagScore) metrics() map[string]any {
	m := map[string]any{"tp": f.TP, "fp": f.FP, "fn": f.FN, "precision": nil, "recall": nil}
	if f.TP+f.FP > 0 {
		m["precision"] = float64(f.TP) / float64(f.TP+f.FP)
	}
	if f.TP+f.FN > 0 {
		m["recall"] = float64(f.TP) / float64(f.TP+f.FN)
	}
	return m
}

// AttribLine is one attribution run in the score file.
type AttribLine struct {
	Schema        string                       `json:"schema"`
	RunID         string                       `json:"run_id"`
	At            time.Time                    `json:"at"`
	Commit        string                       `json:"commit"`
	SimpleEvents  string                       `json:"simple_events_version"`
	Normalizer    string                       `json:"normalizer_version"`
	GenerateArgs  []string                     `json:"generate_args"`
	Machine       map[string]any               `json:"machine"`
	Scope         string                       `json:"scope"`
	Scored        int                          `json:"scored_writes"`
	NoRow         int                          `json:"writes_without_row"`
	Engine        map[string]any               `json:"engine"`
	Before        map[string]any               `json:"before_m1_resolve"`
	PerRule       map[string]map[string]any    `json:"per_rule"`
	PerTruthKind  map[string]map[string]any    `json:"per_truth_kind"`
	ClickOps      map[string]any               `json:"clickops_on_code"`
	PlannedInCode map[string]any               `json:"planned_in_code"`
	Wrong         []string                     `json:"wrong_examples,omitempty"`
	OrderAgnostic bool                         `json:"arrival_order_independent"`
	Telemetry     map[string]map[string]uint64 `json:"telemetry"`
	Passed        bool                         `json:"passed"`
	Failures      []string                     `json:"failures"`
	// StoreBackend is the store attribution read: sqlite, jsonl or postgres.
	StoreBackend string `json:"store_backend"`
}

// TestAttributionTruth scores attribution against SimpleEvents' labels:
// per rule precision, per truth kind recall, the unattributed rate, and
// the ClickOps and planned-in-code flags. "Before" is the plain identity
// resolution (view.Resolve), the only answer to "who" SimpleChange gave
// before the engine. Gated: no event the truth leaves unattributed is
// attributed (no guessing), nothing is attributed to the wrong actor, and
// reversed input gives the same answers.
func TestAttributionTruth(t *testing.T) {
	bin := binary(t)
	dir := t.TempDir()
	events, labels, world := filepath.Join(dir, "events.jsonl"), filepath.Join(dir, "labels.jsonl"), filepath.Join(dir, "world")
	if out, err := exec.Command(bin, append(slices.Clone(attribArgs), "-o", events, "--labels", labels)...).CombinedOutput(); err != nil {
		t.Fatalf("generate: %v\n%s", err, out)
	}
	if out, err := exec.Command(bin, "world", "-o", world).CombinedOutput(); err != nil {
		t.Fatalf("world: %v\n%s", err, out)
	}
	tfTel := &tfstate.Telemetry{}
	idx, owners, platformRoles := loadWorld(t, world, tfTel)

	actors := map[string]timeline.Actor{}
	attribute := func(in string, r harnessRun) ([]attrib.Event, map[string]map[string]uint64) {
		runCLI(t, append([]string{"timeline", "ingest", "--telemetry", "off", "--in", in}, r.args()...)...)
		m := r.open(t)
		subjects, _ := m.Subjects(context.Background(), r.org)
		for _, s := range subjects {
			rows, _ := m.EntityRows(context.Background(), r.org, s)
			for i := range rows {
				actors[rows[i].SourceEventID] = rows[i].Actor
			}
		}
		tel := &attrib.Telemetry{}
		eng, err := attrib.NewForStore(context.Background(), m, r.org, attrib.Options{Managed: idx, Owners: owners, PlatformRoleARNs: platformRoles, Tel: tel})
		if err != nil {
			t.Fatal(err)
		}
		evs, err := attrib.AttributeStore(context.Background(), m, r.org, eng)
		if err != nil {
			t.Fatal(err)
		}
		return evs, tel.Snapshot()
	}
	evs, tel := attribute(events, newRun(dir, "a"))
	reversed := filepath.Join(dir, "reversed.jsonl")
	reverseLines(t, events, reversed)
	evsB, _ := attribute(reversed, newRun(dir, "b"))
	// On Postgres the two runs have orgs of their own, and every event
	// names its org: compare everything else.
	ja, _ := json.Marshal(withoutOrg(evs))
	jb, _ := json.Marshal(withoutOrg(evsB))
	orderAgnostic := bytes.Equal(ja, jb)

	pred := map[string]*attrib.Event{}
	for i := range evs {
		pred[evs[i].SourceEventID] = &evs[i]
	}

	lf, err := os.Open(labels)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = lf.Close() }()
	sc := bufio.NewScanner(lf)
	sc.Buffer(nil, 4<<20)
	seen := map[string]bool{}
	var (
		scored, noRow, unattributed, beforeAttributed, beforeCorrect, beforeConf int
		guesses, wrong, missed                                                   int
		confExact                                                                int
		perRule                                                                  = map[string]*tally{}
		perKind                                                                  = map[string]*tally{}
		beforeKind                                                               = map[string]*tally{}
		clickops, planned                                                        flagScore
		examples                                                                 []string
	)
	for sc.Scan() {
		var l label
		if err := json.Unmarshal(sc.Bytes(), &l); err != nil {
			t.Fatal(err)
		}
		if l.EventID == nil || l.Source != m1Source || l.Write == nil || !*l.Write || l.Attribution == nil || l.Duplicate || seen[*l.EventID] {
			continue
		}
		seen[*l.EventID] = true
		ev := pred[*l.EventID]
		if ev == nil || !ev.Write {
			noRow++
			continue
		}
		scored++
		r := &ev.Attribution
		wantKind := truthKind[l.Attribution.Kind]
		wantValue := ""
		if l.Attribution.Value != nil {
			wantValue = *l.Attribution.Value
		}
		ok := r.ActorKind == wantKind && r.Actor() == wantValue
		if ok && string(r.Confidence) == l.Attribution.Confidence {
			confExact++
		}
		if perRule[r.Rule] == nil {
			perRule[r.Rule] = &tally{}
		}
		if perKind[l.Attribution.Kind] == nil {
			perKind[l.Attribution.Kind], beforeKind[l.Attribution.Kind] = &tally{}, &tally{}
		}
		perRule[r.Rule].N++
		perKind[l.Attribution.Kind].N++
		if ok {
			perRule[r.Rule].Correct++
			perKind[l.Attribution.Kind].Correct++
		}
		switch {
		case !r.Attributed():
			unattributed++
			if wantKind != attrib.KindUnknown {
				missed++
			}
		case wantKind == attrib.KindUnknown:
			guesses++
		case !ok:
			wrong++
		}
		if !ok && len(examples) < 20 {
			examples = append(examples, fmt.Sprintf("%s %s %s: got %s %q %s (%s %s), want %s %q %s", l.Scenario, ev.SourceAction, ev.SourceEventID,
				r.ActorKind, r.Actor(), r.Confidence, r.Rule, r.Unattributed, l.Attribution.Kind, wantValue, l.Attribution.Confidence))
		}
		// Before: what the plain identity resolution said about the same actor.
		a := actors[ev.SourceEventID]
		bKind, bValue, bConf := m1Resolve(&a)
		if bKind != attrib.KindUnknown {
			beforeAttributed++
		}
		if bKind == wantKind && bValue == wantValue {
			beforeCorrect++
			beforeKind[l.Attribution.Kind].Correct++
			if bConf == l.Attribution.Confidence {
				beforeConf++
			}
		}
		beforeKind[l.Attribution.Kind].N++
		count := func(f *flagScore, got, want bool) {
			switch {
			case got && want:
				f.TP++
			case got:
				f.FP++
			case want:
				f.FN++
			}
		}
		count(&clickops, r.ClickOpsManaged(), l.ClickOpsOnCode)
		count(&planned, r.PlannedInCode == attrib.Yes, l.PlannedInCode != nil && *l.PlannedInCode)
	}
	if err := sc.Err(); err != nil {
		t.Fatal(err)
	}
	if scored == 0 {
		t.Fatal("no labelled AWS writes scored")
	}
	share := func(n int) float64 { return float64(n) / float64(scored) }
	line := AttribLine{StoreBackend: backendName(),
		Schema: "simple-change.attribution-score.v1", RunID: ids.New(), At: time.Now().UTC(), Commit: gitDescribe(moduleRoot(t)),
		Normalizer: rules.MustDefault().NormalizerVersion, GenerateArgs: attribArgs,
		Machine: map[string]any{"goos": runtime.GOOS, "goarch": runtime.GOARCH, "cpus": runtime.NumCPU(), "go": runtime.Version()},
		Scope:   "labelled successful AWS writes (write true, not a duplicate delivery), one per event id",
		Scored:  scored, NoRow: noRow,
		Engine: map[string]any{
			"actor_correct":     share(sum(perKind)),
			"unattributed_rate": share(unattributed), "unattributed_truth_names_someone": missed,
			"attributed_truth_none": guesses, "wrong_actor": wrong, "confidence_exact": share(confExact),
		},
		Before: map[string]any{
			"attributed_rate": share(beforeAttributed), "unattributed_rate": share(scored - beforeAttributed),
			"actor_correct": share(beforeCorrect), "confidence_exact": share(beforeConf),
		},
		PerRule: map[string]map[string]any{}, PerTruthKind: map[string]map[string]any{},
		ClickOps: clickops.metrics(), PlannedInCode: planned.metrics(), Wrong: examples,
		OrderAgnostic: orderAgnostic, Telemetry: tel,
	}
	line.Telemetry["terraform_state"] = tfTel.Snapshot()
	for rule, c := range perRule {
		line.PerRule[rule] = map[string]any{"predicted": c.N, "correct": c.Correct, "precision": c.rate()}
	}
	for k, c := range perKind {
		line.PerTruthKind[k] = map[string]any{"truth": c.N, "correct": c.Correct, "recall": c.rate(),
			"before_correct": beforeKind[k].Correct, "before_recall": beforeKind[k].rate()}
	}
	if guesses > 0 {
		line.Failures = append(line.Failures, fmt.Sprintf("attributed_truth_none=%d (a guess)", guesses))
	}
	if wrong > 0 {
		line.Failures = append(line.Failures, fmt.Sprintf("wrong_actor=%d", wrong))
	}
	if !orderAgnostic {
		line.Failures = append(line.Failures, "reversed input gave different attributions")
	}
	if clickops.FP > 0 {
		line.Failures = append(line.Failures, fmt.Sprintf("clickops false positives=%d", clickops.FP))
	}
	if planned.FP > 0 {
		line.Failures = append(line.Failures, fmt.Sprintf("planned_in_code false positives=%d", planned.FP))
	}
	line.Passed = len(line.Failures) == 0
	if v, err := exec.Command(bin, "version").Output(); err == nil {
		line.SimpleEvents = strings.TrimSpace(string(v))
	}
	out := os.Getenv("ATTRIBUTION_SCORE_OUT")
	if out == "" {
		out = filepath.Join(moduleRoot(t), DefaultAttribOut)
	}
	if err := appendJSON(out, line); err != nil {
		t.Fatal(err)
	}
	pretty, _ := json.MarshalIndent(line, "", "  ")
	t.Logf("score line appended to %s\n%s", out, pretty)
	if !line.Passed {
		t.Errorf("gates failed: %s", strings.Join(line.Failures, "; "))
	}
}

func sum(m map[string]*tally) int {
	n := 0
	for _, c := range m {
		n += c.Correct
	}
	return n
}

// m1Resolve is what the plain identity resolution (view.Resolve, the only
// answer to "who" before the engine) said about an actor: a person key for
// an Identity Center session with onBehalfOf (no email), a low suggestion
// from a session name, the root user, an AWS service, or nobody.
func m1Resolve(a *timeline.Actor) (attrib.ActorKind, string, string) {
	r := view.Resolve(a)
	switch r.Kind {
	case "person":
		return attrib.KindPerson, r.PersonKey, r.Confidence
	case "person_suggestion":
		return attrib.KindPerson, r.Suggestion, r.Confidence
	case "root":
		parts := strings.Split(a.SourceIdentity, ":")
		if len(parts) > 4 {
			return attrib.KindRoot, parts[4], "high"
		}
	case "aws_service":
		return attrib.KindAutomation, a.SourceIdentity, "high"
	}
	return attrib.KindUnknown, "", "none"
}

func appendJSON(path string, v any) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644)
	if err != nil {
		return err
	}
	b, err := json.Marshal(v)
	if err == nil {
		_, err = f.Write(append(b, '\n'))
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	return err
}

// withoutOrg returns a copy of evs with the org id cleared.
func withoutOrg(evs []attrib.Event) []attrib.Event {
	out := slices.Clone(evs)
	for i := range out {
		out[i].OrgID = ""
	}
	return out
}
