package attrib

import (
	"bufio"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/LuD1161/SimpleChange/internal/cloudtrail"
	"github.com/LuD1161/SimpleChange/internal/normalize"
	"github.com/LuD1161/SimpleChange/internal/rules"
	"github.com/LuD1161/SimpleChange/internal/timeline"
)

// sidecar is the part of a fixture's expected-attribution file the engine
// is graded on (fixtures/README.md).
type sidecar struct {
	EventID string `json:"event_id"`
	Write   bool   `json:"write"`
	Actor   struct {
		Kind  string  `json:"kind"`
		Value *string `json:"value"`
	} `json:"actor"`
	Confidence    string   `json:"confidence"`
	ClickOps      bool     `json:"clickops"`
	PlannedInCode *bool    `json:"planned_in_code"`
	Via           []string `json:"via"`
}

// kindOf maps the generator's actor kinds onto the engine's.
var kindOf = map[string]ActorKind{
	"person": KindPerson, "repo": KindRepo, "aws_service": KindAutomation, "platform": KindAutomation,
	"root": KindRoot, "none": KindUnknown,
}

type fixture struct {
	name string
	rec  *cloudtrail.Record
	want sidecar
}

func readRecords(t *testing.T, path string) []*cloudtrail.Record {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	var out []*cloudtrail.Record
	keep := func(it cloudtrail.Item) error {
		if it.Record != nil {
			out = append(out, it.Record)
		}
		return nil
	}
	if strings.HasSuffix(path, ".jsonl") {
		err = cloudtrail.ReadJSONL(bufio.NewReader(f), keep)
	} else {
		err = cloudtrail.ReadDocument(bufio.NewReader(f), keep)
	}
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func fixtures(t *testing.T) []fixture {
	t.Helper()
	paths, err := filepath.Glob("../../fixtures/cloudtrail/*.json")
	if err != nil || len(paths) == 0 {
		t.Fatalf("no fixtures: %v", err)
	}
	var out []fixture
	for _, p := range paths {
		if strings.HasSuffix(p, ".expected.json") {
			continue
		}
		recs := readRecords(t, p)
		if len(recs) != 1 {
			t.Fatalf("%s: %d records", p, len(recs))
		}
		b, err := os.ReadFile(strings.TrimSuffix(p, ".json") + ".expected.json")
		if err != nil {
			t.Fatal(err)
		}
		var sc sidecar
		if err := json.Unmarshal(b, &sc); err != nil {
			t.Fatal(err)
		}
		out = append(out, fixture{name: strings.TrimSuffix(filepath.Base(p), ".json"), rec: recs[0], want: sc})
	}
	return out
}

// inputOf normalizes one record and builds the engine input: the actor,
// and the subjects when the record is a change.
func inputOf(t *testing.T, rs *rules.Set, rec *cloudtrail.Record) Input {
	t.Helper()
	n := &normalize.Normalizer{Rules: rs, Org: "test", Mode: timeline.ModeBackfill}
	rows, _ := n.Normalize(rec, "", time.Now())
	if len(rows) > 0 {
		return InputOf(rows)
	}
	a, _ := normalize.ActorOf(rec)
	return Input{Tenant: rec.RecipientAccountID, OccurredAt: rec.EventTime, Actor: a}
}

type setIndex map[string]string

func (s setIndex) Lookup(_, arn string) Managed {
	addr, ok := s[arn]
	return Managed{Known: true, InCode: ok, Address: addr}
}

// TestFixtureSidecars grades the engine on every expected-attribution
// sidecar (fixtures/README.md), with the context the sidecars assume: the
// records that issued two of the fixtures' sessions (testdata/context.jsonl),
// the owner tag of IAM user deploy-legacy, the platform's remediation role,
// and the managed resources the generator's Terraform state lists.
func TestFixtureSidecars(t *testing.T) {
	rs := rules.MustDefault()
	fs := fixtures(t)
	var sessions []timeline.Session
	all := append([]*cloudtrail.Record{}, readRecords(t, "testdata/context.jsonl")...)
	for _, f := range fs {
		all = append(all, f.rec)
	}
	for _, rec := range all {
		if s, ok := normalize.SessionOf(rec); ok {
			sessions = append(sessions, s)
		}
	}
	managed := setIndex{}
	for _, f := range fs {
		if f.want.ClickOps || (f.want.PlannedInCode != nil && *f.want.PlannedInCode) {
			for _, s := range inputOf(t, rs, f.rec).Subjects {
				managed[s] = "aws_resource." + f.name
			}
		}
	}
	tel := &Telemetry{}
	eng := New(Options{Sessions: sessions, Managed: managed, PlatformRoleARNs: []string{"arn:aws:iam::111111111111:role/remediation-bot"}, Tel: tel,
		Owners: OwnerMap{"arn:aws:iam::111111111111:user/deploy-legacy": "priya.sharma@example.com"}})
	for _, f := range fs {
		t.Run(f.name, func(t *testing.T) {
			in := inputOf(t, rs, f.rec)
			got := eng.Attribute(in)
			w := f.want
			if in.Write != w.Write {
				t.Errorf("write = %v, sidecar says %v", in.Write, w.Write)
			}
			value := ""
			if w.Actor.Value != nil {
				value = *w.Actor.Value
			}
			if got.ActorKind != kindOf[w.Actor.Kind] || got.Actor() != value || string(got.Confidence) != w.Confidence {
				t.Errorf("got %s %q %s (rule %s), want %s %q %s\nevidence: %q", got.ActorKind, got.Actor(), got.Confidence, got.Rule,
					w.Actor.Kind, value, w.Confidence, got.Evidence)
			}
			if got.ClickOpsManaged() != w.ClickOps {
				t.Errorf("clickops on code = %v, want %v", got.ClickOpsManaged(), w.ClickOps)
			}
			if w.PlannedInCode != nil && (got.PlannedInCode == Yes) != *w.PlannedInCode {
				t.Errorf("planned_in_code = %s, want %v", got.PlannedInCode, *w.PlannedInCode)
			}
			if len(w.Via) != len(got.Via) {
				t.Errorf("via = %q, want %q", got.Via, w.Via)
			}
			for i := range w.Via {
				if i < len(got.Via) && !strings.HasSuffix(got.Via[i], ":"+w.Via[i]) {
					t.Errorf("via[%d] = %q, want %q", i, got.Via[i], w.Via[i])
				}
			}
			if len(got.Evidence) == 0 {
				t.Error("no evidence")
			}
			if got.Attributed() == (got.Unattributed != "") {
				t.Errorf("unattributed reason %q on a result of kind %s", got.Unattributed, got.ActorKind)
			}
		})
	}
	if tel.Events.Load() != uint64(len(fs)) {
		t.Errorf("telemetry counted %d events, want %d", tel.Events.Load(), len(fs))
	}
}

// TestFixturesAlone: without the records that issued their sessions, the
// two fixtures that need them fall back to weaker evidence, never to a
// guess: the CI write names only the CI role (medium), and the chained
// write is unattributed.
func TestFixturesAlone(t *testing.T) {
	rs := rules.MustDefault()
	eng := New(Options{})
	for _, f := range fixtures(t) {
		got := eng.Attribute(inputOf(t, rs, f.rec))
		switch f.name {
		case "terraform_ci_role_write":
			if got.Rule != RuleCIRole || got.Confidence != Medium || got.ActorID != "arn:aws:iam::111111111111:role/github-actions-terraform" {
				t.Errorf("%s: %+v", f.name, got)
			}
			if got.PlannedInCode != Unknown || got.ManagedInCode != Unknown {
				t.Errorf("%s: without a state index planned and managed are unknown: %+v", f.name, got)
			}
		case "role_chaining_write":
			if got.Attributed() || got.Unattributed != ReasonSelfAssertedSession {
				t.Errorf("%s: %+v", f.name, got)
			}
		}
	}
}
