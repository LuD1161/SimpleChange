package attrib

import (
	"bytes"
	"context"
	"errors"
	"reflect"
	"strings"
	"testing"

	"github.com/LuD1161/SimpleChange/internal/store"
	"github.com/LuD1161/SimpleChange/internal/timeline"
)

type readyFake struct {
	ok  bool
	why string
	err error
}

func (f readyFake) Ready(context.Context, string, string) (bool, string, error) {
	return f.ok, f.why, f.err
}

func TestChooseRead(t *testing.T) {
	ctx := context.Background()
	tel := &ReadTelemetry{}
	var errb bytes.Buffer
	m, err := ChooseRead(ctx, readyFake{ok: true}, "o", "c1:x", &errb, tel)
	if err != nil || !m.Stored || errb.Len() != 0 {
		t.Fatalf("ready: %+v %v %q", m, err, errb.String())
	}
	m, err = ChooseRead(ctx, readyFake{why: "stored answers were worked out under another --owners or --platform-role"}, "o", "c1:y", &errb, tel)
	if err != nil || m.Stored || !strings.Contains(errb.String(), "full engine, not stored answers: stored answers were worked out under another") {
		t.Fatalf("config changed: %+v %v %q", m, err, errb.String())
	}
	errb.Reset()
	if m, _ = ChooseRead(ctx, nil, "o", "c1:x", &errb, tel); m.Stored || !strings.Contains(errb.String(), "keeps no attribution answers") {
		t.Fatalf("no source: %+v %q", m, errb.String())
	}
	if _, err = ChooseRead(ctx, readyFake{err: errors.New("disk")}, "o", "c1:x", nil, tel); err == nil {
		t.Fatal("store error hidden")
	}
	if s := tel.Snapshot(); s["attr_read_stored"] != 1 || s["attr_read_full_engine"] != 2 {
		t.Fatalf("telemetry %v", s)
	}
}

type stateIndex map[string]bool

func (x stateIndex) Lookup(_, arn string) Managed {
	return Managed{Known: true, InCode: x[arn], Address: "aws_s3_bucket.b"}
}

// Item 4 of the trigger table: Terraform state feeds only flags, worked
// out at read. The same stored actor part read under a new state gives the
// new managed and planned-in-code answers with no reopen, and equals what
// the full engine says under that state.
func TestTerraformStateChangesOutputWithoutReopen(t *testing.T) {
	sessions := []timeline.Session{ghSession("ASIATF", "repo:example-org/infra:ref:refs/heads/main")}
	in := Input{Tenant: "111111111111", OccurredAt: t0, Actor: ciCall("ASIATF", "GitHubActions"), Write: true, Subjects: []string{"arn:aws:s3:::b"}}

	// The stored actor part, worked out once with no state at all.
	writer := New(Options{Sessions: sessions})
	part, si := writer.actorPart(&in)

	for _, tc := range []struct {
		name    string
		idx     ManagedIndex
		managed Tri
	}{
		{"no state", NoState{}, Unknown},
		{"state without the bucket", stateIndex{}, No},
		{"state with the bucket", stateIndex{"arn:aws:s3:::b": true}, Yes},
	} {
		reader := New(Options{Sessions: sessions, Managed: tc.idx})
		got := reader.FinishStored(part, si, in, nil, nil)
		if got.ManagedInCode != tc.managed {
			t.Errorf("%s: managed %s, want %s", tc.name, got.ManagedInCode, tc.managed)
		}
		if want := reader.Attribute(in); !reflect.DeepEqual(got, want) {
			t.Errorf("%s: stored read differs from the full engine:\n got %+v\nwant %+v", tc.name, got, want)
		}
	}
	if got := New(Options{Managed: stateIndex{"arn:aws:s3:::b": true}}).FinishStored(part, si, in, nil, nil); got.PlannedInCode != Yes {
		t.Errorf("repo write to a managed bucket: planned %s", got.PlannedInCode)
	}
}

// A manual row applied over a stored actor part reads the same as one
// applied by the full engine.
func TestFinishStoredAppliesManualRows(t *testing.T) {
	in := botCall(t0)
	m := NewManualRows([]store.ManualActor{manualRow(1, PrincipalIAMUser, botARN, "person", "carol@example.com", t0)}, nil)
	e := New(Options{})
	part, si := e.actorPart(&in)
	got := e.FinishStored(part, si, in, m, nil)
	if want := e.AttributeManual(in, m, nil); !reflect.DeepEqual(got, want) || got.Rule != RuleManual {
		t.Fatalf("stored %+v\nfull %+v", got, want)
	}
}
