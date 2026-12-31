package attrib

import (
	"strings"
	"testing"
	"time"

	"github.com/LuD1161/SimpleChange/internal/store"
	"github.com/LuD1161/SimpleChange/internal/timeline"
)

func TestClassifyPrincipal(t *testing.T) {
	cases := []struct{ in, kind, norm string }{
		{"AKIAEXAMPLE000000001", PrincipalAccessKey, "AKIAEXAMPLE000000001"},
		{"ASIAEXAMPLE000000001", PrincipalAccessKey, "ASIAEXAMPLE000000001"},
		{"222222222222", PrincipalAccount, "222222222222"},
		{"arn:aws:sts::111111111111:assumed-role/deploy/carol", PrincipalSessionARN, "arn:aws:sts::111111111111:assumed-role/deploy/carol"},
		{"arn:aws:iam::111111111111:user/eng/build-bot", PrincipalIAMUser, "arn:aws:iam::111111111111:user/build-bot"},
		{"arn:aws:iam::111111111111:role/deploy", PrincipalRole, "arn:aws:iam::111111111111:role/deploy"},
	}
	for _, c := range cases {
		k, n, err := ClassifyPrincipal(c.in)
		if err != nil || k != c.kind || n != c.norm {
			t.Errorf("%s: %s %s %v, want %s %s", c.in, k, n, err, c.kind, c.norm)
		}
	}
	for _, bad := range []string{"", "carol", "arn:aws:s3:::bucket", "12345"} {
		if _, _, err := ClassifyPrincipal(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestParseManualActor(t *testing.T) {
	for in, want := range map[string]ActorKind{"person:carol@example.com": KindPerson, "repo:example-org/infra": KindRepo,
		"service:backup": KindAutomation, "automation:backup": KindAutomation} {
		k, id, err := ParseManualActor(in)
		if err != nil || k != want || id == "" {
			t.Errorf("%s: %s %s %v", in, k, id, err)
		}
	}
	for _, bad := range []string{"carol", "person:", "root:111111111111", "platform:x"} {
		if _, _, err := ParseManualActor(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

func manualRow(id int64, kind, principal, actorKind, actor string, setAt time.Time) store.ManualActor {
	return store.ManualActor{ID: id, PrincipalKind: kind, Principal: principal, ActorKind: actorKind, ActorID: actor,
		SetBy: "admin@example.com", SetAt: setAt, Reason: "test"}
}

const botARN = "arn:aws:iam::111111111111:user/build-bot"

func botCall(at time.Time) Input {
	return Input{OccurredAt: at, Write: true, Subjects: []string{"arn:aws:s3:::b"},
		Actor: timeline.Actor{Type: "IAMUser", SourceIdentity: botARN, AccessKeyID: "AKIABOT0000000000001", UserName: "build-bot"}}
}

// A range inside an answer: only calls in [From, To) take the row; the
// evidence starts with the row and keeps what the records said.
func TestManualRangeOverAnUnattributedAnswer(t *testing.T) {
	from, to := t0, t0.Add(24*time.Hour)
	r := manualRow(1, PrincipalIAMUser, botARN, "person", "carol@example.com", t0.Add(-time.Hour))
	r.From, r.To = from, to
	tel := &ManualTelemetry{}
	m := NewManualRows([]store.ManualActor{r}, tel)
	e := New(Options{})
	plain := e.Attribute(botCall(from))
	if plain.Attributed() {
		t.Fatalf("an IAM user with no owner is attributed: %+v", plain)
	}
	for _, c := range []struct {
		at   time.Time
		want bool
	}{{from.Add(-time.Second), false}, {from, true}, {to.Add(-time.Second), true}, {to, false}} {
		got := e.AttributeManual(botCall(c.at), m)
		if (got.Rule == RuleManual) != c.want {
			t.Errorf("at %s: rule %s, want manual %v", c.at, got.Rule, c.want)
		}
		if !c.want {
			continue
		}
		if got.ActorKind != KindPerson || got.ActorID != "carol@example.com" || got.Confidence != High || got.Unattributed != "" || len(got.Via) != 0 {
			t.Errorf("manual result %+v", got)
		}
		if !strings.HasPrefix(got.Evidence[0], "manual row 1 set by admin@example.com") {
			t.Errorf("first evidence %q", got.Evidence[0])
		}
		last := got.Evidence[len(got.Evidence)-1]
		if !strings.HasPrefix(last, "the records alone said: actor unknown") || !strings.Contains(last, ReasonIAMUserNoOwner) {
			t.Errorf("last evidence %q", last)
		}
		if got.Path != PathAPI {
			t.Errorf("path %s", got.Path)
		}
	}
	if n := tel.Snapshot()[PrincipalIAMUser]; n != 2 {
		t.Errorf("iam_user matches %d, want 2", n)
	}
}

// A row on an IAM user matches a role chain that started at that user (its
// name-only ARN among the answer's links), not only the user's own calls.
func TestManualIAMUserMatchesChainOrigin(t *testing.T) {
	m := NewManualRows([]store.ManualActor{manualRow(1, PrincipalIAMUser, botARN, "person", "carol@example.com", t0)}, nil)
	in := Input{OccurredAt: t0, Write: true, Actor: timeline.Actor{Type: "AssumedRole",
		SourceIdentity: "arn:aws:sts::111111111111:assumed-role/deploy/s1", IssuerARN: "arn:aws:iam::111111111111:role/deploy", AccessKeyID: "ASIAX"}}
	if got := New(Options{}).AttributeManual(in, m); got.Rule == RuleManual {
		t.Fatalf("matched without the chain origin: %+v", got)
	}
	// The session behind ASIAX was assumed by the user: the walk ends at
	// it, so the row applies.
	sess := timeline.Session{Tenant: "111111111111", EventID: "s1", Kind: timeline.SessionAssumeRole, AccessKeyID: "ASIAX",
		RoleARN: "arn:aws:iam::111111111111:role/deploy", SessionARN: "arn:aws:sts::111111111111:assumed-role/deploy/s1",
		IssuedAt: t0.Add(-time.Minute), Expires: t0.Add(time.Hour),
		Caller: timeline.Actor{Type: "IAMUser", SourceIdentity: "arn:aws:iam::111111111111:user/eng/build-bot", AccessKeyID: "AKIAEXAMPLEBOT000001"}}
	if got := New(Options{Sessions: []timeline.Session{sess}}).AttributeManual(in, m); got.Rule != RuleManual {
		t.Fatalf("chain origin not matched: %+v", got)
	}
}

// A CI actor overridden to a person loses the CI path; a person overridden
// to a repo gains it.
func TestManualFlagsFollowTheManualActor(t *testing.T) {
	ci := Input{OccurredAt: t0, Actor: ciCall("ASIACI", "GitHubActions"), Write: true, Subjects: []string{"arn:aws:s3:::b"}}
	e := New(Options{})
	if r := e.Attribute(ci); r.Path != PathCI {
		t.Fatalf("CI call path %s", r.Path)
	}
	person := NewManualRows([]store.ManualActor{manualRow(1, PrincipalRole, "arn:aws:iam::111111111111:role/ci", "person", "carol@example.com", t0)}, nil)
	if r := e.AttributeManual(ci, person); r.Rule != RuleManual || r.Path != PathAPI || r.PlannedInCode == Yes {
		t.Fatalf("person over CI: %+v", r)
	}
	repo := NewManualRows([]store.ManualActor{manualRow(1, PrincipalIAMUser, botARN, "repo", "example-org/infra", t0)}, nil)
	if r := e.AttributeManual(botCall(t0), repo); r.Rule != RuleManual || r.Path != PathCI || r.ActorKind != KindRepo {
		t.Fatalf("repo over a person: %+v", r)
	}
}

// Overlapping rows: the most specific principal wins, then the newest set
// at, then the higher id; a revoked row never matches.
func TestManualTieBreaks(t *testing.T) {
	in := botCall(t0)
	acct := manualRow(1, PrincipalAccount, "111111111111", "automation", "acct", t0)
	user := manualRow(2, PrincipalIAMUser, botARN, "person", "user@example.com", t0)
	key := manualRow(3, PrincipalAccessKey, "AKIABOT0000000000001", "person", "key@example.com", t0)
	e := New(Options{})
	pick := func(rows ...store.ManualActor) string {
		return e.AttributeManual(in, NewManualRows(rows, nil)).ActorID
	}
	if got := pick(acct, user, key); got != "key@example.com" {
		t.Errorf("most specific: %s", got)
	}
	if got := pick(acct, user); got != "user@example.com" {
		t.Errorf("user over account: %s", got)
	}
	newer := manualRow(4, PrincipalIAMUser, botARN, "person", "newer@example.com", t0.Add(time.Hour))
	if got := pick(newer, user); got != "newer@example.com" {
		t.Errorf("newest set at: %s", got)
	}
	sameTime := manualRow(5, PrincipalIAMUser, botARN, "person", "higher@example.com", t0)
	if got := pick(user, sameTime); got != "higher@example.com" {
		t.Errorf("higher id: %s", got)
	}
	revoked := key
	revoked.RevokedBy = "admin@example.com"
	if got := pick(user, revoked); got != "user@example.com" {
		t.Errorf("revoked row matched: %s", got)
	}
	if NewManualRows([]store.ManualActor{revoked}, nil).Len() != 0 {
		t.Error("revoked row kept")
	}
	var none *ManualRows
	if _, ok := none.Match(&in.Actor, t0, nil); ok || none.Len() != 0 {
		t.Error("nil rows matched")
	}
}

// A row over an attributed answer still wins, and session ARN and account
// principals match the record.
func TestManualOverAttributedAndOtherPrincipals(t *testing.T) {
	ci := Input{OccurredAt: t0, Actor: ciCall("ASIAENV", "GitHubActions"), Write: true}
	e := New(Options{Sessions: []timeline.Session{ghSession("ASIAENV", "repo:example-org/app:ref:refs/heads/main")}})
	if r := e.Attribute(ci); r.Rule != RuleGitHubOIDC {
		t.Fatalf("not attributed: %+v", r)
	}
	sess := NewManualRows([]store.ManualActor{manualRow(1, PrincipalSessionARN, ci.Actor.SourceIdentity, "person", "carol@example.com", t0)}, nil)
	if r := e.AttributeManual(ci, sess); r.Rule != RuleManual || r.ActorID != "carol@example.com" {
		t.Errorf("session ARN row: %+v", r)
	}
	acct := NewManualRows([]store.ManualActor{manualRow(1, PrincipalAccount, "111111111111", "automation", "backup", t0)}, nil)
	if r := e.AttributeManual(ci, acct); r.Rule != RuleManual || r.ActorKind != KindAutomation {
		t.Errorf("account row: %+v", r)
	}
	other := NewManualRows([]store.ManualActor{manualRow(1, PrincipalAccount, "222222222222", "automation", "backup", t0)}, nil)
	if r := e.AttributeManual(ci, other); r.Rule == RuleManual {
		t.Errorf("another account's row matched: %+v", r)
	}
}
