package harness

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/LuD1161/SimpleChange/internal/rules"
)

// These tests need no SimpleEvents build: they read the synthetic schemas
// in testdata/se-src, and they check that a changed verb on either side
// fails the cross-check (the task's mutation checks, kept as tests).

const fixtureSrc = "testdata/se-src"

func TestReadDeclaredFixture(t *testing.T) {
	got, files, err := readDeclared(fixtureSrc)
	if err != nil {
		t.Fatal(err)
	}
	if len(files) != 2 || files[0].Provider != "aws" || files[0].Declared != 4 || files[1].Provider != "gcp" || files[1].Declared != 1 {
		t.Fatalf("files = %+v", files)
	}
	want := []declaredEffect{
		{Provider: "aws", SchemaAction: "aws.iam.AttachRolePolicy", EventSource: "iam.amazonaws.com", EventName: "AttachRolePolicy", Field: "role", EntityType: "aws.iam.role", Action: "update", Path: "attachedPolicies", Op: "add"},
		{Provider: "aws", SchemaAction: "aws.s3.CreateBucket", EventSource: "s3.amazonaws.com", EventName: "CreateBucket", Field: "bucket", EntityType: "aws.s3.bucket", Action: "create"},
		{Provider: "aws", SchemaAction: "aws.s3.DeleteBucket", EventSource: "s3.amazonaws.com", EventName: "DeleteBucket", Field: "bucket", EntityType: "aws.s3.bucket", Action: "delete"},
		{Provider: "aws", SchemaAction: "aws.s3.PutBucketTagging", EventSource: "s3.amazonaws.com", EventName: "PutBucketTagging", Field: "bucket", EntityType: "aws.s3.bucket", Action: "update", Path: "Tagging"},
		{Provider: "gcp", SchemaAction: "gcp.compute.networks.insert", EventName: "insert", Field: "network", EntityType: "gcp.compute.network", Action: "create"},
	}
	// The GCP catalog name has no slash, so the event name is the whole of it.
	want[4].EventName = "v1.compute.networks.insert"
	if len(got) != len(want) {
		t.Fatalf("got %d effects, want %d: %+v", len(got), len(want), got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("effect %d:\n got %+v\nwant %+v", i, got[i], want[i])
		}
	}
}

func TestCrossCheckFixtureMatches(t *testing.T) {
	declared, _, err := readDeclared(fixtureSrc)
	if err != nil {
		t.Fatal(err)
	}
	set := rules.MustDefault()
	res := crossCheck(set, declared)
	c := countCrossCheck(set, res)
	if c.Compared != 4 || c.Matched != 4 || c.Mismatched != 0 || c.MissingInSC != 0 || c.OutOfScope["gcp"] != 1 {
		t.Fatalf("counts = %+v\n%s", c, ccTable(res))
	}
	if c.RulesUndeclared == 0 {
		t.Error("rules not declared should be counted")
	}
	if !strings.Contains(ccTable(res), "s3.amazonaws.com CreateBucket") || strings.Contains(ccTable(res), "networks.insert") {
		t.Errorf("table:\n%s", ccTable(res))
	}
}

// copySchemas copies the fixture tree to a temp dir with edit applied to
// the AWS schema, as the mutation checks do to a copy of SimpleEvents'.
func copySchemas(t *testing.T, edit func(string) string) string {
	t.Helper()
	dst := t.TempDir()
	for _, p := range []string{"sources/aws/schema/v1/schema.yaml", "sources/gcp/schema/v1/schema.yaml"} {
		b, err := os.ReadFile(filepath.Join(fixtureSrc, p))
		if err != nil {
			t.Fatal(err)
		}
		s := string(b)
		if strings.HasPrefix(p, "sources/aws/") {
			s = edit(s)
		}
		if err := os.MkdirAll(filepath.Dir(filepath.Join(dst, p)), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dst, p), []byte(s), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return dst
}

func replaceOnce(t *testing.T, s, old, repl string) string {
	t.Helper()
	if strings.Count(s, old) != 1 {
		t.Fatalf("%q occurs %d times", old, strings.Count(s, old))
	}
	return strings.Replace(s, old, repl, 1)
}

// mutateRules loads the built-in rule set with edit applied to one call's
// rule, as a changed rule in aws_cloudtrail.json would be.
func mutateRules(t *testing.T, eventName string, edit func(ev map[string]any)) *rules.Set {
	t.Helper()
	b, err := os.ReadFile("../rules/aws_cloudtrail.json")
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(b, &doc); err != nil {
		t.Fatal(err)
	}
	found := false
	for _, e := range doc["events"].([]any) {
		ev := e.(map[string]any)
		if ev["event_name"] == eventName {
			edit(ev)
			found = true
		}
	}
	if !found {
		t.Fatalf("no rule for %s", eventName)
	}
	out, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	set, err := rules.Load(out)
	if err != nil {
		t.Fatalf("mutated rule set does not load: %v", err)
	}
	return set
}

func TestCrossCheckMutations(t *testing.T) {
	cases := []struct {
		name     string
		schema   func(*testing.T, string) string // SimpleEvents side, nil: unchanged
		rules    func(*testing.T) *rules.Set     // SimpleChange side, nil: built-in
		call     string
		outcome  string
		diffPart string
	}{
		{name: "SimpleEvents verb delete->update", call: "DeleteBucket", outcome: ccMismatch, diffPart: "action: SimpleEvents update, SimpleChange delete",
			schema: func(t *testing.T, s string) string {
				return replaceOnce(t, s, "change: {entity: bucket, action: delete}", "change: {entity: bucket, action: update}")
			}},
		{name: "SimpleChange verb delete->update", call: "DeleteBucket", outcome: ccMismatch, diffPart: "action: SimpleEvents delete, SimpleChange update",
			rules: func(t *testing.T) *rules.Set {
				return mutateRules(t, "DeleteBucket", func(ev map[string]any) { ev["action"] = "update" })
			}},
		{name: "SimpleEvents op add->remove", call: "AttachRolePolicy", outcome: ccMismatch, diffPart: "op on attachedPolicies: SimpleEvents remove, SimpleChange add",
			schema: func(t *testing.T, s string) string {
				return replaceOnce(t, s, "path: attachedPolicies, op: add", "path: attachedPolicies, op: remove")
			}},
		{name: "SimpleEvents path", call: "PutBucketTagging", outcome: ccMismatch, diffPart: "path: SimpleEvents tags, SimpleChange has no change on it",
			schema: func(t *testing.T, s string) string {
				return replaceOnce(t, s, "path: Tagging}", "path: tags}")
			}},
		{name: "SimpleChange row type", call: "PutBucketTagging", outcome: ccMismatch, diffPart: "subject type: SimpleEvents aws.s3.bucket (s3_bucket), SimpleChange iam_role",
			rules: func(t *testing.T) *rules.Set {
				return mutateRules(t, "PutBucketTagging", func(ev map[string]any) {
					ev["rows"].([]any)[0].(map[string]any)["entity_type"] = "iam_role"
				})
			}},
		{name: "SimpleChange not a change", call: "CreateBucket", outcome: ccNoRule, diffPart: "not a change",
			rules: func(t *testing.T) *rules.Set {
				return mutateRules(t, "CreateBucket", func(ev map[string]any) {
					ev["change"] = false
					delete(ev, "action")
					delete(ev, "rows")
					ev["why"] = "mutation"
				})
			}},
		{name: "SimpleEvents call SimpleChange has no rule", call: "PutBucketTaggingX", outcome: ccNoRule,
			schema: func(t *testing.T, s string) string {
				return replaceOnce(t, s, "AwsApiCall/PutBucketTagging", "AwsApiCall/PutBucketTaggingX")
			}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			src := fixtureSrc
			if tc.schema != nil {
				src = copySchemas(t, func(s string) string { return tc.schema(t, s) })
			}
			set := rules.MustDefault()
			if tc.rules != nil {
				set = tc.rules(t)
			}
			declared, _, err := readDeclared(src)
			if err != nil {
				t.Fatal(err)
			}
			res := crossCheck(set, declared)
			c := countCrossCheck(set, res)
			if c.Mismatched+c.MissingInSC != 1 {
				t.Fatalf("want exactly one failing call, counts %+v\n%s", c, ccTable(res))
			}
			for _, r := range res {
				if r.EventName != tc.call {
					continue
				}
				if r.Outcome != tc.outcome || !strings.Contains(strings.Join(r.Diffs, "; "), tc.diffPart) {
					t.Fatalf("%s: outcome %s diffs %q, want %s containing %q", tc.call, r.Outcome, r.Diffs, tc.outcome, tc.diffPart)
				}
				return
			}
			t.Fatalf("no result for %s", tc.call)
		})
	}
}

func TestParseSchemaLayoutGuard(t *testing.T) {
	for name, body := range map[string]string{
		"block-style change":     "provider: aws\nactions:\n  aws.s3.DeleteBucket:\n    catalog: AwsApiCall/DeleteBucket\n    change:\n      entity: bucket\n",
		"change outside actions": "provider: aws\nvisibility:\n  change: {entity: bucket, action: update}\nactions:\n  aws.s3.ListBuckets: {catalog: AwsApiCall/ListBuckets}\n",
		"untyped entity":         "provider: aws\nactions:\n  aws.s3.DeleteBucket:\n    {catalog: AwsApiCall/DeleteBucket, change: {entity: bucket, action: delete}}\n",
		"unknown key":            "provider: aws\nactions:\n  aws.s3.DeleteBucket:\n    {fields: {bucket: {type: aws.s3.bucket}}, change: {entity: bucket, action: delete, when: x}}\n",
		"no entity":              "provider: aws\nactions:\n  aws.s3.DeleteBucket:\n    {fields: {bucket: {type: aws.s3.bucket}}, change: {action: delete}}\n",
		"not key value":          "provider: aws\nactions:\n  aws.s3.DeleteBucket:\n    {fields: {bucket: {type: aws.s3.bucket}}, change: {entity: bucket, delete}}\n",
		"no provider":            "actions:\n  aws.s3.DeleteBucket:\n    {fields: {bucket: {type: aws.s3.bucket}}, change: {entity: bucket, action: delete}}\n",
	} {
		if _, _, err := parseSchema([]byte(body)); err == nil {
			t.Errorf("%s: parsed without error", name)
		}
	}
}

func TestByProvider(t *testing.T) {
	if got := byProvider(nil); got != "0" {
		t.Errorf("empty: %s", got)
	}
	if got := byProvider(map[string]int{"okta": 3, "gcp": 50}); got != "gcp:50,okta:3" {
		t.Errorf("got %s", got)
	}
}

func TestScEntityType(t *testing.T) {
	for in, want := range map[string]string{"aws.s3.bucket": "s3_bucket", "aws.iam.access_key": "iam_access_key"} {
		if got := scEntityType(in); got != want {
			t.Errorf("%s: %s, want %s", in, got, want)
		}
	}
}

func TestSimpleEventsSourceFromEnv(t *testing.T) {
	t.Setenv("SIMPLE_EVENTS_SRC_DIR", fixtureSrc)
	if d, why := simpleEventsSource("unused"); d != fixtureSrc || why != "" {
		t.Fatalf("got %q %q", d, why)
	}
	t.Setenv("SIMPLE_EVENTS_SRC_DIR", "")
	if d, why := simpleEventsSource(filepath.Join(t.TempDir(), "missing")); d != "" || why == "" {
		t.Fatalf("missing binary: got %q %q", d, why)
	}
	// A Go binary that is not SimpleEvents (this test binary) records no SimpleEvents version.
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	if d, why := simpleEventsSource(self); d != "" || !strings.Contains(why, "SIMPLE_EVENTS_SRC_DIR") {
		t.Fatalf("non-SimpleEvents binary: got %q %q", d, why)
	}
}

func TestSweep(t *testing.T) {
	row := func(ev, key, action, call string, paths ...string) sweepRow {
		r := sweepRow{Source: m1Source, SourceEventID: ev, EntityKey: key, Action: action, SourceAction: call}
		for _, p := range paths {
			path, op, _ := strings.Cut(p, "/")
			r.Changed = append(r.Changed, struct {
				Path string `json:"path"`
				Op   string `json:"op"`
			}{path, op})
		}
		return r
	}
	truth := []sweepRow{
		row("e1", "k1", "update", "AttachRolePolicy", "attachedPolicies/add"),
		row("e2", "k2", "delete", "DeleteBucket"),
		row("e3", "k3", "update", "PutBucketAcl", "AccessControlPolicy/set"),
		row("e4", "k4", "create", "CreateBucket"),
		row("e5", "k5", "update", "PutBucketTagging", "Tagging"),
		{Source: m1Source, SourceEventID: "pre-window:x", EntityKey: "k6", Action: "create", PreWindow: true},
		{Source: m1Source, SourceEventID: "f", EntityKey: "k7", Action: "delete", Fact: json.RawMessage(`"left_at"`)},
		{Source: "gcp.audit", SourceEventID: "g", EntityKey: "k8", Action: "create"},
	}
	preds := []sweepRow{
		row("e1", "k1", "update", "AttachRolePolicy", "attachedPolicies/add"),
		row("e2", "k2", "update", "DeleteBucket"),
		row("e3", "k3", "update", "PutBucketAcl", "AccessControlPolicy/add"),
		row("e5", "k5", "update", "PutBucketTagging", "Tagging/set"),
		row("e5", "k9", "update", "PutBucketTagging"),
		row("e9", "k10", "update", "Unscored"),
	}
	calls := sweep(truth, preds)
	got := map[string]sweepCall{}
	for _, c := range calls {
		got[c.Call] = *c
	}
	check := func(call string, truthRows, matched, action, pathOp, missing, extra int) {
		t.Helper()
		c := got[call]
		if c.TruthRows != truthRows || c.Matched != matched || c.ActionDiff != action || c.PathOpDiff != pathOp || c.MissingInSC != missing || c.ExtraInSC != extra {
			t.Errorf("%s: %+v", call, c)
		}
	}
	check("AttachRolePolicy", 1, 1, 0, 0, 0, 0)
	check("DeleteBucket", 1, 0, 1, 0, 0, 0)
	check("PutBucketAcl", 1, 0, 0, 1, 0, 0)
	check("CreateBucket", 1, 0, 0, 0, 1, 0)
	check("PutBucketTagging", 1, 1, 0, 0, 0, 1)
	if _, ok := got["Unscored"]; ok || len(calls) != 5 {
		t.Errorf("calls = %d, unscored present %v", len(calls), ok)
	}
	tot := sweepSum(calls)
	if tot != (sweepTotals{Calls: 5, TruthRows: 5, Matched: 2, Mismatched: 2, MissingInSC: 1, ExtraInSC: 1}) {
		t.Errorf("totals %+v", tot)
	}
	merged := mergeCalls(calls, calls)
	if sweepSum(merged).TruthRows != 10 || len(sweepTable(merged)) != 6 {
		t.Errorf("merge: %+v", sweepSum(merged))
	}
	if !strings.Contains(strings.Join(got["DeleteBucket"].Examples, ""), "action truth delete, SimpleChange update") {
		t.Errorf("examples: %q", got["DeleteBucket"].Examples)
	}
}
