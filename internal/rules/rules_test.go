package rules

import (
	"cmp"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/LuD1161/SimpleChange/internal/cloudtrail"
	"github.com/LuD1161/SimpleChange/internal/secret"
)

func TestDefaultLoads(t *testing.T) {
	s := MustDefault()
	if s.Source != "aws.cloudtrail" || !strings.HasPrefix(s.NormalizerVersion, "aws.cloudtrail/v24+") {
		t.Fatalf("source %q version %q", s.Source, s.NormalizerVersion)
	}
	if s.Lookup("s3.amazonaws.com", "CreateBucket").Action != "create" {
		t.Error("CreateBucket is not a create")
	}
	if s.Lookup("s3.amazonaws.com", "GetBucketAcl") != nil {
		t.Error("an unlisted call has a rule")
	}
	if got := s.Streams("s3_bucket"); len(got) != 1 || got[0] != "management" {
		t.Errorf("s3_bucket streams %v", got)
	}
	sorted := s.Sorted()
	for i := 1; i < len(sorted); i++ {
		a, b := sorted[i-1], sorted[i]
		if a.EventSource > b.EventSource || (a.EventSource == b.EventSource && a.EventName >= b.EventName) {
			t.Fatalf("Sorted out of order at %s/%s", b.EventSource, b.EventName)
		}
	}
}

// Any edit to the rule data changes normalizer_version, so rows written by
// an older rule set can be found and re-normalized.
func TestVersionFollowsContent(t *testing.T) {
	a := MustDefault()
	b, err := Load([]byte(strings.Replace(string(awsCloudTrail), "A sign-in", "A console sign-in", 1)))
	if err != nil {
		t.Fatal(err)
	}
	if a.NormalizerVersion == b.NormalizerVersion {
		t.Error("an edited rule set kept its normalizer_version")
	}
}

// The default rule set keeps writes with no rule, ignores the reviewed SSM
// noise, and ignores nothing it has a rule for (Load refuses that).
func TestDefaultNoRuleAndIgnored(t *testing.T) {
	s := MustDefault()
	if !s.KeepsNoRule() || s.Streams(NoRuleEntityType) == nil {
		t.Error("the default rule set does not keep writes with no rule")
	}
	for _, n := range []string{"UpdateInstanceInformation", "UpdateInstanceAssociationStatus", "PutInventory", "PutComplianceItems"} {
		if !s.IsIgnored("ssm.amazonaws.com", n) {
			t.Errorf("ssm %s is not ignored", n)
		}
	}
	if s.IsIgnored("ssm.amazonaws.com", "PutParameter") {
		t.Error("PutParameter is ignored")
	}
	// Step Functions task callbacks and ECR layer uploads are noise; the
	// calls that start a workflow or publish an image are not.
	for _, c := range [][2]string{{"states.amazonaws.com", "SendTaskSuccess"}, {"states.amazonaws.com", "SendTaskFailure"}, {"states.amazonaws.com", "SendTaskHeartbeat"},
		{"ecr.amazonaws.com", "InitiateLayerUpload"}, {"ecr.amazonaws.com", "UploadLayerPart"}, {"ecr.amazonaws.com", "CompleteLayerUpload"}} {
		if !s.IsIgnored(c[0], c[1]) {
			t.Errorf("%s %s is not ignored", c[0], c[1])
		}
	}
	for _, c := range [][2]string{{"states.amazonaws.com", "StartExecution"}, {"ecr.amazonaws.com", "PutImage"}} {
		if s.IsIgnored(c[0], c[1]) {
			t.Errorf("%s %s is ignored by default", c[0], c[1])
		}
	}
	names := s.IgnoredNames()
	for i, ig := range s.Ignored {
		if j, ok := s.IgnoredIndex(ig.EventSource, ig.EventName); !ok || j != i || names[i] != ig.EventSource+"/"+ig.EventName {
			t.Errorf("index of %s %s: %d %v, name %q", ig.EventSource, ig.EventName, j, ok, names[i])
		}
	}
	if _, ok := s.IgnoredIndex("ssm.amazonaws.com", "PutParameter"); ok {
		t.Error("PutParameter has an ignore index")
	}
}

// A deployment adds calls to the ignore list and keeps calls on it; the
// rule set it came from is not changed.
func TestWithIgnored(t *testing.T) {
	s := MustDefault()
	before := len(s.Ignored)
	same, notes, err := s.WithIgnored(nil, nil)
	if err != nil || same != s || notes != nil {
		t.Fatalf("no change: %p %v %v", same, notes, err)
	}
	c, notes, err := s.WithIgnored(
		[]Call{{EventSource: "states.amazonaws.com", EventName: "StartExecution"}, {EventSource: "example.amazonaws.com", EventName: "Ping", Why: "probe"},
			{EventSource: "ssm.amazonaws.com", EventName: "PutInventory"}},
		[]Call{{EventSource: "ecr.amazonaws.com", EventName: "UploadLayerPart"}, {EventSource: "ecr.amazonaws.com", EventName: "PutImage"}})
	if err != nil {
		t.Fatal(err)
	}
	if len(notes) != 2 || !strings.Contains(notes[0], "PutImage is not ignored") || !strings.Contains(notes[1], "PutInventory is already ignored") {
		t.Errorf("notes %q", notes)
	}
	if !c.IsIgnored("states.amazonaws.com", "StartExecution") || !c.IsIgnored("example.amazonaws.com", "Ping") || c.IsIgnored("ecr.amazonaws.com", "UploadLayerPart") ||
		!c.IsIgnored("ecr.amazonaws.com", "CompleteLayerUpload") || len(c.Ignored) != before+1 {
		t.Errorf("copy's list: %v", c.IgnoredNames())
	}
	if s.IsIgnored("states.amazonaws.com", "StartExecution") || !s.IsIgnored("ecr.amazonaws.com", "UploadLayerPart") || len(s.Ignored) != before {
		t.Error("the original set changed")
	}
	if c.NormalizerVersion != s.NormalizerVersion || c.Lookup("iam.amazonaws.com", "CreateRole") == nil {
		t.Error("the copy lost its rules or version")
	}
	last := c.Ignored[len(c.Ignored)-1]
	if !last.User || last.Why != "probe" {
		t.Errorf("added entry %+v", last)
	}
	for i, ig := range c.Ignored {
		if j, _ := c.IgnoredIndex(ig.EventSource, ig.EventName); j != i {
			t.Errorf("copy index of %s: %d, want %d", ig.EventName, j, i)
		}
	}
	for _, ig := range c.Ignored {
		if ig.EventName == "StartExecution" && ig.Why != UserIgnoreWhy {
			t.Errorf("default why: %q", ig.Why)
		}
	}
	if _, _, err := s.WithIgnored([]Call{{EventSource: "iam.amazonaws.com", EventName: "CreateRole"}}, nil); err == nil || !strings.Contains(err.Error(), "detailed rule") {
		t.Errorf("adding a call with a rule: %v", err)
	}
}

func TestLoadRejects(t *testing.T) {
	base := func(events string) string {
		return `{"source":"aws.cloudtrail","version":1,"secret_fields":["password"],"entity_types":{"b":{"streams":["management"]}},"events":[` + events + `]}`
	}
	row := func(extra string) string {
		return `{"event_source":"s","event_name":"N","change":true,"action":"update","rows":[{"entity_type":"b","subject":{"template":"arn:aws:s3:::{requestParameters.x}"}` + extra + `}]}`
	}
	cases := map[string]string{
		"not json":            `{`,
		"unknown field":       `{"source":"a","version":1,"bogus":1}`,
		"no version":          `{"source":"a","version":0}`,
		"no streams":          `{"source":"a","version":1,"entity_types":{"b":{"streams":[]}}}`,
		"no name":             base(`{"event_source":"s","change":false,"why":"x"}`),
		"ignored, no why":     strings.Replace(base(``), `"events":[`, `"ignored_calls":[{"event_source":"s","event_name":"N"}],"events":[`, 1),
		"ignored twice":       strings.Replace(base(``), `"events":[`, `"ignored_calls":[{"event_source":"s","event_name":"N","why":"x"},{"event_source":"s","event_name":"N","why":"y"}],"events":[`, 1),
		"ignored with a rule": strings.Replace(base(`{"event_source":"s","event_name":"N","change":false,"why":"x"}`), `"events":[`, `"ignored_calls":[{"event_source":"s","event_name":"N","why":"x"}],"events":[`, 1),
		"duplicate":           base(`{"event_source":"s","event_name":"N","change":false,"why":"x"},{"event_source":"s","event_name":"N","change":false,"why":"x"}`),
		"non-change rows":     base(`{"event_source":"s","event_name":"N","change":false,"why":"x","action":"update"}`),
		"non-change why":      base(`{"event_source":"s","event_name":"N","change":false}`),
		"bad action":          base(`{"event_source":"s","event_name":"N","change":true,"action":"poke","rows":[]}`),
		"richer verb":         strings.Replace(base(row("")), `"action":"update"`, `"action":"grant"`, 1),
		"row richer verb":     base(row(`,"action":"disable"`)),
		"no rows":             base(`{"event_source":"s","event_name":"N","change":true,"action":"update"}`),
		"undeclared type":     base(`{"event_source":"s","event_name":"N","change":true,"action":"update","rows":[{"entity_type":"zz","subject":{"template":"x"}}]}`),
		"bad subject":         base(`{"event_source":"s","event_name":"N","change":true,"action":"update","rows":[{"entity_type":"b","subject":{"template":"{nope}"}}]}`),
		"bad fallback":        base(`{"event_source":"s","event_name":"N","change":true,"action":"update","rows":[{"entity_type":"b","subject":{"template":"x","fallback":"{"}}]}`),
		"bad iam path":        base(`{"event_source":"s","event_name":"N","change":true,"action":"update","rows":[{"entity_type":"b","subject":{"template":"x","iam_path":"nope"}}]}`),
		"bad arn field":       base(`{"event_source":"s","event_name":"N","change":true,"action":"update","rows":[{"entity_type":"b","subject":{"template":"x","arn_field":"nope"}}]}`),
		"bad related":         base(row(`,"related":[{"template":"{x"}]`)),
		"bad op":              base(row(`,"changes":[{"path":"p","op":"toggle"}]`)),
		"fan-out path":        base(row(`,"changes":[{"path":"{requestParameters.a[]}"}]`)),
		"bad path tmpl":       base(row(`,"changes":[{"path":"{zz}"}]`)),
		"two values":          base(row(`,"changes":[{"path":"p","cleared":true,"value":1}]`)),
		"bad after":           base(row(`,"changes":[{"path":"p","after":"nope"}]`)),
		"stray brace":         base(row(`,"changes":[{"path":"p}"}]`)),
		"unknown filter":      base(row(`,"changes":[{"path":"{requestParameters.x|shout}"}]`)),
		"two fan-outs":        base(`{"event_source":"s","event_name":"N","change":true,"action":"update","rows":[{"entity_type":"b","subject":{"template":"{requestParameters.a[]}{requestParameters.b[]}"}}]}`),
		"empty path step":     base(row(`,"changes":[{"path":"{requestParameters..x}"}]`)),
		"when bad field":      base(row(`,"changes":[{"path":"p","when":{"field":"nope","equals":true}}]`)),
		"when fan-out":        base(row(`,"changes":[{"path":"p","when":{"field":"requestParameters.a[]","equals":true}}]`)),
		"when no equals":      base(row(`,"changes":[{"path":"p","when":{"field":"requestParameters.a"}}]`)),
		"when both":           base(row(`,"changes":[{"path":"p","when":{"field":"requestParameters.a","equals":1,"exists":true}}]`)),
		"no secrets list":     `{"source":"a","version":1,"entity_types":{"b":{"streams":["management"]}},"events":[]}`,
		"secret hint":         strings.Replace(base(""), `"version":1,`, `"version":1,"secret_hint":{"edges_min_len":8,"chars":4},`, 1),
		"secret when":         base(row(`,"changes":[{"path":"p","when":{"field":"requestParameters.password","exists":true}}]`)),
		"secret row when":     base(row(`,"when":{"field":"requestParameters.password","exists":true}`)),
		"row when bad":        base(row(`,"when":{"field":"requestParameters.a"}`)),
		"row action":          base(row(`,"action":"poke"`)),
		"suffix pattern":      strings.Replace(base(""), `"version":1,`, `"version":1,"event_name_version_suffix":{"sources":["s"],"pattern":"("},`, 1),
		"suffix sources":      strings.Replace(base(""), `"version":1,`, `"version":1,"event_name_version_suffix":{"sources":[],"pattern":"[0-9]+"},`, 1),
		"bad key kind":        `{"source":"a","version":1,"secret_fields":["x"],"entity_types":{"b":{"streams":["m"],"key":"uuid"}},"events":[]}`,
		"dup arn type":        `{"source":"a","version":1,"secret_fields":["x"],"entity_types":{"b":{"streams":["m"],"arn_resource":"ec2:i"},"c":{"streams":["m"],"arn_resource":"ec2:i"}},"events":[]}`,
	}
	for name, in := range cases {
		if _, err := Load([]byte(in)); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: err %v, want ErrInvalid", name, err)
		}
	}
}

func rec(t *testing.T, s string) *cloudtrail.Record {
	t.Helper()
	r, err := cloudtrail.Parse([]byte(s))
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func TestTemplateRender(t *testing.T) {
	r := rec(t, `{"eventVersion":"1.10","eventID":"e","eventTime":"2026-10-25T00:00:00Z","eventSource":"ec2.amazonaws.com","eventName":"CreateTags","awsRegion":"eu-west-1","recipientAccountId":"111111111111",
		"userIdentity":{"arn":"arn:aws:iam::111111111111:user/u"},
		"requestParameters":{"name":"/app/x","n":3,"b":true,"obj":{},"resourcesSet":{"items":[{"resourceId":"i-1"},{"resourceId":"sg-2"},null]}},
		"additionalEventData":{"k":"v"}}`)
	cases := map[string][]string{
		"arn:{partition}:ec2:{awsRegion}:{recipientAccountId}:{requestParameters.resourcesSet.items[].resourceId|ec2resource}": {
			"arn:aws:ec2:eu-west-1:111111111111:instance/i-1", "arn:aws:ec2:eu-west-1:111111111111:security-group/sg-2"},
		"parameter/{requestParameters.name|trimslash}": {"parameter/app/x"},
		"{requestParameters.n}-{requestParameters.b}":  {"3-true"},
		"{userIdentity.arn}":                           {"arn:aws:iam::111111111111:user/u"},
		"{additionalEventData.k}":                      {"v"},
		"plain":                                        {"plain"},
	}
	for in, want := range cases {
		tm, err := ParseTemplate(in)
		if err != nil {
			t.Fatalf("%s: %v", in, err)
		}
		got, err := tm.Render(r)
		if err != nil || strings.Join(got, ",") != strings.Join(want, ",") {
			t.Errorf("%s: got %v, %v; want %v", in, got, err, want)
		}
	}
	for _, in := range []string{"{requestParameters.missing}", "{requestParameters.obj}", "{responseElements.x}", "{requestParameters.name[].x}", "{requestParameters.resourcesSet.items[].nope}", "{requestParameters.name|ec2resource}"} {
		tm, err := ParseTemplate(in)
		if err != nil {
			t.Fatalf("%s: %v", in, err)
		}
		if got, err := tm.Render(r); err == nil {
			t.Errorf("%s rendered %v, want an error", in, got)
		}
	}
	if _, err := ec2Resource("zz-1"); err == nil {
		t.Error("unknown EC2 prefix accepted")
	}
}

func TestBuild(t *testing.T) {
	s := MustDefault()
	r := rec(t, `{"eventVersion":"1.10","eventID":"e","eventTime":"2026-10-25T00:00:00Z","eventSource":"iam.amazonaws.com","eventName":"AddUserToGroup","recipientAccountId":"111111111111","requestParameters":{"userName":"u","groupName":"g"}}`)
	built, errs := s.Lookup("iam.amazonaws.com", "AddUserToGroup").Build(r, nil)
	if len(errs) != 0 || len(built) != 2 {
		t.Fatalf("membership: %d rows, errors %v", len(built), errs)
	}
	if built[0].Related[0] != built[1].Subject || built[1].Related[0] != built[0].Subject {
		t.Errorf("membership rows do not name each other: %+v", built)
	}
	// The ARN field wins when it already holds an ARN.
	r = rec(t, `{"eventVersion":"1.10","eventID":"e","eventTime":"2026-10-25T00:00:00Z","eventSource":"cloudtrail.amazonaws.com","eventName":"StopLogging","awsRegion":"us-east-1","recipientAccountId":"111111111111","requestParameters":{"name":"arn:aws:cloudtrail:us-east-1:222222222222:trail/t"}}`)
	built, _ = s.Lookup("cloudtrail.amazonaws.com", "StopLogging").Build(r, nil)
	if built[0].Subject != "arn:aws:cloudtrail:us-east-1:222222222222:trail/t" || string(built[0].Changes[0].After) != "false" {
		t.Errorf("StopLogging: %+v", built[0])
	}
	// The access key is the noun; without userName the key is for the
	// caller, who goes in related.
	r = rec(t, `{"eventVersion":"1.10","eventID":"e","eventTime":"2026-10-25T00:00:00Z","eventSource":"iam.amazonaws.com","eventName":"CreateAccessKey","recipientAccountId":"222222222222","userIdentity":{"type":"Root","arn":"arn:aws:iam::222222222222:root"},"responseElements":{"accessKey":{"accessKeyId":"AKIAEXAMPLEROOT00001"}}}`)
	built, _ = s.Lookup("iam.amazonaws.com", "CreateAccessKey").Build(r, nil)
	if built[0].Subject != "AKIAEXAMPLEROOT00001" || built[0].EntityType != "iam_access_key" || len(built[0].Related) != 1 || built[0].Related[0] != "arn:aws:iam::222222222222:root" {
		t.Errorf("CreateAccessKey for the caller: %+v", built[0])
	}
	// Missing subject field: an error, no row.
	r = rec(t, `{"eventVersion":"1.10","eventID":"e","eventTime":"2026-10-25T00:00:00Z","eventSource":"s3.amazonaws.com","eventName":"PutBucketPolicy","requestParameters":{}}`)
	if built, errs := s.Lookup("s3.amazonaws.com", "PutBucketPolicy").Build(r, nil); len(built) != 0 || len(errs) != 1 {
		t.Errorf("missing bucket: %v %v", built, errs)
	}
	// A missing after field means the value is not in the log; cleared is a known null.
	r = rec(t, `{"eventVersion":"1.10","eventID":"e","eventTime":"2026-10-25T00:00:00Z","eventSource":"s3.amazonaws.com","eventName":"PutBucketAcl","requestParameters":{"bucketName":"b"}}`)
	built, _ = s.Lookup("s3.amazonaws.com", "PutBucketAcl").Build(r, nil)
	if built[0].Changes[0].AfterKnown {
		t.Error("ACL from headers marked known")
	}
	r = rec(t, `{"eventVersion":"1.10","eventID":"e","eventTime":"2026-10-25T00:00:00Z","eventSource":"s3.amazonaws.com","eventName":"DeleteBucketPolicy","requestParameters":{"bucketName":"b"}}`)
	built, _ = s.Lookup("s3.amazonaws.com", "DeleteBucketPolicy").Build(r, nil)
	if c := built[0].Changes[0]; !c.AfterKnown || string(c.After) != "null" {
		t.Errorf("cleared: %+v", c)
	}
	// A path template that cannot be filled drops the row with an error.
	r = rec(t, `{"eventVersion":"1.10","eventID":"e","eventTime":"2026-10-25T00:00:00Z","eventSource":"iam.amazonaws.com","eventName":"PutRolePolicy","recipientAccountId":"111111111111","requestParameters":{"roleName":"r"}}`)
	if built, errs := s.Lookup("iam.amazonaws.com", "PutRolePolicy").Build(r, nil); len(built) != 0 || len(errs) != 1 {
		t.Errorf("unfillable path: %v %v", built, errs)
	}
	// A fan-out after yields the list.
	ch := &Change{Path: "p", After: "requestParameters.l[]"}
	if err := ch.compile(); err != nil {
		t.Fatal(err)
	}
	row := &Row{Changes: []*Change{ch}}
	got, err := row.changes(rec(t, `{"eventVersion":"1.10","eventID":"e","eventTime":"2026-10-25T00:00:00Z","eventSource":"s","eventName":"n","requestParameters":{"l":["a","b"]}}`), &Set{SecretHint: &secret.Policy{}}, nil)
	var list []string
	if err != nil || json.Unmarshal(got[0].After, &list) != nil || len(list) != 2 {
		t.Errorf("fan-out after: %s %v", got[0].After, err)
	}
}

func TestMustDefaultPanicsOnBadData(t *testing.T) {
	saved := awsCloudTrail
	defer func() { awsCloudTrail = saved; _ = recover() }()
	awsCloudTrail = []byte("{")
	MustDefault()
	t.Error("MustDefault did not panic")
}

// Lambda logs event names with an API version; a rule listed by the base
// name finds them, and only for the sources the rule set names.
func TestVersionSuffix(t *testing.T) {
	s := MustDefault()
	for _, name := range []string{"UpdateFunctionCode", "UpdateFunctionCode20150331v2", "UpdateFunctionCode20150331", "UpdateFunctionCode202224v2"} {
		if e := s.Lookup("lambda.amazonaws.com", name); e == nil || e.EventName != "UpdateFunctionCode" {
			t.Errorf("%s: %+v", name, e)
		}
	}
	for _, c := range [][2]string{{"lambda.amazonaws.com", "UpdateFunctionCodeX"}, {"lambda.amazonaws.com", "Nope20150331"}, {"s3.amazonaws.com", "PutBucketPolicy20150331"}} {
		if e := s.Lookup(c[0], c[1]); e != nil {
			t.Errorf("%s %s matched %s", c[0], c[1], e.EventName)
		}
	}
	if !s.InferredRead("DescribeSnapshots") || !s.InferredRead("ListFunctions202224") || s.InferredRead("CreateDefaultVpc") {
		t.Error("read name prefixes")
	}
	if s.CreateDefault("s3_bucket", "AccessControlPolicy") == "" || s.CreateDefault("s3_bucket", "bucketPolicy") != "" {
		t.Error("create_defaults")
	}
	for subj, want := range map[string]string{
		"arn:aws:ec2:us-east-1:111111111111:instance/i-1":        "ec2_instance",
		"arn:aws:ec2:us-east-1:111111111111:security-group/sg-1": "ec2_security_group",
		"arn:aws:ec2:us-east-1:111111111111:volume/vol-1":        "ec2_volume",
		"arn:aws:ec2:us-east-1:111111111111:subnet/subnet-1":     "ec2_resource",
		"not-an-arn": "ec2_resource",
	} {
		if got := s.refine(subj, "ec2_resource"); got != want {
			t.Errorf("%s: %s, want %s", subj, got, want)
		}
	}
}

func TestWhenExists(t *testing.T) {
	yes, no := true, false
	for _, c := range []struct {
		exists *bool
		vals   []any
		want   bool
	}{{&yes, []any{"x"}, true}, {&yes, nil, false}, {&yes, []any{nil}, false}, {&no, nil, true}, {&no, []any{"x"}, false}} {
		w := &When{Field: "requestParameters.q", Exists: c.exists}
		if err := w.compile(); err != nil {
			t.Fatal(err)
		}
		if got := w.matches(c.vals); got != c.want {
			t.Errorf("exists %v on %v: %v", *c.exists, c.vals, got)
		}
	}
}

func TestWhenMatches(t *testing.T) {
	w := &When{Field: "requestParameters.n", Equals: []byte(`{"a":[1,"x"]}`)}
	if err := w.compile(); err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		vals []any
		want bool
	}{
		{[]any{map[string]any{"a": []any{1, "x"}}}, true},
		{[]any{map[string]any{"a": []any{2, "x"}}}, false},
		{nil, false},
		{[]any{1, 2}, false},
		{[]any{func() {}}, false},
	}
	for i, c := range cases {
		if got := w.matches(c.vals); got != c.want {
			t.Errorf("case %d: %v", i, got)
		}
	}
}

// pinned is the content hash of each released rule-set version. The store
// orders rule sets by version alone (a newer version's rows are never
// replaced by an older one's), so a change to the rules without a version
// bump would be invisible to that guard. Change the rules, bump "version"
// in aws_cloudtrail.json, and add the new pin here.
var pinned = map[string]string{
	"aws.cloudtrail/v2":  "561e29a2634d",
	"aws.cloudtrail/v3":  "123e409aef0e",
	"aws.cloudtrail/v4":  "1126b06c3f6f",
	"aws.cloudtrail/v5":  "60e29f897f76",
	"aws.cloudtrail/v6":  "9256bcedd95b",
	"aws.cloudtrail/v7":  "4dd8ab8c1535",
	"aws.cloudtrail/v8":  "3ae79527de2e",
	"aws.cloudtrail/v9":  "d72b32fc287d",
	"aws.cloudtrail/v10": "d8b8cda5a56b",
	"aws.cloudtrail/v11": "c6b7bf968e28",
	"aws.cloudtrail/v12": "29802fec8099",
	"aws.cloudtrail/v13": "b75cbeec68b7",
	"aws.cloudtrail/v14": "dfaadd367190",
	"aws.cloudtrail/v15": "07a9982bda6b",
	"aws.cloudtrail/v16": "26779a2e5fa7",
	"aws.cloudtrail/v17": "a3346f28e42a",
	"aws.cloudtrail/v18": "4f5db6837561",
	"aws.cloudtrail/v19": "d933c29558bd",
	"aws.cloudtrail/v20": "157af59d55bb",
	"aws.cloudtrail/v21": "dcda3171d845",
	"aws.cloudtrail/v22": "6c257d4fb8b7",
	"aws.cloudtrail/v23": "65cd44aee86b",
	"aws.cloudtrail/v24": "7e7c09d6f82d",
}

func TestRuleVersionPinned(t *testing.T) {
	v := MustDefault().NormalizerVersion
	base, hash, _ := strings.Cut(v, "+")
	want, ok := pinned[base]
	if !ok || want != hash {
		t.Errorf("rule set %s is not pinned (pin for %s: %q). If the rules changed, bump \"version\" in aws_cloudtrail.json and pin the new hash", v, base, want)
	}
}

// Rules whose records come in uncommon shapes: EC2's XML-shaped flow log
// calls, and key pairs named by id on delete. Records are synthetic.
func TestShapes(t *testing.T) {
	s := MustDefault()
	const head = `{"eventVersion":"1.10","eventID":"e","eventTime":"2026-10-25T00:00:00Z","awsRegion":"us-east-1","recipientAccountId":"111111111111",`
	const ec2 = "arn:aws:ec2:us-east-1:111111111111:"
	cases := []struct {
		source, name, body string
		subjects, related  []string
	}{
		{"ec2.amazonaws.com", "CreateFlowLogs", `"requestParameters":{"CreateFlowLogsRequest":{"ResourceId":{"tag":1,"content":"vpc-1"},"LogDestination":"arn:aws:logs:us-east-1:111111111111:log-group:example"}},
			"responseElements":{"CreateFlowLogsResponse":{"flowLogIdSet":{"item":"fl-1"}}}`,
			[]string{ec2 + "vpc-flow-log/fl-1"}, []string{ec2 + "vpc/vpc-1"}},
		{"ec2.amazonaws.com", "CreateFlowLogs", `"requestParameters":{"CreateFlowLogsRequest":{"ResourceId":[{"tag":1,"content":"vpc-1"},{"tag":2,"content":"subnet-2"}]}},
			"responseElements":{"CreateFlowLogsResponse":{"flowLogIdSet":{"item":["fl-1","fl-2"]}}}`,
			[]string{ec2 + "vpc-flow-log/fl-1", ec2 + "vpc-flow-log/fl-2"}, nil},
		{"ec2.amazonaws.com", "DeleteFlowLogs", `"requestParameters":{"DeleteFlowLogsRequest":{"FlowLogId":{"tag":1,"content":"fl-1"}}}`,
			[]string{ec2 + "vpc-flow-log/fl-1"}, nil},
		{"ec2.amazonaws.com", "CreateKeyPair", `"requestParameters":{"keyName":"example"},"responseElements":{"keyName":"example","keyPairId":"key-1"}`,
			[]string{ec2 + "key-pair/key-1"}, nil},
		{"ec2.amazonaws.com", "DeleteKeyPair", `"requestParameters":{"keyPairId":"key-1"},"responseElements":{"keyPairId":"key-1"}`,
			[]string{ec2 + "key-pair/key-1"}, nil},
		{"ec2.amazonaws.com", "DeleteKeyPair", `"requestParameters":{"keyName":"example"},"responseElements":{"keyPairId":"key-1"}`,
			[]string{ec2 + "key-pair/key-1"}, nil},
		// Without a key pair id the key is named by key name.
		{"ec2.amazonaws.com", "CreateKeyPair", `"requestParameters":{"keyName":"example"},"responseElements":{"keyName":"example"}`,
			[]string{ec2 + "key-pair/example"}, nil},
		{"ec2.amazonaws.com", "ImportKeyPair", `"requestParameters":{"keyName":"example"}`, []string{ec2 + "key-pair/example"}, nil},
		{"ec2.amazonaws.com", "DeleteKeyPair", `"requestParameters":{"keyName":"example"}`, []string{ec2 + "key-pair/example"}, nil},
		{"ec2.amazonaws.com", "CreateVpc", `"responseElements":{"vpc":{"vpcId":"vpc-1"}}`, []string{ec2 + "vpc/vpc-1"}, nil},
		{"ec2.amazonaws.com", "AttachVolume", `"requestParameters":{"volumeId":"vol-1","instanceId":"i-1"}`,
			[]string{ec2 + "volume/vol-1"}, []string{ec2 + "instance/i-1"}},
		{"cloudtrail.amazonaws.com", "PutEventSelectors", `"requestParameters":{"trailName":"arn:aws:cloudtrail:us-east-1:111111111111:trail/example","eventSelectors":[]}`,
			[]string{"arn:aws:cloudtrail:us-east-1:111111111111:trail/example"}, nil},
		{"logs.amazonaws.com", "PutRetentionPolicy", `"requestParameters":{"logGroupName":"/example","retentionInDays":1}`,
			[]string{"arn:aws:logs:us-east-1:111111111111:log-group:/example"}, nil},
	}
	for _, c := range cases {
		r := rec(t, head+`"eventSource":"`+c.source+`","eventName":"`+c.name+`",`+c.body+`}`)
		built, errs := s.Lookup(c.source, c.name).Build(r, nil)
		var subj, rel []string
		for _, b := range built {
			subj = append(subj, b.Subject)
			rel = append(rel, b.Related...)
		}
		if len(errs) != 0 || strings.Join(subj, ",") != strings.Join(c.subjects, ",") || (c.related != nil && strings.Join(rel, ",") != strings.Join(c.related, ",")) {
			t.Errorf("%s: subjects %v related %v errors %v; want %v %v", c.name, subj, rel, errs, c.subjects, c.related)
		}
	}
}

// A change on a secret field stores a hint, never the value: by its after
// field's name, by its path's name, or by the rule's secret flag. Without a
// hinter, or when the source wrote its own placeholder, the value is not in
// the log. Records are synthetic.
func TestSecretHint(t *testing.T) {
	const raw = "EXAMPLE-SECRET-0123456789-abcdef"
	s, err := Load([]byte(`{"source":"aws.cloudtrail","version":1,"secret_fields":["password"],
		"secret_hint":{"edges_min_len":20,"last_only_min_len":12,"chars":4,"not_in_log_markers":["HIDDEN_DUE_TO_SECURITY_REASONS"]},
		"entity_types":{"b":{"streams":["management"]}},
		"events":[{"event_source":"s","event_name":"N","change":true,"action":"update","rows":[{"entity_type":"b","subject":{"template":"arn:aws:s3:::{requestParameters.x}"},
			"changes":[{"path":"p","after":"requestParameters.Password"},
			           {"path":"login/password","after":"requestParameters.other"},
			           {"path":"env","after":"requestParameters.env","secret":true},
			           {"path":"plain","after":"requestParameters.other"}]}]}]}`))
	if err != nil {
		t.Fatal(err)
	}
	r := rec(t, `{"eventVersion":"1.10","eventID":"e","eventTime":"2026-10-25T00:00:00Z","eventSource":"s","eventName":"N","requestParameters":{"x":"b","Password":"`+raw+`","other":"short","env":{"variables":{"K":"`+raw+`"}}}}`)
	h := secret.NewHinter([]byte("test-key-0123456789"))
	built, errs := s.Lookup("s", "N").Build(r, h)
	if len(errs) != 0 || len(built) != 1 {
		t.Fatalf("%v %v", built, errs)
	}
	ch := built[0].Changes
	var hp secret.Hint
	if err := json.Unmarshal(ch[0].After, &hp); err != nil || !ch[0].Secret || !hp.Secret || hp.Len != len(raw) || hp.Hint != "EXAM…cdef" || hp.FP != h.Fingerprint(raw) {
		t.Errorf("secret after: %s %+v", ch[0].After, ch[0])
	}
	var hs secret.Hint
	if json.Unmarshal(ch[1].After, &hs) != nil || !ch[1].Secret || hs.Len != 5 || hs.Hint != "" {
		t.Errorf("secret path: %s", ch[1].After)
	}
	var he secret.Hint
	if json.Unmarshal(ch[2].After, &he) != nil || !ch[2].Secret || he.Len != len(`{"variables":{"K":"`+raw+`"}}`) {
		t.Errorf("secret flag: %s", ch[2].After)
	}
	if ch[3].Secret || string(ch[3].After) != `"short"` {
		t.Errorf("a plain path was hinted: %+v", ch[3])
	}
	for _, c := range ch {
		if strings.Contains(string(c.After), raw) {
			t.Errorf("a change holds the secret: %s", c.After)
		}
	}
	// No hinter: the secret is not in the log, never the raw value.
	built, _ = s.Lookup("s", "N").Build(r, nil)
	if c := built[0].Changes[0]; c.AfterKnown || c.After != nil || !c.Secret {
		t.Errorf("no hinter: %+v", c)
	}
	// The source's own placeholder is not the secret; null is not hinted.
	r = rec(t, `{"eventVersion":"1.10","eventID":"e","eventTime":"2026-10-25T00:00:00Z","eventSource":"s","eventName":"N","requestParameters":{"x":"b","Password":"HIDDEN_DUE_TO_SECURITY_REASONS","other":null}}`)
	built, _ = s.Lookup("s", "N").Build(r, h)
	if c := built[0].Changes[0]; c.AfterKnown {
		t.Errorf("placeholder recorded: %+v", c)
	}
	if c := built[0].Changes[1]; strings.Contains(string(c.After), "fp:") {
		t.Errorf("a null secret was hinted: %s", c.After)
	}
	// The built-in rule set carries the documented thresholds.
	if p := MustDefault().SecretHint; p.EdgesMinLen != 20 || p.LastMinLen != 12 || p.Chars != 4 || !p.Withheld("HIDDEN_DUE_TO_SECURITY_REASONS") {
		t.Errorf("default secret_hint %+v", p)
	}
}

func TestIAMPath(t *testing.T) {
	rs := MustDefault()
	ev := rs.Lookup("iam.amazonaws.com", "CreateRole")
	for resp, want := range map[string]string{
		`{"role":{"path":"/service/"}}`: "/service/",
		`{"role":{"path":"/"}}`:         "/",
		`{"role":{"path":"service"}}`:   "",
		`{"role":{"path":7}}`:           "",
		`null`:                          "",
	} {
		r := rec(t, `{"eventVersion":"1.11","eventID":"e","eventTime":"2026-10-25T00:00:00Z","eventSource":"iam.amazonaws.com","eventName":"CreateRole","recipientAccountId":"111111111111","requestParameters":{"roleName":"app","assumeRolePolicyDocument":"{}"},"responseElements":`+resp+`}`)
		built, errs := ev.Build(r, nil)
		if len(errs) > 0 || len(built) != 1 || built[0].IAMPath != want || built[0].Subject != "arn:aws:iam::111111111111:role/app" {
			t.Errorf("%s: %+v %v", resp, built, errs)
		}
	}
	if b, _ := rs.Lookup("iam.amazonaws.com", "DeleteRole").Build(rec(t, `{"eventVersion":"1.11","eventID":"e","eventTime":"2026-10-25T00:00:00Z","eventSource":"iam.amazonaws.com","eventName":"DeleteRole","recipientAccountId":"111111111111","requestParameters":{"roleName":"app"}}`), nil); len(b) != 1 || b[0].IAMPath != "" {
		t.Errorf("delete %+v", b)
	}
}

// The noun and verb rule: every action is create, update or delete (Load enforces it), and
// create and delete are used only on the noun the call creates or deletes.
// The check here is mechanical: a create or delete row must come from a call
// whose name starts with a create or delete verb and names the row's entity
// type (CreateAccessKey and iam_access_key, RunInstances and ec2_instance,
// StartAutomationExecution and ssm_automation_execution, a run that the
// call starts),
// or, for a change AWS makes itself (an AwsServiceEvent), whose name has the
// noun followed by Creation or Deletion (AutomatedDefaultVpcCreation and
// ec2_vpc).
// A create written on a parent (CreateLoginProfile as create on the user)
// fails it, since that would split the parent's history in two.
func TestCreateDeleteOnTheirNoun(t *testing.T) {
	check := func(s *Set) []string {
		var bad []string
		for _, e := range s.Events {
			for _, r := range e.Rows {
				action := cmp.Or(r.Action, e.Action)
				if action != "create" && action != "delete" {
					continue
				}
				verbs := map[string][]string{"create": {"Create", "Run", "Import", "Start"}, "delete": {"Delete", "Terminate"}}[action]
				_, noun, _ := strings.Cut(r.EntityType, "_")
				noun = strings.ReplaceAll(noun, "_", "")
				name := strings.ToLower(e.EventName)
				byVerb := slices.ContainsFunc(verbs, func(v string) bool { return strings.HasPrefix(e.EventName, v) }) && strings.Contains(name, noun)
				byService := strings.Contains(name, noun+map[string]string{"create": "creation", "delete": "deletion"}[action])
				if !byVerb && !byService {
					bad = append(bad, e.EventName+" "+action+" on "+r.EntityType)
				}
			}
		}
		return bad
	}
	if bad := check(MustDefault()); len(bad) != 0 {
		t.Errorf("create or delete on a noun the call does not create or delete: %v", bad)
	}
	// Mutation: a create on the parent is caught.
	mutated, err := Load([]byte(strings.Replace(string(awsCloudTrail),
		`"event_name": "CreateLoginProfile", "change": true, "action": "update"`, `"event_name": "CreateLoginProfile", "change": true, "action": "create"`, 1)))
	if err != nil {
		t.Fatal(err)
	}
	if bad := check(mutated); !slices.Equal(bad, []string{"CreateLoginProfile create on iam_user"}) {
		t.Errorf("mutated rule set: %v, want the CreateLoginProfile row caught", bad)
	}
}

// Two AwsServiceEvents EC2 writes on its own. AutomatedDefaultVpcCreation
// is AWS creating a region's default VPC: a create row on the VPC, its id from
// serviceEventDetails. SharedSnapshotVolumeCreated tells the snapshot's owner
// that another account made a volume from a shared snapshot: nothing in this
// account changed. Records are synthetic, in the shape SimpleEvents writes.
func TestAWSServiceEvents(t *testing.T) {
	rs := MustDefault()
	const head = `{"eventVersion":"1.11","eventID":"e","eventTime":"2026-10-25T19:46:58Z","awsRegion":"us-east-1","recipientAccountId":"111111111111","eventType":"AwsServiceEvent","readOnly":false,"managementEvent":true,"eventSource":"ec2.amazonaws.com","userIdentity":{"accountId":"111111111111","invokedBy":"ec2.amazonaws.com"},"requestParameters":null,"responseElements":null,`
	ev := rs.Lookup("ec2.amazonaws.com", "AutomatedDefaultVpcCreation")
	if ev == nil || !ev.Change {
		t.Fatal("AutomatedDefaultVpcCreation is not a change")
	}
	built, errs := ev.Build(rec(t, head+`"eventName":"AutomatedDefaultVpcCreation","serviceEventDetails":{"vpcId":"vpc-0ff12e5f92dfb630d"}}`), nil)
	if len(errs) != 0 || len(built) != 1 || built[0].Subject != "arn:aws:ec2:us-east-1:111111111111:vpc/vpc-0ff12e5f92dfb630d" ||
		built[0].EntityType != "ec2_vpc" || cmp.Or(built[0].Action, ev.Action) != "create" {
		t.Errorf("AutomatedDefaultVpcCreation: %+v %v", built, errs)
	}
	// No vpcId: no row, and an error says why, rather than a row for no VPC.
	if built, errs := ev.Build(rec(t, head+`"eventName":"AutomatedDefaultVpcCreation","serviceEventDetails":{}}`), nil); len(built) != 0 || len(errs) == 0 {
		t.Errorf("no vpcId: %+v %v", built, errs)
	}
	if ev := rs.Lookup("ec2.amazonaws.com", "SharedSnapshotVolumeCreated"); ev == nil || ev.Change {
		t.Error("SharedSnapshotVolumeCreated must be classified, as not a change")
	}
}

// A value read whole is a secret when a secret field sits at any depth in
// it, in an object or in a list of objects, matched without case.
func TestHoldsSecret(t *testing.T) {
	s := &Set{SecretFields: []string{"masterUserPassword"}}
	for _, c := range []struct {
		v    any
		want bool
	}{
		{"masterUserPassword", false}, // a plain string value names nothing
		{map[string]any{"MasterUserPassword": "x"}, true},
		{map[string]any{"pendingModifiedValues": map[string]any{"masterUserPassword": "x"}}, true},
		{[]any{map[string]any{"a": 1}, map[string]any{"b": []any{map[string]any{"masterUserPassword": "x"}}}}, true},
		{map[string]any{"a": []any{"masterUserPassword"}}, false},
		{nil, false},
	} {
		if got := s.holdsSecret(c.v); got != c.want {
			t.Errorf("holdsSecret(%v) = %v, want %v", c.v, got, c.want)
		}
	}
}

func TestPathResources(t *testing.T) {
	rec := &cloudtrail.Record{Resources: []cloudtrail.Resource{
		{ARN: "arn:aws:kms:us-east-1:111111111111:key/k-1", AccountID: "111111111111", Type: "AWS::KMS::Key"},
		{AccountID: "111111111111", Type: "AWS::KMS::Key"},
	}}
	p, err := ParsePath("resources[].ARN")
	if err != nil {
		t.Fatal(err)
	}
	if !p.FansOut() {
		t.Error("resources[].ARN does not fan out")
	}
	if got := p.Values(rec); len(got) != 1 || got[0] != "arn:aws:kms:us-east-1:111111111111:key/k-1" {
		t.Errorf("ARN values %v, want the one non-empty ARN", got)
	}
	if p, _ := ParsePath("resources[].type"); len(p.Values(rec)) != 2 {
		t.Errorf("type values %v, want 2", p.Values(rec))
	}
	if got := p.Values(&cloudtrail.Record{}); len(got) != 0 {
		t.Errorf("no resources gave %v", got)
	}
	for _, bad := range []string{"resources[].arn", "resources[].ARN.x", "resources.ARN", "resources[]"} {
		if _, err := ParsePath(bad); err == nil {
			t.Errorf("ParsePath(%q) succeeded", bad)
		}
	}
}
