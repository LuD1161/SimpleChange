// Package e2e runs SimpleChange end to end the way a user does, with the
// built binary: `backfill` reads CloudTrail through the real AWS SDK from a
// local stand-in for STS and CloudTrail (internal/awsstub, reached through
// AWS_ENDPOINT_URL) into a database store, `timeline attribute` attributes what was
// stored, and `serve` answers the Unexplained changes API. The stand-in serves
// the repository's synthetic CloudTrail fixtures as LookupEvents pages, so the
// run covers every attribution category without a real AWS account.
//
// It runs three times: on the default store (no database configured:
// backfill pipes into `timeline ingest`, which creates the SQLite file), on
// a SQLite file named by URL, and on Postgres, which needs a server
// (SIMPLE_CHANGE_TEST_DATABASE_URL, as the other integration tests) and
// skips without one, unless SIMPLE_CHANGE_E2E_REQUIRED is set, as CI sets
// it, in which case a missing database fails the run. All must give the
// same counts.
package e2e

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"maps"
	"math"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/LuD1161/SimpleChange/internal/attrib"
	"github.com/LuD1161/SimpleChange/internal/awsstub"
	"github.com/LuD1161/SimpleChange/internal/server"
	"github.com/LuD1161/SimpleChange/internal/telemetry"
	"github.com/LuD1161/SimpleChange/internal/unexplained"
)

const (
	account    = "111111111111"
	org        = "e2e-org"
	roleArn    = "arn:aws:iam::111111111111:role/SimpleChangeReadOnly"
	externalID = "e2e-stub-external-id"
	assumedKey = "ASIASTUBASSUMEDE2E01"
	// requiredEnv makes a missing test database a failure instead of a skip,
	// so CI cannot go green without running this test.
	requiredEnv = "SIMPLE_CHANGE_E2E_REQUIRED"
	adminEnv    = "SIMPLE_CHANGE_TEST_DATABASE_URL"
)

// bin is the simple-change binary TestMain builds from this checkout.
var bin string

func TestMain(m *testing.M) {
	dir, err := os.MkdirTemp("", "simple-change-e2e-")
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	bin = filepath.Join(dir, "simple-change")
	build := exec.Command("go", "build", "-o", bin, "../cmd/simple-change")
	build.Stdout, build.Stderr = os.Stderr, os.Stderr
	if err := build.Run(); err != nil {
		fmt.Fprintln(os.Stderr, "build simple-change:", err)
		_ = os.RemoveAll(dir)
		os.Exit(1)
	}
	code := m.Run()
	_ = os.RemoveAll(dir)
	os.Exit(code)
}

// freshDatabase creates an empty database on the test server and returns its
// URL; it is dropped when the test ends.
func freshDatabase(t *testing.T) string {
	t.Helper()
	admin := os.Getenv(adminEnv)
	if admin == "" {
		if os.Getenv(requiredEnv) != "" {
			t.Fatalf("%s is set but %s is not: the end-to-end test cannot run", requiredEnv, adminEnv)
		}
		t.Skipf("set %s to run the end-to-end test", adminEnv)
	}
	rb := make([]byte, 5)
	_, _ = rand.Read(rb)
	name := "sc_e2e_" + hex.EncodeToString(rb)
	exec := func(stmt string) {
		t.Helper()
		ctx := context.Background()
		conn, err := pgx.Connect(ctx, admin)
		if err != nil {
			t.Fatal("connect to the test database server failed") // the error would show the URL
		}
		defer func() { _ = conn.Close(ctx) }()
		if _, err := conn.Exec(ctx, stmt); err != nil {
			t.Fatalf("%s: %v", stmt, err)
		}
	}
	exec("CREATE DATABASE " + name)
	t.Cleanup(func() { exec("DROP DATABASE IF EXISTS " + name + " WITH (FORCE)") })
	u, err := url.Parse(admin)
	if err != nil {
		t.Fatal("the test database URL does not parse")
	}
	u.Path = "/" + name
	return u.String()
}

// fixtureEvents reads every synthetic CloudTrail record the repository keeps
// for attribution (single records, JSONL, or {"Records": [...]}) and returns
// the ones recorded in account, as that account's LookupEvents would. It
// also returns the oldest event time.
func fixtureEvents(t *testing.T) ([]awsstub.Event, time.Time) {
	t.Helper()
	var paths []string
	for _, g := range []string{
		"../fixtures/cloudtrail/*.json",
		"../fixtures/cloudtrail-real/*.json",
		"../internal/attrib/testdata/context.jsonl",
		"../internal/cli/testdata/console_managed_bucket.json",
	} {
		m, err := filepath.Glob(g)
		if err != nil || len(m) == 0 {
			t.Fatalf("fixtures %s: %v", g, err)
		}
		for _, p := range m {
			if !strings.HasSuffix(p, ".expected.json") {
				paths = append(paths, p)
			}
		}
	}
	sort.Strings(paths)
	var evs []awsstub.Event
	oldest := time.Now()
	add := func(raw []byte) {
		var probe struct {
			Records   []json.RawMessage `json:"Records"`
			Recipient string            `json:"recipientAccountId"`
		}
		if err := json.Unmarshal(raw, &probe); err != nil {
			t.Fatal(err)
		}
		if probe.Records != nil {
			for _, r := range probe.Records {
				evs = appendRecord(t, evs, r, &oldest)
			}
			return
		}
		evs = appendRecord(t, evs, raw, &oldest)
	}
	for _, p := range paths {
		b, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		if strings.HasSuffix(p, ".jsonl") {
			for _, line := range bytes.Split(bytes.TrimSpace(b), []byte("\n")) {
				add(line)
			}
			continue
		}
		add(b)
	}
	return evs, oldest
}

func appendRecord(t *testing.T, evs []awsstub.Event, raw []byte, oldest *time.Time) []awsstub.Event {
	t.Helper()
	var acct struct {
		Recipient string `json:"recipientAccountId"`
	}
	if err := json.Unmarshal(raw, &acct); err != nil {
		t.Fatal(err)
	}
	if acct.Recipient != account {
		return evs
	}
	// Compact, as CloudTrail returns CloudTrailEvent on one line.
	var buf bytes.Buffer
	if err := json.Compact(&buf, raw); err != nil {
		t.Fatal(err)
	}
	ev, err := awsstub.FromRecord(buf.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	if ev.Time.Before(*oldest) {
		*oldest = ev.Time
	}
	return append(evs, ev)
}

// runBin runs the binary with exactly env (nothing is inherited, so no
// ambient AWS profile, credentials or database can leak in) and fails the
// test on a non-zero exit.
func runBin(t *testing.T, dir string, env []string, args ...string) (stdout, stderr string) {
	t.Helper()
	cmd := exec.Command(bin, args...)
	cmd.Dir, cmd.Env = dir, env
	var o, e bytes.Buffer
	cmd.Stdout, cmd.Stderr = &o, &e
	if err := cmd.Run(); err != nil {
		t.Fatalf("simple-change %s: %v\n%s", args[0], err, e.String())
	}
	return o.String(), e.String()
}

func getJSON(t *testing.T, u string, v any) {
	t.Helper()
	resp, err := http.Get(u)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET %s: %d", u, resp.StatusCode)
	}
	if err := json.NewDecoder(resp.Body).Decode(v); err != nil {
		t.Fatalf("GET %s: %v", u, err)
	}
}

// category names the attribution category an event falls in, for the counts
// this test pins. The first match wins, in this order: the two flags first
// (ClickOps is any console write, whoever made it and whether or not code
// manages the resource), then who.
func category(a *attrib.Result) string {
	switch {
	case a.ClickOps:
		return "clickops"
	case a.PlannedInCode == attrib.Yes:
		return "planned_in_code"
	case a.ActorKind == attrib.KindUnknown:
		return "unattributed"
	case a.ActorKind == attrib.KindRepo && a.Rule == "github_oidc":
		return "github_oidc"
	case a.ActorKind == attrib.KindPerson && a.Rule == "sso_session":
		return "sso_person"
	}
	return string(a.ActorKind) + "/" + a.Rule
}

// sidecar is the part of a fixture's expected-attribution file this test
// compares against.
type sidecar struct {
	EventID string `json:"event_id"`
	Actor   struct {
		Kind  string  `json:"kind"`
		Value *string `json:"value"`
	} `json:"actor"`
	Confidence string `json:"confidence"`
	ClickOps   bool   `json:"clickops"`
}

func readSidecar(t *testing.T, fixture string) sidecar {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "fixtures", fixture+".expected.json"))
	if err != nil {
		t.Fatal(err)
	}
	var sc sidecar
	if err := json.Unmarshal(b, &sc); err != nil {
		t.Fatal(err)
	}
	return sc
}

var servingRe = regexp.MustCompile(`serving http://([^/\s]+)/unexplained`)

// TestBackfillAttributeServe is the milestone-1 flow with no AWS account:
// fake AWS API, backfill into Postgres, attribution, API.
func TestBackfillAttributeServe(t *testing.T) {
	backfillAttributeServe(t, freshDatabase(t), "postgres")
}

// TestBackfillAttributeServeSQLite is the same flow on a SQLite file named
// by URL (ADR-0006): the same commands, the same counts.
func TestBackfillAttributeServeSQLite(t *testing.T) {
	backfillAttributeServe(t, "sqlite://"+filepath.Join(t.TempDir(), "e2e.db"), "sqlite")
}

// TestBackfillAttributeServeDefault is the flow a new user runs, with no
// database configured: backfill pipes JSONL into `timeline ingest`, which
// creates the default SQLite store (no `db migrate`), and every later
// command finds it there. The same counts again.
func TestBackfillAttributeServeDefault(t *testing.T) {
	backfillAttributeServe(t, "", "sqlite")
}

func backfillAttributeServe(t *testing.T, dbURL, backend string) {
	started := time.Now()
	work := t.TempDir()

	events, oldest := fixtureEvents(t)
	stub := awsstub.New()
	stub.AssumedKey = assumedKey
	stub.ExternalID = externalID
	stub.Add(events...)
	srv := httptest.NewServer(stub)
	t.Cleanup(srv.Close)

	// The fixtures carry fixed dates; walk back far enough to cover the
	// oldest of them whenever this runs, plus a day of slack.
	days := int(math.Ceil(time.Since(oldest).Hours()/24)) + 1

	// The Terraform state SimpleEvents writes for its fictional company:
	// it makes console writes to its resources ClickOps on code, and CI
	// writes to them planned in code.
	tfState, err := filepath.Abs("../internal/tfstate/testdata/simple-events-111111111111.tfstate")
	if err != nil {
		t.Fatal(err)
	}
	cfg := filepath.Join(work, "config.json")
	if err := os.WriteFile(cfg, []byte(`{"terraform":{"states":[{"source":`+jsonQuote(tfState)+`}]}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	// The IAM inventory's owner tag for the long-lived key user, and the
	// remediation role, as an operator would pass them.
	owners := filepath.Join(work, "owners.json")
	if err := os.WriteFile(owners, []byte(`{"arn:aws:iam::111111111111:user/deploy-legacy":"priya.sharma@example.com"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	attribArgs := []string{"--owners", owners, "--platform-role", "arn:aws:iam::111111111111:role/remediation-bot"}
	tel := filepath.Join(work, "telemetry.jsonl")
	env := []string{
		"HOME=" + work,
		"AWS_ENDPOINT_URL=" + srv.URL,
		"AWS_REGION=us-east-1",
		"AWS_ACCESS_KEY_ID=AKIASTUBCALLERE2E001",
		"AWS_SECRET_ACCESS_KEY=stub-caller-secret",
		"AWS_CONFIG_FILE=" + filepath.Join(work, "no-aws-config"),
		"AWS_SHARED_CREDENTIALS_FILE=" + filepath.Join(work, "no-aws-credentials"),
		"AWS_EC2_METADATA_DISABLED=true",
		"SIMPLE_CHANGE_DATABASE_URL=" + dbURL,
		"SIMPLE_CHANGE_FP_KEY=e2e-fingerprint-key-0123456789abcdef",
		"SIMPLE_CHANGE_NO_UPDATE_CHECK=1",
	}
	common := []string{"--org", org, "--telemetry", tel, "--state", filepath.Join(work, "state", "timeline.jsonl"), "--config", cfg}

	backfill := append([]string{"backfill", "--role-arn", roleArn, "--external-id", externalID,
		"--account", account, "--region", "us-west-2", "--days", fmt.Sprint(days), "--tps", "1000"}, common...)
	if dbURL != "" {
		// 1. Schema.
		runBin(t, work, env, "db", "migrate", "--telemetry", tel, "--config", cfg)
		// 2. Backfill through the SDK from the stub into the database (store mode).
		runBin(t, work, env, backfill...)
	} else {
		// 1-2. No database configured: backfill writes JSONL (pipe mode) and
		// ingest creates the default store and writes it.
		raw := filepath.Join(work, "backfill.jsonl")
		runBin(t, work, env, append(backfill, "--out", raw)...)
		runBin(t, work, env, append([]string{"timeline", "ingest", "--in", raw}, common...)...)
		if _, err := os.Stat(filepath.Join(work, "state", "simplechange.db")); err != nil {
			t.Fatalf("default store not created: %v", err)
		}
	}

	assumes := stub.Assumes()
	if len(assumes) != 1 || assumes[0].Get("RoleArn") != roleArn || assumes[0].Get("ExternalId") != externalID {
		t.Fatalf("AssumeRole requests = %v, want one for the role with the external ID", assumes)
	}
	streams := map[string]bool{}
	for _, c := range stub.Calls() {
		if c.AccessKey != assumedKey || c.Outcome != "ok" {
			t.Fatalf("LookupEvents call %+v: want it signed with the assumed key and answered", c)
		}
		streams[c.Region+"|"+c.AttrKey+"="+c.AttrVal] = true
	}
	// Two regions, each the management-writes stream plus five STS streams.
	if len(streams) != 12 {
		t.Fatalf("streams read = %d (%v), want 12", len(streams), streams)
	}
	// The streams serve the writes and the session-issuing STS calls; reads
	// such as DescribeInstances are never fetched.
	served := 0
	for _, e := range events {
		if !e.ReadOnly || slices.Contains([]string{"AssumeRole", "AssumeRoleWithWebIdentity", "AssumeRoleWithSAML", "GetSessionToken", "GetFederationToken"}, e.Name) {
			served++
		}
	}
	sums := readSummaries(t, tel)
	bf := sums[len(sums)-1]
	wantBackfillStore := backend
	if dbURL == "" {
		bf = sums[len(sums)-2]
		wantBackfillStore = "none" // pipe mode writes no store
		ing := sums[len(sums)-1]
		if ing.Run.Command != "timeline ingest" || ing.Error != "" || ing.Store["backend"] != backend || ing.Store["default_store"] != true {
			t.Fatalf("ingest summary: command %q error %q store %v; want the default %s store", ing.Run.Command, ing.Error, ing.Store, backend)
		}
	}
	bfTel, _ := bf.Store["backfill"].(map[string]any)
	if bf.Run.Command != "backfill" || bf.Error != "" || bfTel["events"] != float64(served) || bf.Store["backend"] != wantBackfillStore {
		t.Fatalf("backfill summary: command %q error %q events %v backend %v; want %d events on %s", bf.Run.Command, bf.Error, bfTel["events"], bf.Store["backend"], served, wantBackfillStore)
	}

	// 3. Attribution of everything stored.
	out, errOut := runBin(t, work, env, append(append([]string{"timeline", "attribute", "--out", "-"}, common...), attribArgs...)...)
	got := map[string]attrib.Event{}
	counts := map[string]int{}
	writes := 0
	scan := bufio.NewScanner(strings.NewReader(out))
	scan.Buffer(nil, 1<<20)
	for scan.Scan() {
		var ev attrib.Event
		if err := json.Unmarshal(scan.Bytes(), &ev); err != nil {
			t.Fatal(err)
		}
		got[ev.SourceEventID] = ev
		counts[category(&ev.Attribution)]++
		if ev.Write {
			writes++
		}
	}
	wantCounts := map[string]int{
		"sso_person":                5, // IAM Identity Center sessions, high
		"github_oidc":               1, // a GitHub Actions write to an unmanaged bucket
		"planned_in_code":           3, // GitHub Actions writes to Terraform-managed resources
		"clickops":                  4, // console writes, the root user's included
		"unattributed":              2, // nobody to attribute to: never guessed
		"person/role_chain":         1,
		"person/iam_user_owner_tag": 2,
		"platform/platform_role":    1,
		"automation/aws_service":    1,
	}
	if !maps.Equal(counts, wantCounts) {
		t.Errorf("attribution counts per category = %v\nwant %v", counts, wantCounts)
	}
	if want := "attributed 20 events: 2 unattributed, 4 ClickOps"; !strings.Contains(errOut, want) {
		t.Errorf("attribute stderr %q, want %q", errOut, want)
	}

	// 4. The API over the same store.
	base, stop := startServe(t, work, env, append(append([]string{"serve", "--addr", "127.0.0.1:0"}, common...), attribArgs...))
	var page server.UnexplainedResponse
	getJSON(t, base+"/sec/change/unexplained?limit=200&per_group=50", &page)
	byReason := map[unexplained.Reason][]string{}
	for _, g := range page.Groups {
		for _, c := range g.Changes {
			for _, r := range c.Reasons {
				byReason[r] = append(byReason[r], c.ID)
			}
		}
	}
	for r := range byReason {
		sort.Strings(byReason[r])
	}
	n := page.Progress.Counts
	if page.Org != org || n.Changes != writes || n.Unexplained != 8 || page.Matched != 8 ||
		len(byReason[unexplained.ReasonClickOps]) != 4 || len(byReason[unexplained.ReasonUnattributed]) != 2 || len(byReason[unexplained.ReasonLowConfidence]) != 2 {
		t.Errorf("unexplained: org %q changes %d (want %d writes) unexplained %d matched %d by reason %v", page.Org, n.Changes, writes, n.Unexplained, page.Matched, byReason)
	}

	// A few concrete records, through GET /sec/change/events/{id}, checked
	// against the fixtures' expected-attribution sidecars.
	event := func(fixture string) (sidecar, unexplained.Change) {
		t.Helper()
		sc := readSidecar(t, fixture)
		var resp server.EventResponse
		getJSON(t, base+"/sec/change/events/"+sc.EventID, &resp)
		if resp.ID != sc.EventID || len(resp.Changes) == 0 {
			t.Fatalf("%s: event response %+v", fixture, resp)
		}
		return sc, resp.Changes[0]
	}
	actor := func(a *unexplained.Attribution) string {
		if a.Ref != "" {
			return a.ActorID + "@" + a.Ref
		}
		return a.ActorID
	}
	for _, c := range []struct {
		fixture, rule, managed, planned string
		reasons                         []unexplained.Reason
	}{
		// SSO person: the session name is the Identity Center user.
		{"cloudtrail/sso_cli_write_not_managed", "sso_session", unexplained.No, unexplained.No, nil},
		// GitHub Actions OIDC, walked back to the AssumeRoleWithWebIdentity
		// that issued the session's key; the role is Terraform-managed.
		{"cloudtrail/gha_oidc_followup_put_role_policy", "github_oidc", unexplained.Yes, unexplained.Yes, nil},
		// Terraform planned: the CI role writing a managed SSM parameter.
		{"cloudtrail/terraform_ci_role_write", "github_oidc", unexplained.Yes, unexplained.Yes, nil},
		// ClickOps on code: a console write to a managed security group.
		{"cloudtrail/clickops_console_write", "sso_session", unexplained.Yes, unexplained.No, []unexplained.Reason{unexplained.ReasonClickOps}},
		// ClickOps on a resource no Terraform state declares: the root user
		// creating an access key in the console. ClickOps is the console
		// write itself, whether or not code manages the resource.
		{"cloudtrail/root_create_access_key", "root", unexplained.Unknown, unexplained.No, []unexplained.Reason{unexplained.ReasonClickOps}},
		// Unattributed: an untagged IAM user's key, on a managed parameter.
		{"cloudtrail/iam_user_key_put_parameter_unattributed", "unattributed", unexplained.Yes, unexplained.No, []unexplained.Reason{unexplained.ReasonUnattributed}},
	} {
		sc, ch := event(c.fixture)
		a := ch.Attribution
		wantKind, wantActor := sc.Actor.Kind, ""
		if wantKind == "none" { // the sidecars' word for the API's "unknown"
			wantKind = unexplained.ActorUnknown
		}
		if sc.Actor.Value != nil {
			wantActor = *sc.Actor.Value
		}
		if a.ActorKind != wantKind ||
			actor(&a) != wantActor || a.Confidence != sc.Confidence || a.Rule != c.rule ||
			a.ClickOps != sc.ClickOps || a.ManagedInCode != c.managed || a.PlannedInCode != c.planned || !slices.Equal(ch.Reasons, c.reasons) {
			t.Errorf("%s: %s %s %s/%s clickops=%v managed=%s planned=%s reasons=%v; sidecar says %s %q %s clickops=%v",
				c.fixture, ch.ID, a.ActorKind, actor(&a), a.Rule, a.ClickOps, a.ManagedInCode, a.PlannedInCode, ch.Reasons,
				sc.Actor.Kind, wantActor, sc.Confidence, sc.ClickOps)
		}
	}
	// The immutable OIDC subject carries GitHub's numeric owner and repo ids.
	if _, ch := event("cloudtrail-real/gha_oidc_immutable_put_bucket_tagging"); ch.Attribution.OwnerID == "" || ch.Attribution.RepoID == "" {
		t.Errorf("immutable-subject write lacks owner_id/repo_id: %+v", ch.Attribution)
	}
	if _, ch := event("cloudtrail/clickops_console_write"); ch.Attribution.CodeAddress != "aws_security_group.sg_1" {
		t.Errorf("ClickOps write code address %q, want aws_security_group.sg_1", ch.Attribution.CodeAddress)
	}
	if resp, err := http.Get(base + "/sec/change/events/no-such-event"); err != nil || resp.StatusCode != http.StatusNotFound {
		t.Errorf("unknown event: %v %v", resp, err)
	} else {
		_ = resp.Body.Close()
	}

	// serve's telemetry line counts the requests it answered.
	stop()
	sums = readSummaries(t, tel)
	sv := sums[len(sums)-1]
	if sv.Run.Command != "serve" || sv.Serve == nil || sv.Serve.Routes["api_unexplained"].Requests != 1 || sv.Serve.Routes["api_event"].Requests != 9 {
		t.Errorf("serve telemetry %+v", sv.Serve)
	}

	elapsed := time.Since(started)
	t.Logf("end-to-end: %d events served, %d attributed, %d changes, %d unexplained, in %s", served, len(got), n.Changes, n.Unexplained, elapsed.Round(time.Millisecond))
	if elapsed > 60*time.Second {
		t.Errorf("end-to-end run took %s, over its 60s budget", elapsed)
	}
}

// startServe starts `serve` on a free loopback port and returns its base URL
// and a stop func that interrupts it (as Ctrl-C does) and checks it exits 0.
func startServe(t *testing.T, dir string, env, args []string) (string, func()) {
	t.Helper()
	cmd := exec.Command(bin, args...)
	cmd.Dir, cmd.Env = dir, env
	stderr, err := cmd.StderrPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	stopped := false
	stop := func() {
		if stopped {
			return
		}
		stopped = true
		_ = cmd.Process.Signal(os.Interrupt)
		done := make(chan error, 1)
		go func() { done <- cmd.Wait() }()
		select {
		case err := <-done:
			if err != nil {
				t.Errorf("serve exited with %v", err)
			}
		case <-time.After(15 * time.Second):
			_ = cmd.Process.Kill()
			t.Error("serve did not stop within 15s of an interrupt")
		}
	}
	t.Cleanup(stop)
	addr := make(chan string, 1)
	go func() {
		s := bufio.NewScanner(stderr)
		for s.Scan() {
			if m := servingRe.FindStringSubmatch(s.Text()); m != nil {
				addr <- m[1]
			}
		}
	}()
	select {
	case a := <-addr:
		return "http://" + a, stop
	case <-time.After(20 * time.Second):
		t.Fatal("serve did not start within 20s")
	}
	return "", stop
}

func jsonQuote(s string) string {
	b, _ := json.Marshal(s)
	return string(b)
}

func readSummaries(t *testing.T, path string) []telemetry.Summary {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var out []telemetry.Summary
	for _, line := range strings.Split(strings.TrimSpace(string(b)), "\n") {
		var s telemetry.Summary
		if err := json.Unmarshal([]byte(line), &s); err != nil {
			t.Fatal(err)
		}
		out = append(out, s)
	}
	return out
}
