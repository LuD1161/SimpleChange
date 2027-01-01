package cli

import (
	"database/sql"
	"fmt"
	"math/rand/v2"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/LuD1161/SimpleChange/internal/pgstore"
)

// Bytes of the default SQLite store, indexes included, that one more change
// and one more STS session may cost. A change that needs more raises the
// number here, in the open, with the reason in its commit.
const (
	// changeBudget was 2000 before the timeline event-order index
	// (2026-12-31), which adds about 1 B per change. The same tree measures
	// differently on different hosts: 2001 where the index commit was
	// measured (CI's Linux runner passes under 2010), 2032 to 2034 on
	// another Linux host (GOMAXPROCS 1 to 16, the same at the index commit
	// and now), and 2051 on macOS. The spread is between hosts, not a
	// change in what is stored, so the budget is the highest seen plus a
	// margin of about 2.4%, one number for every OS. A change that pushes
	// any host past it still fails here.
	changeBudget  = 2100
	copyBudget    = 2500 // with --raw copy
	sessionBudget = 250  // 283 before the session indexes were keyed on suffixes (ADR-0021), 235 after
)

// writeHeavy is an account that mostly writes: workflow callbacks and starts,
// image pushes with their layers, and ordinary changes, all by role sessions
// of services, whose AssumeRole calls it holds too. Reads would not grow the
// store, so it has none.
type writeHeavy struct {
	r *rand.Rand
	b strings.Builder
	n int
}

func (w *writeHeavy) hex(n int) string {
	var b strings.Builder
	for range n {
		b.WriteByte("0123456789abcdef"[w.r.IntN(16)])
	}
	return b.String()
}

func (w *writeHeavy) id() string {
	return w.hex(8) + "-" + w.hex(4) + "-4" + w.hex(3) + "-8" + w.hex(3) + "-" + w.hex(12)
}

func (w *writeHeavy) add(service, name, identity, request, response string) {
	w.n++
	at := time.Date(2026, 10, 1, 0, 0, 0, 0, time.UTC).Add(time.Duration(w.n) * time.Second).Format(time.RFC3339)
	fmt.Fprintf(&w.b, `{"eventVersion":"1.11","userIdentity":%s,"eventTime":%q,"eventSource":"%s.amazonaws.com","eventName":%q,"awsRegion":"us-east-1","sourceIPAddress":"192.0.2.%d",`+
		`"userAgent":"aws-sdk-java/2.25.60 Linux/5.10.0 OpenJDK_64-Bit_Server_VM/17.0.11 Java/17.0.11 exec-env/AWS_ECS_FARGATE","requestParameters":%s,"responseElements":%s,"requestID":%q,"eventID":%q,`+
		`"readOnly":%t,"eventType":"AwsApiCall","managementEvent":true,"recipientAccountId":"111111111111","eventCategory":"Management","tlsDetails":{"tlsVersion":"TLSv1.3","cipherSuite":"TLS_AES_128_GCM_SHA256","clientProvidedHostHeader":"%s.us-east-1.amazonaws.com"}}`+"\n",
		identity, at, service, name, 1+w.r.IntN(250), request, response, w.id(), w.id(), service == "sts", service)
}

func (w *writeHeavy) role() string {
	role, name := w.r.IntN(40), w.hex(32)
	return fmt.Sprintf(`{"type":"AssumedRole","principalId":"AROAEXAMPLE%05d:%s","arn":"arn:aws:sts::111111111111:assumed-role/service-%d/%s","accountId":"111111111111","accessKeyId":"ASIAEXAMPLE%s",`+
		`"sessionContext":{"sessionIssuer":{"type":"Role","principalId":"AROAEXAMPLE%05d","arn":"arn:aws:iam::111111111111:role/service-%d","accountId":"111111111111","userName":"service-%d"}}}`,
		role, name, role, name, strings.ToUpper(w.hex(9)), role, role, role)
}

// change adds one stored change; callback one call the rule set ignores;
// session one AssumeRole by a service.
func (w *writeHeavy) change() {
	switch w.r.IntN(10) {
	case 0, 1, 2, 3, 4:
		w.add("states", "StartExecution", w.role(), fmt.Sprintf(`{"stateMachineArn":"arn:aws:states:us-east-1:111111111111:stateMachine:flow-%d","name":%q,"input":"{\"id\":\"%s\"}"}`, w.r.IntN(30), w.id(), w.hex(200)),
			fmt.Sprintf(`{"executionArn":"arn:aws:states:us-east-1:111111111111:execution:flow:%s"}`, w.id()))
	case 5, 6:
		w.add("ecr", "PutImage", w.role(), fmt.Sprintf(`{"registryId":"111111111111","repositoryName":"app-%d","imageTag":%q,"imageManifest":"{\"layers\":[\"%s\"]}"}`, w.r.IntN(60), w.hex(40), w.hex(600)), "null")
	default:
		w.add("s3", "PutBucketTagging", w.role(), fmt.Sprintf(`{"bucketName":"example-%d","Tagging":{"TagSet":{"Tag":[{"Key":"rev","Value":%q},{"Key":"team","Value":"t%d"}]}}}`, w.r.IntN(3000), w.hex(12), w.r.IntN(9)), "null")
	}
}

func (w *writeHeavy) callback() {
	if w.r.IntN(3) > 0 {
		w.add("states", []string{"SendTaskSuccess", "SendTaskHeartbeat", "SendTaskFailure"}[w.r.IntN(3)], w.role(), fmt.Sprintf(`{"taskToken":%q}`, w.hex(400)), "null")
		return
	}
	w.add("ecr", []string{"InitiateLayerUpload", "UploadLayerPart", "CompleteLayerUpload"}[w.r.IntN(3)], w.role(), fmt.Sprintf(`{"repositoryName":"app-%d","uploadId":%q}`, w.r.IntN(60), w.id()), "null")
}

func (w *writeHeavy) session() {
	role, name := w.r.IntN(40), w.hex(32)
	w.add("sts", "AssumeRole", `{"type":"AWSService","invokedBy":"ecs-tasks.amazonaws.com"}`,
		fmt.Sprintf(`{"roleArn":"arn:aws:iam::111111111111:role/service-%d","roleSessionName":%q}`, role, name),
		fmt.Sprintf(`{"credentials":{"accessKeyId":"ASIAEXAMPLE%s","expiration":"Oct 2, 2026, 12:00:00 AM"},"assumedRoleUser":{"arn":"arn:aws:sts::111111111111:assumed-role/service-%d/%s"}}`, strings.ToUpper(w.hex(9)), role, name))
}

// storeSize ingests the workload into a new default store and returns its
// size without free pages, and how many changes and sessions it holds.
func storeSize(t *testing.T, raw string, changes, callbacks, sessions int) (size, rows, kept int64) {
	t.Helper()
	w := &writeHeavy{r: rand.New(rand.NewPCG(1, 2))}
	for i := range max(changes, callbacks, sessions) {
		if i < sessions {
			w.session()
		}
		if i < changes {
			w.change()
		}
		if i < callbacks {
			w.callback()
		}
	}
	dir := t.TempDir()
	in, state := filepath.Join(dir, "in.jsonl"), filepath.Join(dir, "state", "timeline.jsonl")
	if err := os.WriteFile(in, []byte(w.b.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	if r := sc(t, "timeline", "ingest", "--raw", raw, "--state", state, "--telemetry", "off", "--in", in); r.code != 0 {
		t.Fatal(r.stderr)
	}
	db, err := sql.Open("sqlite", filepath.Join(filepath.Dir(state), DefaultDBFile))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	if err := db.QueryRow(`SELECT (SELECT page_count FROM pragma_page_count) * (SELECT page_size FROM pragma_page_size) - (SELECT freelist_count FROM pragma_freelist_count) * (SELECT page_size FROM pragma_page_size),
  (SELECT count(*) FROM sc_timeline_rows), (SELECT count(*) FROM sc_sessions)`).Scan(&size, &rows, &kept); err != nil {
		t.Fatal(err)
	}
	return size, rows, kept
}

// The store grows with changes, within a budget per change and per session,
// and not with calls the rule set ignores.
func TestDatabaseSizeBudget(t *testing.T) {
	t.Setenv(pgstore.URLEnv, "")
	const n = 4000
	for raw, budget := range map[string]int64{"pointer": changeBudget, "copy": copyBudget} {
		t.Run(raw, func(t *testing.T) {
			empty, _, _ := storeSize(t, raw, 1, 0, 0)
			size, rows, kept := storeSize(t, raw, n, 0, 0)
			if rows < n || kept != 0 {
				t.Fatalf("%d rows, %d sessions: want a row for each of %d changes", rows, kept, n)
			}
			perChange := (size - empty) / n
			t.Logf("%d bytes per change, budget %d", perChange, budget)
			if perChange > budget {
				t.Errorf("a stored change takes %d bytes, over the budget of %d", perChange, budget)
			}
			noisy, noisyRows, _ := storeSize(t, raw, n, 5*n, 0)
			if noisyRows != rows || noisy-size > size/50 {
				t.Errorf("%d ignored calls grew the store by %d bytes and %d rows", 5*n, noisy-size, noisyRows-rows)
			}
		})
	}
	size, _, _ := storeSize(t, "pointer", n, 0, 0)
	busy, _, kept := storeSize(t, "pointer", n, 0, n)
	perSession := (busy - size) / n
	t.Logf("%d bytes per session, budget %d", perSession, sessionBudget)
	if kept != n || perSession > sessionBudget {
		t.Errorf("%d of %d sessions take %d bytes each, over the budget of %d", kept, n, perSession, sessionBudget)
	}
}
