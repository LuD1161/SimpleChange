package attrib

import (
	"bytes"
	"encoding/json"
	"fmt"
	"testing"
	"time"

	"github.com/LuD1161/SimpleChange/internal/sqlitestore"
	"github.com/LuD1161/SimpleChange/internal/store"
	"github.com/LuD1161/SimpleChange/internal/timeline"
)

// setRefill sets the refill thresholds for one test.
func setRefill(t *testing.T, minPending int, share float64) {
	t.Helper()
	oldMin, oldShare := refillMin, refillShare
	refillMin, refillShare = minPending, share
	t.Cleanup(func() { refillMin, refillShare = oldMin, oldShare })
}

// refillStore is a filled store with a second account's changes stored
// after the fill (half of the store), and inputs that reopen stored
// answers: sessions for keys part A's calls used before their sessions
// were stored, an owner tag on carol, and a part A change replaced with
// another actor.
func refillStore(t *testing.T) *sqlitestore.DB {
	t.Helper()
	d := answerDB(t)
	scalePart(t, d, "111111111111", 200, 0)
	var late []timeline.Row
	for i := range 5 {
		late = append(late, roleCall(fmt.Sprintf("late-%d", i), 100+i, fmt.Sprintf("ASIAEXAMPLELATE%05d", i)), carolCall(fmt.Sprintf("c-%d", i), 200+i))
	}
	store1(t, d, late)
	mustUpdate(t, d, UpdateOptions{}, ModeFill)

	scalePart(t, d, "222222222222", 200, 0)
	var sessions []timeline.Session
	for i := range 5 {
		sessions = append(sessions, carolSession(fmt.Sprintf("ls-%d", i), fmt.Sprintf("ASIAEXAMPLELATE%05d", i)))
	}
	replaced := roleCall(scaleID("e", "111111111111", 3), 50, "ASIAEXAMPLELATE00001")
	store1(t, d, []timeline.Row{userRow("tag", "carol", "update", `[{"key":"owner","value":"carol@example.com"}]`, 300), replaced}, sessions...)
	return d
}

func storedOutput(t *testing.T, d *sqlitestore.DB) string {
	t.Helper()
	eng, err := NewForStore(ctx, d, "o", Options{})
	if err != nil {
		t.Fatal(err)
	}
	var b bytes.Buffer
	if err := EachStoredEvent(ctx, d, d, "o", eng, nil, func(ev *Event) error { return json.NewEncoder(&b).Encode(ev) }); err != nil {
		t.Fatal(err)
	}
	return b.String()
}

// A refill stores the answers the incremental path does, and both print
// what the full engine prints: one the new changes alone make a refill
// (it skips the reopen lookups), and one only the reopened answers push
// over the share.
func TestRefillMatchesIncremental(t *testing.T) {
	setRefill(t, 1<<30, 0.25)
	inc := refillStore(t)
	ri := mustUpdate(t, inc, UpdateOptions{}, ModeIncremental)
	want := storedOutput(t, inc)
	if n := bytes.Count([]byte(want), []byte("\n")); n != 411 {
		t.Fatalf("%d events printed, want 411", n)
	}
	if ri.ReopenedExisting == 0 || ri.Lookups == 0 {
		t.Fatalf("the store reopens nothing: %+v", ri)
	}
	total := float64(210 + ri.New)

	// New changes alone are a quarter of the store or more.
	setRefill(t, 1, 0.25)
	early := refillStore(t)
	tel := &IncrTelemetry{}
	re := mustUpdate(t, early, UpdateOptions{Tel: tel}, ModeRefill)
	if re.New != ri.New || re.Pending != ri.New || re.ReopenedExisting != 0 || re.Lookups != 0 || re.Stored != 210 {
		t.Errorf("early refill counts %+v, incremental %+v", re, ri)
	}
	if got := tel.Snapshot()["runs"].(map[string]uint64)[ModeRefill]; got != 1 {
		t.Errorf("telemetry runs.refill = %d", got)
	}

	// Only with the reopened answers is the share reached.
	setRefill(t, 1, (float64(ri.New)+float64(ri.ReopenedExisting)/2)/total)
	late := refillStore(t)
	rl := mustUpdate(t, late, UpdateOptions{}, ModeRefill)
	if rl.New != ri.New || rl.ReopenedExisting != ri.ReopenedExisting || rl.Pending != ri.New+ri.ReopenedExisting {
		t.Errorf("late refill counts %+v, incremental %+v", rl, ri)
	}
	if rl.Reopened["K"] == 0 || rl.Reopened["U"] == 0 || rl.Stored != 210 {
		t.Errorf("late refill triggers or stored count: %+v", rl)
	}

	for name, d := range map[string]*sqlitestore.DB{"early": early, "late": late} {
		r := map[string]UpdateResult{"early": re, "late": rl}[name]
		if r.Attributed != 411 {
			t.Errorf("%s refill wrote %d answers, want every one (411)", name, r.Attributed)
		}
		if got := storedOutput(t, d); got != want {
			t.Fatalf("%s refill and incremental answers differ:\nincremental %s\nrefill      %s", name, want, got)
		}
		same(t, d, Config{}, nil)
		// The answers are current, and the next run adds nothing.
		mustUpdate(t, d, UpdateOptions{}, ModeCurrent)
	}
	same(t, inc, Config{}, nil)
}

// Below either threshold, and on ingest, the run stays incremental.
func TestRefillThresholds(t *testing.T) {
	for _, c := range []struct {
		name  string
		min   int
		share float64
		o     UpdateOptions
	}{
		{"few pending", 1000, 0.25, UpdateOptions{}},
		{"small share", 1, 1.01, UpdateOptions{}}, // the owner tag reopens every part A answer
		{"ingest", 1, 0.25, UpdateOptions{StoredConfig: true, NoFill: true}},
	} {
		t.Run(c.name, func(t *testing.T) {
			setRefill(t, c.min, c.share)
			d := refillStore(t)
			mustUpdate(t, d, c.o, ModeIncremental)
			same(t, d, Config{}, nil)
		})
	}
}

// storedBytes is every stored answer of org "o" as the store holds it
// (key, time and compressed bytes), in event order.
func storedBytes(t *testing.T, d *sqlitestore.DB) string {
	t.Helper()
	var b bytes.Buffer
	lo := store.AnswerKey{OccurredAt: time.Unix(0, 0).UTC()}
	hi := store.AnswerKey{OccurredAt: time.Date(2200, 1, 1, 0, 0, 0, 0, time.UTC)}
	if err := d.AnswersBetween(ctx, "o", lo, hi, func(a *store.StoredAnswer) error {
		fmt.Fprintf(&b, "%s %s %s %x\n", a.OccurredAt.Format(time.RFC3339Nano), a.Key.Tenant, a.Key.EventID, a.Answer)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	return b.String()
}

// A fill worked out on several goroutines, in chunks smaller than a batch
// so that chunks straddle batches and come back out of order, stores the
// same bytes as one worked out on one goroutine, links included: the
// incremental run after each changes the same answers.
func TestParallelFillMatchesSerial(t *testing.T) {
	oldWorkers, oldChunk := fillWorkers, fillChunkEvents
	t.Cleanup(func() { fillWorkers, fillChunkEvents = oldWorkers, oldChunk })
	setRefill(t, 1<<30, 0.25)
	run := func(workers, chunk int) (*sqlitestore.DB, UpdateResult) {
		fillWorkers = func() int { return workers }
		fillChunkEvents = chunk
		d := refillStore(t) // filled with these settings, then part B stored
		return d, mustUpdate(t, d, UpdateOptions{}, ModeIncremental)
	}
	one, r1 := run(1, 256)
	many, r4 := run(4, 7)
	if r1.Attributed != r4.Attributed || r1.ReopenedExisting != r4.ReopenedExisting || r1.ReopenedExisting == 0 {
		t.Errorf("incremental after serial fill %+v, after parallel fill %+v", r1, r4)
	}
	if a, b := storedBytes(t, one), storedBytes(t, many); a != b {
		t.Fatalf("stored answers differ:\none worker %s\nfour       %s", a, b)
	}
	// And a refill on four workers stores what the incremental path did.
	setRefill(t, 1, 0.25)
	fillWorkers, fillChunkEvents = func() int { return 4 }, 5
	ref := refillStore(t)
	rr := mustUpdate(t, ref, UpdateOptions{Batch: 50}, ModeRefill)
	if rr.Workers != 4 {
		t.Errorf("refill workers %d, want 4", rr.Workers)
	}
	if a, b := storedOutput(t, one), storedOutput(t, ref); a != b {
		t.Fatalf("parallel refill and incremental answers differ:\nincremental %s\nrefill      %s", a, b)
	}
	same(t, ref, Config{}, nil)
}

// A refill can also become certain only after a link reopens many stored
// answers (the new changes alone are below the share): the pending keys
// switch to fingerprints mid-query and the result matches the incremental
// run answer for answer and count for count.
func TestRefillFromReopenedLinksMatchesIncremental(t *testing.T) {
	seed := func(t *testing.T) *sqlitestore.DB {
		d := answerDB(t)
		const key = "ASIAEXAMPLEKEY00000001"
		rows := make([]timeline.Row, 0, 10)
		for i := 0; i < 10; i++ {
			rows = append(rows, roleCall(fmt.Sprintf("old-%d", i), 10+i, key))
		}
		store1(t, d, rows)
		mustUpdate(t, d, UpdateOptions{}, ModeFill)
		store1(t, d, []timeline.Row{carolCall("new", 100)}, carolSession("s-key", key))
		return d
	}
	inc, ref := seed(t), seed(t)
	oldMin, oldShare := refillMin, refillShare
	defer func() { refillMin, refillShare = oldMin, oldShare }()
	refillMin, refillShare = 1<<30, 0.25
	ri := mustUpdate(t, inc, UpdateOptions{StoredConfig: true, NoFill: true}, ModeIncremental)
	refillMin, refillShare = 1, 0.25
	rr := mustUpdate(t, ref, UpdateOptions{StoredConfig: true}, ModeRefill)
	if ri.New != rr.New || ri.ReopenedExisting != rr.ReopenedExisting || rr.Pending != ri.New+ri.ReopenedExisting || rr.Stored != 10 {
		t.Fatalf("refill counts %+v, incremental %+v", rr, ri)
	}
	if rr.Reopened[string(store.LinkAccessKey)] == 0 {
		t.Errorf("refill reopened by key: %+v", rr.Reopened)
	}
	for k, v := range ri.Reopened {
		if rr.Reopened[k] != v {
			t.Errorf("reopened[%s] refill %d, incremental %d", k, rr.Reopened[k], v)
		}
	}
	if a, b := storedOutput(t, inc), storedOutput(t, ref); a != b {
		t.Fatalf("answers differ:\nincremental\n%s\nrefill\n%s", a, b)
	}
	same(t, ref, Config{}, nil)
}

// A pending count between the truncated and exact refill share must stay
// incremental and still write its answers (the fingerprint switch and the
// refill decision use the same comparison).
func TestRefillShareNoTruncation(t *testing.T) {
	d := answerDB(t)
	const key = "ASIAEXAMPLEKEY00000001"
	rows := make([]timeline.Row, 0, 10)
	for i := 0; i < 8; i++ {
		rows = append(rows, roleCall(fmt.Sprintf("old-%d", i), 10+i, key))
	}
	rows = append(rows, carolCall("other-1", 30), carolCall("other-2", 31))
	store1(t, d, rows)
	mustUpdate(t, d, UpdateOptions{}, ModeFill)
	store1(t, d, []timeline.Row{carolCall("new", 100)}, carolSession("s-key", key))
	oldMin, oldShare := refillMin, refillShare
	defer func() { refillMin, refillShare = oldMin, oldShare }()
	refillMin, refillShare = 1, 0.85
	// 1 new + 8 reopened = 9 pending; 9 >= 0.85*(10+1)=9.35 is false.
	res := mustUpdate(t, d, UpdateOptions{StoredConfig: true}, ModeIncremental)
	if res.New != 1 || res.ReopenedExisting != 8 || res.Attributed != 9 {
		t.Fatalf("incremental result %+v, want new 1, reopened 8, attributed 9", res)
	}
	same(t, d, Config{}, nil)
}
