package attrib

import (
	"bytes"
	"encoding/json"
	"fmt"
	"testing"

	"github.com/LuD1161/SimpleChange/internal/sqlitestore"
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
	scalePart(t, d, "111111111111", 200)
	var late []timeline.Row
	for i := range 5 {
		late = append(late, roleCall(fmt.Sprintf("late-%d", i), 100+i, fmt.Sprintf("ASIAEXAMPLELATE%05d", i)), carolCall(fmt.Sprintf("c-%d", i), 200+i))
	}
	store1(t, d, late)
	mustUpdate(t, d, UpdateOptions{}, ModeFill)

	scalePart(t, d, "222222222222", 200)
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
// what the full engine prints.
func TestRefillMatchesIncremental(t *testing.T) {
	setRefill(t, 1<<30, 0.25)
	inc := refillStore(t)
	ri := mustUpdate(t, inc, UpdateOptions{}, ModeIncremental)

	setRefill(t, 1, 0.25)
	ref := refillStore(t)
	tel := &IncrTelemetry{}
	rr := mustUpdate(t, ref, UpdateOptions{Tel: tel}, ModeRefill)

	if rr.New != ri.New || rr.ReopenedExisting != ri.ReopenedExisting || rr.Pending != ri.New+ri.ReopenedExisting {
		t.Errorf("refill counts %+v, incremental %+v", rr, ri)
	}
	if rr.Reopened["K"] == 0 || rr.Reopened["U"] == 0 || rr.Stored != 210 {
		t.Errorf("refill triggers or stored count: %+v", rr)
	}
	if rr.Attributed != 411 {
		t.Errorf("refill wrote %d answers, want every one (411)", rr.Attributed)
	}
	if got := tel.Snapshot()["runs"].(map[string]uint64)[ModeRefill]; got != 1 {
		t.Errorf("telemetry runs.refill = %d", got)
	}
	a, b := storedOutput(t, inc), storedOutput(t, ref)
	if a != b {
		t.Fatalf("refill and incremental answers differ:\nincremental %s\nrefill      %s", a, b)
	}
	if n := bytes.Count([]byte(a), []byte("\n")); n != 411 {
		t.Fatalf("%d events printed, want 411", n)
	}
	same(t, inc, Config{}, nil)
	same(t, ref, Config{}, nil)
	// The answers are current, and the next run adds nothing.
	mustUpdate(t, ref, UpdateOptions{}, ModeCurrent)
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
