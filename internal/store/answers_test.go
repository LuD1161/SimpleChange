package store

import (
	"context"
	"testing"
	"time"

	"github.com/LuD1161/SimpleChange/internal/telemetry"
)

// attributionStore has every stored-attribution side; the embedded
// interfaces are never called, only asserted.
type attributionStore struct {
	*Memory
	Answers
	Reopens
}

func (attributionStore) PutManualActor(context.Context, string, ManualActor) (int64, error) {
	return 0, nil
}
func (attributionStore) RevokeManualActor(context.Context, string, int64, string, time.Time) error {
	return nil
}
func (attributionStore) ManualActors(context.Context, string, bool) ([]ManualActor, error) {
	return nil, nil
}

// The stored-attribution sides are found through the telemetry wrapper,
// and a store without them (the in-memory store) reports false, so the
// commands attribute in full instead.
func TestAttributionSidesOf(t *testing.T) {
	full := attributionStore{Memory: NewMemory()}
	for name, s := range map[string]Store{"bare": full, "instrumented": Instrumented(full, &telemetry.Store{})} {
		_, a := AnswersOf(s)
		_, r := ReopensOf(s)
		_, m := ManualActorsOf(s)
		if !a || !r || !m {
			t.Errorf("%s: answers %v, reopens %v, manual %v", name, a, r, m)
		}
	}
	mem := Instrumented(NewMemory(), &telemetry.Store{})
	_, a := AnswersOf(mem)
	_, r := ReopensOf(mem)
	_, m := ManualActorsOf(mem)
	if a || r || m {
		t.Errorf("memory store: answers %v, reopens %v, manual %v", a, r, m)
	}
}

func TestSameMeta(t *testing.T) {
	m := AttrMeta{Mark: 3, Engine: "e", Config: "c", State: []byte("s")}
	if !SameMeta(m, true, &AttrMeta{Mark: 3, Engine: "e", Config: "c", State: []byte("s")}) {
		t.Error("equal rows differ")
	}
	if SameMeta(m, true, &AttrMeta{Mark: 4, Engine: "e", Config: "c", State: []byte("s")}) {
		t.Error("another mark matched")
	}
	if SameMeta(m, true, &AttrMeta{None: true}) || !SameMeta(AttrMeta{}, false, &AttrMeta{None: true}) {
		t.Error("None is not 'no row stored'")
	}
	if SameMeta(AttrMeta{}, false, &m) {
		t.Error("no row matched a row")
	}
}
