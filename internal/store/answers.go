package store

import (
	"context"
	"errors"
	"time"

	"github.com/LuD1161/SimpleChange/internal/timeline"
)

// Answers is the stored attribution answers of ADR-0022: each change's
// answer is computed once and stored with the links it read, and a later
// run recomputes only the new changes and the answers a new input reopens.
// Like Cursors, it is kept only by a database store; a caller asks for it
// on its own and falls back to attributing every change when the store does
// not have it.
//
// The store treats an answer as opaque bytes (package attrib encodes it);
// it keeps the answer, its links, an ingest sequence on every timeline row
// and session, and one meta row per org. The conformance suite is
// storetest.RunAnswers.
type Answers interface {
	// TopSeq returns the highest ingest sequence number any committed write
	// was given (0 before the first). Every timeline row and session written
	// or replaced with different content carries the sequence number of the
	// transaction that wrote it, and numbers follow commit order: once
	// TopSeq returns S, no later commit writes a number at or below S. On
	// Postgres the read takes the org's ingest lock (ADR-0022 section 1).
	TopSeq(ctx context.Context, org string) (int64, error)
	// ChangedRows calls fn with the event key and subject of each of org's
	// timeline rows whose sequence number is in (after, upTo], in no
	// particular order; an event with several such rows is reported once per
	// row. Rows stored before the store kept sequence numbers carry 0.
	ChangedRows(ctx context.Context, org string, after, upTo int64, fn func(k timeline.EventKey, subject string) error) error
	// ChangedSessions calls fn with each of org's sessions whose sequence
	// number is in (after, upTo], in no particular order.
	ChangedSessions(ctx context.Context, org string, after, upTo int64, fn func(s *timeline.Session) error) error
	// EventRowsOf returns every row of one event, sorted by subject; none
	// when the event has no rows (deleted, or another org's).
	EventRowsOf(ctx context.Context, k timeline.EventKey) ([]timeline.Row, error)
	// AnswersByLink calls fn with the event key of each of org's stored
	// answers that recorded link l and whose event time is at or after
	// since, in no particular order. A zero since asks for every answer. It
	// is one index range on (org, kind, value): it never scans the answers.
	AnswersByLink(ctx context.Context, org string, l Link, since time.Time, fn func(k timeline.EventKey) error) error
	// AnswersBetween calls fn with org's stored answers whose event is in
	// [from, to] in event order (occurred_at, then source_event_id,
	// source_tenant and source, as CompareEventOrder orders events), in that
	// order. Links are not returned. fn must not keep a.Answer.
	AnswersBetween(ctx context.Context, org string, from, to AnswerKey, fn func(a *StoredAnswer) error) error
	// AttrMeta returns org's meta row; ok is false when none is stored (no
	// answers were ever filled, or ResetAnswers removed them).
	AttrMeta(ctx context.Context, org string) (m AttrMeta, ok bool, err error)
	// PutAnswers applies w in one write transaction: every answer in Put
	// replaces the stored answer of its event and all of that answer's
	// links; every event in Delete loses its answer and links; and, when
	// w.Meta is set, the meta row is replaced. When w.Expect is set the
	// write first checks that the stored meta row equals it (or that none is
	// stored, when w.Expect.None is set) and fails with ErrAnswersMoved,
	// writing nothing, when it does not: two runs never both advance the
	// mark from the same state.
	PutAnswers(ctx context.Context, org string, w AnswerWrite) error
	// ResetAnswers removes every answer, link and the meta row of org, in
	// one transaction (an engine version change rebuilds from nothing).
	ResetAnswers(ctx context.Context, org string) error
}

// AnswerCounter is kept by a store that can count an org's stored
// answers cheaply. attrib uses it to choose between updating answers one
// by one and rebuilding them all (a large share of the store pending);
// a store without it is always updated one by one.
type AnswerCounter interface {
	// AnswerCount returns how many answers org has stored.
	AnswerCount(ctx context.Context, org string) (int64, error)
}

// ErrAnswersMoved means another run advanced or reset the org's stored
// answers after this run read them: start over.
var ErrAnswersMoved = errors.New("store: the stored attribution answers changed under this run")

// LinkKind is the kind of input a stored answer read (ADR-0022 section 3).
type LinkKind string

// Link kinds. The values are stored: never change one.
const (
	// LinkAccessKey is an access key ID the walk looked sessions up by,
	// found or not, at any hop; Identity Center sign-in keys
	// (timeline.SSOSignInKeyOf), which sessions are stored under, too.
	LinkAccessKey LinkKind = "K"
	// LinkSessionARN is a session ARN the walk looked sessions up by.
	LinkSessionARN LinkKind = "A"
	// LinkRole is a role (session issuer) ARN whose facts the walk read:
	// whether it is a CI role, a pod role or a platform role.
	LinkRole LinkKind = "R"
	// LinkIAMUser is a name-only IAM user ARN whose owner the walk read.
	LinkIAMUser LinkKind = "U"
)

// Link is one input a stored answer read, or looked for and did not find.
type Link struct {
	Kind  LinkKind
	Value string
}

// AnswerKey places an event in event order: its key and occurrence time.
type AnswerKey struct {
	Key        timeline.EventKey
	OccurredAt time.Time
}

// StoredAnswer is one change's stored answer.
type StoredAnswer struct {
	AnswerKey
	// Answer is the encoded answer (package attrib), opaque to the store.
	Answer []byte
	// Links are the inputs the answer read; a write replaces the stored set.
	Links []Link
}

// AttrMeta is an org's meta row: what the stored answers were computed
// under. A command that prints attribution compares it with its own binary
// and flags before it uses a stored answer.
type AttrMeta struct {
	// Mark is the highest ingest sequence number whose effects are in the
	// stored answers.
	Mark int64
	// Engine is the attribution rule set the answers were computed with
	// (attrib.EngineVersion).
	Engine string
	// Config names the configuration the answers were computed under
	// (platform roles, owners file).
	Config string
	// State is attrib's own state between runs (the configuration itself,
	// the web identity role set), opaque to the store.
	State []byte
	// None, only in AnswerWrite.Expect, asks that no meta row be stored.
	None bool
}

// AnswerWrite is one PutAnswers transaction.
type AnswerWrite struct {
	Put    []StoredAnswer
	Delete []timeline.EventKey
	Meta   *AttrMeta
	Expect *AttrMeta
	// Fill marks a write that is part of a full rebuild (the first fill, or
	// an engine/config rebuild): the events in Put have no stored answer
	// yet, since the fill emits each event key at most once over an answers
	// table that started empty (ResetAnswers) and a resumed fill skips the
	// keys already written. A store may use this to skip the delete-before-
	// insert it would otherwise do per answer, and to defer a scattering
	// secondary index to one sorted build after the fill (the write of the
	// fill's meta row right after ResetAnswers is marked too). It is only
	// an optimisation hint: a store may ignore it and stay correct.
	Fill bool
	// FillEnd marks the last write of a fill (Fill is also set). A store
	// that deferred an index for the fill rebuilds it in this write.
	FillEnd bool
}

// SameMeta reports whether a stored meta row (ok false: none) is what
// expect asks for.
func SameMeta(stored AttrMeta, ok bool, expect *AttrMeta) bool {
	if expect.None {
		return !ok
	}
	return ok && stored.Mark == expect.Mark && stored.Engine == expect.Engine && stored.Config == expect.Config &&
		string(stored.State) == string(expect.State)
}

// AnswersOf returns the stored-answer side of s, seeing through
// Instrumented, or false when s keeps no answers.
func AnswersOf(s Store) (Answers, bool) {
	if i, ok := s.(instrumented); ok {
		s = i.Store
	}
	a, ok := s.(Answers)
	return a, ok
}

// ReopensOf returns the deletion-record side of s, seeing through
// Instrumented, or false when s keeps none.
func ReopensOf(s Store) (Reopens, bool) {
	if i, ok := s.(instrumented); ok {
		s = i.Store
	}
	r, ok := s.(Reopens)
	return r, ok
}

// ManualActorsOf returns the manual actor rows side of s, seeing through
// Instrumented, or false when s keeps none.
func ManualActorsOf(s Store) (ManualActors, bool) {
	if i, ok := s.(instrumented); ok {
		s = i.Store
	}
	m, ok := s.(ManualActors)
	return m, ok
}
