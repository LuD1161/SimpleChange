// Package store keeps timeline rows and coverage intervals.
//
// Store is the interface every backend implements; Memory is the in-memory
// one the CLI and tests use. Another backend must keep the same interface
// and answer one entity over a time range by (org_id, subject, occurred_at).
package store

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unique"

	"github.com/LuD1161/SimpleChange/internal/timeline"
)

// Result counts what one ReplaceEvent did.
type Result struct {
	Written      int // rows inserted, or replaced with different content
	Deduplicated int // rows already stored with the same content
	Replaced     int // of Written, rows that replaced an earlier version
	Removed      int // stale rows of the event that the new set no longer has
	// SkippedOlder is 1 when the event was left as stored because its new
	// rows come from an older rule set than the stored ones (see
	// ReplaceEvent); nothing else is counted then.
	SkippedOlder int
}

// Store is the timeline store.
type Store interface {
	// ReplaceEvent makes rows the complete set of rows of event k, at once:
	// rows already stored with the same content are left alone (idempotent
	// upsert on the row key), changed rows are replaced, and rows of the event
	// that are not in the new set are removed (re-normalize). Every row must
	// belong to k and subjects must be unique.
	//
	// version is the normalizer_version that produced rows, given even when
	// rows is empty; every row must carry it. When the stored rows of k come
	// from a newer rule set of the same source, the event is left as stored
	// and Result.SkippedOlder is 1: re-reading old input with an older binary
	// never undoes what newer rules derived. An empty version is unordered.
	ReplaceEvent(ctx context.Context, k timeline.EventKey, version string, rows []timeline.Row) (Result, error)
	// EntityRows returns every row of one subject, in timeline order.
	EntityRows(ctx context.Context, org, subject string) ([]timeline.Row, error)
	// Subjects lists the subjects of an org, sorted.
	Subjects(ctx context.Context, org string) ([]string, error)
	// AddCoverage records a coverage interval.
	AddCoverage(ctx context.Context, org string, iv timeline.Interval) error
	// Coverage returns an org's coverage intervals.
	Coverage(ctx context.Context, org string) ([]timeline.Interval, error)
	// PutSession records an STS session. It is idempotent on (tenant,
	// source_event_id): a re-delivery replaces the same session.
	PutSession(ctx context.Context, org string, s timeline.Session) error
	// Sessions returns an org's sessions, sorted by issue time then event
	// id. The store may keep reading them: callers must not modify them.
	Sessions(ctx context.Context, org string) ([]timeline.Session, error)
}

// ErrBadRows is returned when ReplaceEvent's rows do not match its key.
var ErrBadRows = errors.New("store: rows do not match the event key")

type subjectKey struct{ org, subject string }

// Memory is an in-memory Store. It is safe for concurrent use.
type Memory struct {
	mu        sync.RWMutex
	rows      map[timeline.Key]timeline.Row
	byEvent   map[timeline.EventKey][]timeline.Key
	bySubject map[subjectKey]map[timeline.Key]struct{}
	coverage  map[string][]timeline.Interval
	sessions  map[string]sessionTable
}

// sessionTable holds one org's sessions by (tenant, source_event_id). A
// backfill records a session for every STS call, so this is the store's
// largest table by far. Each session is its own small allocation behind a
// pointer: the map moves 8 bytes per entry when it grows, never whole
// sessions, and reads sort pointers instead of copying the table. Strings
// that repeat across sessions are shared (InternSession).
type sessionTable map[sessionKey]*timeline.Session

type sessionKey struct{ tenant, eventID string }

// sortedLocked returns the table's sessions in Sessions order. The caller
// holds the store's lock.
func (t sessionTable) sortedLocked() []*timeline.Session {
	out := make([]*timeline.Session, 0, len(t))
	for _, s := range t {
		out = append(out, s)
	}
	slices.SortFunc(out, func(a, b *timeline.Session) int { return compareSessions(*a, *b) })
	return out
}

// NewMemory returns an empty Memory store.
func NewMemory() *Memory {
	return &Memory{
		rows:      map[timeline.Key]timeline.Row{},
		byEvent:   map[timeline.EventKey][]timeline.Key{},
		bySubject: map[subjectKey]map[timeline.Key]struct{}{},
		coverage:  map[string][]timeline.Interval{},
		sessions:  map[string]sessionTable{},
	}
}

var _ Store = (*Memory)(nil)

// sameFacts compares two versions of a row, ignoring when and how it reached
// us: a re-delivery (backfill then live, or a file read twice) is the same
// fact.
func sameFacts(a, b *timeline.Row) bool {
	x, y := *a, *b
	x.ObservedAt, y.ObservedAt = time.Time{}, time.Time{}
	x.RawRef, y.RawRef = "", ""
	x.IngestMode, y.IngestMode = "", ""
	bx, err1 := json.Marshal(x)
	by, err2 := json.Marshal(y)
	return err1 == nil && err2 == nil && string(bx) == string(by)
}

// ReplaceEvent implements Store.
func (m *Memory) ReplaceEvent(_ context.Context, k timeline.EventKey, version string, rows []timeline.Row) (Result, error) {
	seen := make(map[string]bool, len(rows))
	for i := range rows {
		if rows[i].EventKey() != k || seen[rows[i].Subject] || (version != "" && rows[i].NormalizerVersion != version) {
			return Result{}, fmt.Errorf("%w: %+v", ErrBadRows, k)
		}
		seen[rows[i].Subject] = true
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	var res Result
	old := m.byEvent[k]
	if m.olderThanStored(version, old) {
		// Re-reading old input with an older binary must not undo what a
		// newer rule set derived: the whole event is left as stored.
		res.SkippedOlder = 1
		return res, nil
	}
	for _, ok := range old {
		if !seen[ok.Subject] {
			m.drop(ok)
			res.Removed++
		}
	}
	keys := make([]timeline.Key, 0, len(rows))
	for i := range rows {
		r := &rows[i]
		key := r.Key()
		keys = append(keys, key)
		if prev, ok := m.rows[key]; ok {
			if sameFacts(&prev, r) {
				res.Deduplicated++
				continue
			}
			res.Replaced++
		}
		res.Written++
		m.rows[key] = *r
		sk := subjectKey{k.Org, r.Subject}
		if m.bySubject[sk] == nil {
			m.bySubject[sk] = map[timeline.Key]struct{}{}
		}
		m.bySubject[sk][key] = struct{}{}
	}
	if len(keys) == 0 {
		delete(m.byEvent, k)
	} else {
		m.byEvent[k] = keys
	}
	return res, nil
}

// olderThanStored reports whether version is an older rule set of the same
// source than any stored row of the event. Versions are
// "<source>/v<N>+<content hash>"; only N orders them. Versions that cannot
// be ordered (another source, or another form) are not older.
func (m *Memory) olderThanStored(version string, stored []timeline.Key) bool {
	src, n := parseVersion(version)
	if n < 0 {
		return false
	}
	for _, key := range stored {
		r, ok := m.rows[key]
		if !ok {
			continue
		}
		if s, sn := parseVersion(r.NormalizerVersion); s == src && sn > n {
			return true
		}
	}
	return false
}

// parseVersion splits "<source>/v<N>[+hash]" into source and N, or returns
// N = -1 when the version is not in that form.
func parseVersion(v string) (string, int) {
	src, rest, ok := strings.Cut(v, "/v")
	if !ok || src == "" {
		return "", -1
	}
	num, _, _ := strings.Cut(rest, "+")
	n, err := strconv.Atoi(num)
	if err != nil || n < 0 {
		return "", -1
	}
	return src, n
}

func (m *Memory) drop(k timeline.Key) {
	delete(m.rows, k)
	sk := subjectKey{k.Org, k.Subject}
	delete(m.bySubject[sk], k)
	if len(m.bySubject[sk]) == 0 {
		delete(m.bySubject, sk)
	}
}

// EntityRows implements Store.
func (m *Memory) EntityRows(_ context.Context, org, subject string) ([]timeline.Row, error) {
	m.mu.RLock()
	idx := m.bySubject[subjectKey{org, subject}]
	out := make([]timeline.Row, 0, len(idx))
	for k := range idx {
		out = append(out, m.rows[k])
	}
	m.mu.RUnlock()
	slices.SortFunc(out, func(a, b timeline.Row) int { return timeline.Compare(&a, &b) })
	return out, nil
}

// Subjects implements Store.
func (m *Memory) Subjects(_ context.Context, org string) ([]string, error) {
	m.mu.RLock()
	var out []string
	for sk := range m.bySubject {
		if sk.org == org {
			out = append(out, sk.subject)
		}
	}
	m.mu.RUnlock()
	slices.Sort(out)
	return out, nil
}

// AddCoverage implements Store. An identical interval is not added twice.
func (m *Memory) AddCoverage(_ context.Context, org string, iv timeline.Interval) error {
	if iv.To.Before(iv.From) {
		return fmt.Errorf("store: coverage interval ends before it starts")
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, e := range m.coverage[org] {
		if e.Stream == iv.Stream && e.From.Equal(iv.From) && e.To.Equal(iv.To) && e.Status == iv.Status {
			return nil
		}
	}
	m.coverage[org] = append(m.coverage[org], iv)
	return nil
}

// Coverage implements Store.
func (m *Memory) Coverage(_ context.Context, org string) ([]timeline.Interval, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return slices.Clone(m.coverage[org]), nil
}

// PutSession implements Store.
func (m *Memory) PutSession(_ context.Context, org string, s timeline.Session) error {
	if s.EventID == "" || s.AccessKeyID == "" {
		return errors.New("store: a session needs an event id and an access key id")
	}
	InternSession(&s)
	m.mu.Lock()
	defer m.mu.Unlock()
	t := m.sessions[org]
	if t == nil {
		t = sessionTable{}
		m.sessions[org] = t
	}
	t[sessionKey{s.Tenant, s.EventID}] = &s
	return nil
}

// Sessions implements Store.
func (m *Memory) Sessions(_ context.Context, org string) ([]timeline.Session, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	t := m.sessions[org]
	ptrs := t.sortedLocked()
	out := make([]timeline.Session, len(ptrs))
	for i, p := range ptrs {
		out[i] = *p
		// The table now points into out, so the sessions are held once,
		// not once by the store and once by the caller. PutSession never
		// writes through a stored pointer (it stores a new one), so a later
		// put cannot change out.
		t[sessionKey{p.Tenant, p.EventID}] = &out[i]
	}
	return out, nil
}

// InternSession replaces the strings of s that take few values across
// sessions (account, kind, role, provider, caller type and issuer) with one
// shared copy, so a table of many sessions holds each of them once. Strings
// that are mostly unique to a session (event id, access key, session name,
// caller ARN, token subject) are left as they are: interning them would only
// add an entry per session to the intern table.
func InternSession(s *timeline.Session) {
	for _, p := range []*string{&s.Tenant, &s.Kind, &s.RoleARN, &s.Provider,
		&s.Caller.Type, &s.Caller.IssuerARN, &s.Caller.IdentityProvider, &s.Caller.IdentityStoreARN} {
		if *p != "" {
			*p = unique.Make(*p).Value()
		}
	}
	for i := range s.Caller.Evidence {
		s.Caller.Evidence[i] = unique.Make(s.Caller.Evidence[i]).Value()
	}
}

func compareSessions(a, b timeline.Session) int {
	if c := a.IssuedAt.Compare(b.IssuedAt); c != 0 {
		return c
	}
	if c := strings.Compare(a.EventID, b.EventID); c != 0 {
		return c
	}
	return strings.Compare(a.Tenant, b.Tenant)
}

// snapshotLine is one line of a snapshot file.
type snapshotLine struct {
	Kind     string             `json:"kind"` // "row", "coverage" or "session"
	Org      string             `json:"org,omitempty"`
	Row      *timeline.Row      `json:"row,omitempty"`
	Interval *timeline.Interval `json:"interval,omitempty"`
	Session  *timeline.Session  `json:"session,omitempty"`
}

// SnapshotSchema is the first line of a snapshot file.
const SnapshotSchema = "simple-change.timeline-snapshot.v1"

// Save writes the store as JSONL, rows in a stable order, so the CLI can keep
// state between runs until the SQL store exists.
func (m *Memory) Save(w io.Writer) error {
	m.mu.RLock()
	defer m.mu.RUnlock()
	bw := bufio.NewWriter(w)
	enc := json.NewEncoder(bw)
	if err := enc.Encode(map[string]string{"schema": SnapshotSchema}); err != nil {
		return fmt.Errorf("store: %w", err)
	}
	rows := make([]timeline.Row, 0, len(m.rows))
	for _, r := range m.rows {
		rows = append(rows, r)
	}
	slices.SortFunc(rows, func(a, b timeline.Row) int { return timeline.Compare(&a, &b) })
	for i := range rows {
		if err := enc.Encode(snapshotLine{Kind: "row", Row: &rows[i]}); err != nil {
			return fmt.Errorf("store: %w", err)
		}
	}
	orgs := make([]string, 0, len(m.coverage))
	for o := range m.coverage {
		orgs = append(orgs, o)
	}
	slices.Sort(orgs)
	for _, o := range orgs {
		for i := range m.coverage[o] {
			if err := enc.Encode(snapshotLine{Kind: "coverage", Org: o, Interval: &m.coverage[o][i]}); err != nil {
				return fmt.Errorf("store: %w", err)
			}
		}
	}
	orgs = orgs[:0]
	for o := range m.sessions {
		orgs = append(orgs, o)
	}
	slices.Sort(orgs)
	for _, o := range orgs {
		// Sorted as pointers: sessions are most of the store, and are not
		// copied to be written.
		for _, sp := range m.sessions[o].sortedLocked() {
			if err := enc.Encode(snapshotLine{Kind: "session", Org: o, Session: sp}); err != nil {
				return fmt.Errorf("store: %w", err)
			}
		}
	}
	if err := bw.Flush(); err != nil {
		return fmt.Errorf("store: %w", err)
	}
	return nil
}

// Load reads a snapshot written by Save into an empty store.
func (m *Memory) Load(r io.Reader) error {
	dec := json.NewDecoder(bufio.NewReader(r))
	var head map[string]string
	if err := dec.Decode(&head); err != nil {
		if errors.Is(err, io.EOF) {
			return nil
		}
		return fmt.Errorf("store: snapshot header: %w", err)
	}
	if head["schema"] != SnapshotSchema {
		return fmt.Errorf("store: snapshot schema %q, want %q", head["schema"], SnapshotSchema)
	}
	byEvent := map[timeline.EventKey][]timeline.Row{}
	var order []timeline.EventKey
	for {
		var l snapshotLine
		if err := dec.Decode(&l); err != nil {
			if errors.Is(err, io.EOF) {
				break
			}
			return fmt.Errorf("store: snapshot: %w", err)
		}
		switch {
		case l.Kind == "row" && l.Row != nil:
			k := l.Row.EventKey()
			if _, ok := byEvent[k]; !ok {
				order = append(order, k)
			}
			byEvent[k] = append(byEvent[k], *l.Row)
		case l.Kind == "session" && l.Session != nil:
			if err := m.PutSession(context.Background(), l.Org, *l.Session); err != nil {
				return err
			}
		case l.Kind == "coverage" && l.Interval != nil:
			if err := m.AddCoverage(context.Background(), l.Org, *l.Interval); err != nil {
				return err
			}
		default:
			return fmt.Errorf("store: snapshot line of kind %q", l.Kind)
		}
	}
	for _, k := range order {
		if _, err := m.ReplaceEvent(context.Background(), k, "", byEvent[k]); err != nil {
			return err
		}
	}
	return nil
}
