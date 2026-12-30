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
	// DroppedChanged is 1 when the event's stored dropped write was added,
	// changed or removed (EventBatch.Dropped).
	DroppedChanged int
}

// Store is the timeline store. ADR-0006 composes it from small parts so
// that a caller can ask for only what it uses and a backend is written
// against a short list of methods. No driver type appears in any of them.
// Memory (and the JSONL store built on it) and the Postgres store
// implement Store; the conformance suite in storetest checks that they
// give the same answers.
type Store interface {
	Timeline
	Sessions
	Coverage
}

// Timeline is the rows of each event, and what the store keeps beside
// them: dropped writes and redacted source records.
type Timeline interface {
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
	// ReplaceEvents applies a batch of events in order, as ReplaceEvent and
	// PutSession would one by one, and returns one Result per entry. The
	// batch is all-or-nothing: when any entry fails, nothing of the batch is
	// stored and the error names the event that failed. Ingest calls it with
	// a few hundred events at a time, so a database backend needs one
	// transaction per batch instead of one per event.
	ReplaceEvents(ctx context.Context, batch []EventBatch) ([]Result, error)
	// EntityRows returns every row of one subject, in timeline order.
	EntityRows(ctx context.Context, org, subject string) ([]timeline.Row, error)
	// Subjects lists the subjects of an org, sorted.
	Subjects(ctx context.Context, org string) ([]string, error)
	// EventRows calls fn with every row of org, a page at a time, in event
	// order (CompareEventOrder): occurred_at, then source_event_id,
	// source_tenant, source and subject, strings compared bytewise. A page
	// holds whole events: the rows of one event are never split between
	// calls. A database backend holds no cursor open while fn runs, so fn
	// may read the store; fn must not keep the slice. An error from fn
	// ends the walk and is returned. Memory use is one page, whatever the
	// store's size, where reading every subject with EntityRows holds them
	// all.
	EventRows(ctx context.Context, org string, fn func(rows []timeline.Row) error) error
	// DroppedWrites adds up the org's stored dropped writes (EventBatch.
	// Dropped), keeping the top calls; a negative top keeps them all.
	DroppedWrites(ctx context.Context, org string, top int) (DroppedSummary, error)
	// RawRecords returns the org's redacted source records with this event
	// id (EventBatch.Raw), one per source and tenant that logged it, sorted
	// by source then tenant; none when the org has no such event, exactly
	// as for another org's event.
	RawRecords(ctx context.Context, org, eventID string) ([]RawRecord, error)
}

// Sessions is the STS sessions attribution joins calls to.
type Sessions interface {
	// PutSession records an STS session. It is idempotent on (tenant,
	// source_event_id): a re-delivery replaces the same session.
	PutSession(ctx context.Context, org string, s timeline.Session) error
	// SessionsByKey returns the sessions of org that issued accessKeyID and
	// were issued in [from, to], both ends included; a zero from means no
	// lower bound. They are sorted by issue time, then event id, then
	// tenant. The window is on issue time only, which a backend can serve
	// from an (org, access key) index and prune by issue month; to find the
	// sessions that could have signed a call at time t, ask for
	// [t - MaxSessionLifetime - skew, t + skew].
	SessionsByKey(ctx context.Context, org, accessKeyID string, from, to time.Time) ([]timeline.Session, error)
	// SessionsByARN returns the sessions of org whose assumed-role or
	// federated-user ARN (Session.SessionARN) is sessionARN, issued in
	// [from, to], in the order of SessionsByKey. Attribution uses it only
	// when no session issued a call's access key: role session names can
	// be reused, so the caller must treat more than one match as
	// ambiguous. An empty sessionARN matches nothing.
	SessionsByARN(ctx context.Context, org, sessionARN string, from, to time.Time) ([]timeline.Session, error)
	// SessionRoles returns the distinct (role ARN, provider) pairs of org's
	// sessions of one kind (timeline.SessionWebIdentity, ...) that name a
	// role, sorted by role ARN then provider. It is small: one entry per
	// role and identity provider, however many sessions there are.
	SessionRoles(ctx context.Context, org, kind string) ([]SessionRole, error)
}

// Coverage is the time intervals an org's input is known to cover.
type Coverage interface {
	// AddCoverage records a coverage interval.
	AddCoverage(ctx context.Context, org string, iv timeline.Interval) error
	// Coverage returns an org's coverage intervals.
	Coverage(ctx context.Context, org string) ([]timeline.Interval, error)
}

// Cursors is where each reader of a stream stopped (ADR-0008). It is not
// part of Store: only a database store keeps cursors today, so a caller
// that needs them asks for this interface on its own.
type Cursors interface {
	// GetCursor returns a stream's cursor; ok is false when none was saved.
	GetCursor(ctx context.Context, org, source, scope string) (c Cursor, ok bool, err error)
	// SaveCursor stores a stream's cursor, replacing the one before. A zero
	// UpdatedAt is the time of the call.
	SaveCursor(ctx context.Context, c Cursor) error
	// Cursors lists an org's cursors of one source, by scope.
	Cursors(ctx context.Context, org, source string) ([]Cursor, error)
	// ReplaceEventsCursor is ReplaceEvents that also advances cur's stream
	// in the same transaction, so a cursor never names a position past rows
	// that did not commit. An empty batch still advances the cursor.
	ReplaceEventsCursor(ctx context.Context, batch []EventBatch, cur Cursor) ([]Result, error)
}

// Accounts is an organisation's connected AWS accounts. Like Cursors, it
// is kept only by a database store.
type Accounts interface {
	// UpsertAccount stores an account, or updates one the organisation
	// already connected, and reports whether it is new.
	UpsertAccount(ctx context.Context, a Account) (inserted bool, err error)
	// Accounts lists an organisation's connected accounts by account id.
	Accounts(ctx context.Context, org string) ([]Account, error)
}

// Generation is an organisation's store generation: every committed write
// batch bumps it, so a reader that cached a view at generation g knows it
// is stale when it reads more. Like Cursors, it is kept only by a database
// store.
type Generation interface {
	// BumpGeneration adds one to the org's generation and returns the new
	// value.
	BumpGeneration(ctx context.Context, org string) (int64, error)
	// Generation returns the org's generation, 0 before any write.
	Generation(ctx context.Context, org string) (int64, error)
}

// MaxSessionLifetime is the longest STS credentials stay valid:
// GetSessionToken and GetFederationToken allow up to 36 hours (AssumeRole
// at most 12). A session issued longer ago than this before a call cannot
// have signed it, unless the records' clocks are wrong.
const MaxSessionLifetime = 36 * time.Hour

// SessionRole is one role an org's sessions assumed, and the identity
// provider that vouched for the caller (empty for AssumeRole).
type SessionRole struct {
	RoleARN  string
	Provider string
}

// EventBatch is one event of a ReplaceEvents batch: the event's complete
// set of rows (as ReplaceEvent takes them) and the STS sessions read from
// the same record.
type EventBatch struct {
	Key     timeline.EventKey
	Version string
	Rows    []timeline.Row
	// SessionsOnly marks a record that is not a change but issued
	// credentials: only its sessions are stored and its rows, if any were
	// stored earlier, are left as they are. Its Result is zero.
	SessionsOnly bool
	Sessions     []timeline.Session
	// Dropped, when set, marks a write record that produced no row: Rows
	// must be empty, the event's stored rows are replaced by none, and the
	// dropped write is stored for the event (Store.DroppedWrites). Any
	// other entry that is not SessionsOnly removes the event's stored
	// dropped write, so a newer rule set that makes rows from it clears it.
	Dropped *Dropped
	// Raw, when set, is the redacted copy of the record the rows came from
	// (RawRecord; its Key is taken from the entry). It is kept only while
	// the event has rows: an entry that leaves the event with none removes
	// it, and an entry with rows but no Raw keeps the copy already stored.
	// The store may keep Record's bytes: do not change them after the write.
	Raw *RawRecord
}

// Validate checks an entry before anything of its batch is applied, so a
// backend can reject a bad batch without a partial write.
func (b *EventBatch) Validate() error {
	if b.Dropped != nil && (b.SessionsOnly || len(b.Rows) > 0) {
		return errors.New("store: a dropped write has no rows and is not sessions-only")
	}
	if b.Dropped != nil && (b.Dropped.EventSource == "" || b.Dropped.EventName == "" || b.Dropped.Reason == "") {
		return errors.New("store: a dropped write needs its event source, event name and reason")
	}
	if err := validateRaw(b); err != nil {
		return err
	}
	if !b.SessionsOnly {
		if err := ValidateRows(b.Key, b.Version, b.Rows); err != nil {
			return err
		}
	}
	for i := range b.Sessions {
		if err := ValidateSession(&b.Sessions[i]); err != nil {
			return err
		}
	}
	return nil
}

// EventError names the event a failed batch stopped at.
type EventError struct {
	EventID string
	Err     error
}

func (e *EventError) Error() string { return "event " + e.EventID + ": " + e.Err.Error() }

func (e *EventError) Unwrap() error { return e.Err }

// ValidateRows checks that rows belong to event k, carry version (when it
// is not empty) and name each subject once.
func ValidateRows(k timeline.EventKey, version string, rows []timeline.Row) error {
	seen := make(map[string]bool, len(rows))
	for i := range rows {
		if rows[i].EventKey() != k || seen[rows[i].Subject] || (version != "" && rows[i].NormalizerVersion != version) {
			return fmt.Errorf("%w: %+v", ErrBadRows, k)
		}
		seen[rows[i].Subject] = true
	}
	return nil
}

// ValidateSession checks that a session can be stored.
func ValidateSession(s *timeline.Session) error {
	if s.EventID == "" || s.AccessKeyID == "" {
		return errors.New("store: a session needs an event id and an access key id")
	}
	return nil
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
	sessions  map[string]*sessionTable
	// dropped holds each org's dropped writes by event.
	dropped map[string]map[timeline.EventKey]DroppedRecord
	// raw holds each org's redacted source records by event.
	raw map[string]map[timeline.EventKey]RawRecord
}

// sessionTable holds one org's sessions by (tenant, source_event_id), with
// an index by access key id for SessionsByKey. A backfill records a session
// for every STS call, so this is the store's largest table by far. Each
// session is its own small allocation behind a pointer, shared by both
// maps and never written after it is stored (a re-delivery stores a new
// one): the maps move 8 bytes per entry when they grow, never whole
// sessions. Strings that repeat across sessions are shared
// (InternSession).
type sessionTable struct {
	byEvent map[sessionKey]*timeline.Session
	// byKey holds, per access key id, the sessions that issued it; almost
	// always one, since STS access key ids are unique.
	byKey map[string][]*timeline.Session
	// byARN holds, per session ARN, the sessions that carry it, for
	// SessionsByARN (a session name may be reused, so there can be many).
	byARN map[string][]*timeline.Session
	// roles counts sessions per (kind, role, provider), for SessionRoles.
	roles map[roleKey]int
	// pruned is set by the first full session prune, keptAtPrune is how
	// many sessions the last one left (SessionPruneOptions.Growth), and
	// oldKeptAtPrune how many of those it kept although they were old
	// (SessionPruneOptions.MinExpired).
	pruned         bool
	keptAtPrune    int
	oldKeptAtPrune int
}

type sessionKey struct{ tenant, eventID string }

type roleKey struct{ kind, role, provider string }

func newSessionTable() *sessionTable {
	return &sessionTable{byEvent: map[sessionKey]*timeline.Session{}, byKey: map[string][]*timeline.Session{},
		byARN: map[string][]*timeline.Session{}, roles: map[roleKey]int{}}
}

// put stores s, replacing the session of the same (tenant, event id).
func (t *sessionTable) put(s *timeline.Session) {
	k := sessionKey{s.Tenant, s.EventID}
	if old, ok := t.byEvent[k]; ok {
		t.unindex(old)
	}
	t.byEvent[k] = s
	t.byKey[s.AccessKeyID] = append(t.byKey[s.AccessKeyID], s)
	if s.SessionARN != "" {
		t.byARN[s.SessionARN] = append(t.byARN[s.SessionARN], s)
	}
	if s.RoleARN != "" {
		t.roles[roleKey{s.Kind, s.RoleARN, s.Provider}]++
	}
}

func (t *sessionTable) unindex(old *timeline.Session) {
	list := slices.DeleteFunc(t.byKey[old.AccessKeyID], func(p *timeline.Session) bool { return p == old })
	if len(list) == 0 {
		delete(t.byKey, old.AccessKeyID)
	} else {
		t.byKey[old.AccessKeyID] = list
	}
	if old.SessionARN != "" {
		list := slices.DeleteFunc(t.byARN[old.SessionARN], func(p *timeline.Session) bool { return p == old })
		if len(list) == 0 {
			delete(t.byARN, old.SessionARN)
		} else {
			t.byARN[old.SessionARN] = list
		}
	}
	if old.RoleARN != "" {
		rk := roleKey{old.Kind, old.RoleARN, old.Provider}
		if t.roles[rk]--; t.roles[rk] <= 0 {
			delete(t.roles, rk)
		}
	}
}

// sortedLocked returns the table's sessions in snapshot order (issue time,
// event id, tenant). The caller holds the store's lock.
func (t *sessionTable) sortedLocked() []*timeline.Session {
	if t == nil {
		return nil
	}
	out := make([]*timeline.Session, 0, len(t.byEvent))
	for _, s := range t.byEvent {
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
		sessions:  map[string]*sessionTable{},
		dropped:   map[string]map[timeline.EventKey]DroppedRecord{},
		raw:       map[string]map[timeline.EventKey]RawRecord{},
	}
}

var _ Store = (*Memory)(nil)

// sameFacts compares two versions of a row, ignoring when and how it reached
// us: a re-delivery (backfill then live, or a file read twice) is the same
// fact.
func sameFacts(a, b *timeline.Row) bool {
	bx, err1 := Facts(a)
	by, err2 := Facts(b)
	return err1 == nil && err2 == nil && string(bx) == string(by)
}

// Facts is the content two deliveries of a row must share to be the same
// fact: the row as JSON without observed_at, raw_ref and ingest_mode. A
// database backend stores a hash of it, so a re-delivery is recognised
// exactly as sameFacts recognises it here.
func Facts(r *timeline.Row) ([]byte, error) {
	x := *r
	x.ObservedAt = time.Time{}
	x.RawRef = ""
	x.IngestMode = ""
	return json.Marshal(x)
}

// ReplaceEvent implements Store.
func (m *Memory) ReplaceEvent(_ context.Context, k timeline.EventKey, version string, rows []timeline.Row) (Result, error) {
	if err := ValidateRows(k, version, rows); err != nil {
		return Result{}, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	res := m.replaceLocked(k, version, rows)
	if res.SkippedOlder == 0 {
		m.setDroppedLocked(k, version, nil)
		m.setRawLocked(k, nil)
	}
	return res, nil
}

// ReplaceEvents implements Store as a loop over ReplaceEvent and
// PutSession. Every entry is checked first, so a bad entry leaves the
// store as it was; once checked, nothing in the loop can fail.
func (m *Memory) ReplaceEvents(ctx context.Context, batch []EventBatch) ([]Result, error) {
	for i := range batch {
		if err := batch[i].Validate(); err != nil {
			return nil, &EventError{EventID: batch[i].Key.EventID, Err: err}
		}
	}
	out := make([]Result, len(batch))
	for i := range batch {
		b := &batch[i]
		for j := range b.Sessions {
			_ = m.PutSession(ctx, b.Key.Org, b.Sessions[j])
		}
		if !b.SessionsOnly {
			m.mu.Lock()
			out[i] = m.replaceLocked(b.Key, b.Version, b.Rows)
			if out[i].SkippedOlder == 0 && m.setDroppedLocked(b.Key, b.Version, b.Dropped) {
				out[i].DroppedChanged = 1
			}
			if out[i].SkippedOlder == 0 {
				m.setRawLocked(b.Key, b.Raw)
			}
			m.mu.Unlock()
		}
	}
	return out, nil
}

// replaceLocked is ReplaceEvent on checked rows; the caller holds m.mu.
func (m *Memory) replaceLocked(k timeline.EventKey, version string, rows []timeline.Row) Result {
	seen := make(map[string]bool, len(rows))
	for i := range rows {
		seen[rows[i].Subject] = true
	}
	var res Result
	old := m.byEvent[k]
	if m.olderThanStored(k, version, old) {
		// Re-reading old input with an older binary must not undo what a
		// newer rule set derived: the whole event is left as stored.
		res.SkippedOlder = 1
		return res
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
	return res
}

// olderThanStored reports whether version is an older rule set of the same
// source than any stored row of the event, or its stored dropped write.
// Versions are "<source>/v<N>+<content hash>"; only N orders them. Versions
// that cannot be ordered (another source, or another form) are not older.
func (m *Memory) olderThanStored(k timeline.EventKey, version string, stored []timeline.Key) bool {
	versions := make([]string, 0, len(stored))
	for _, key := range stored {
		if r, ok := m.rows[key]; ok {
			versions = append(versions, r.NormalizerVersion)
		}
	}
	if v, ok := m.droppedVersion(k); ok {
		versions = append(versions, v)
	}
	return OlderThan(version, versions)
}

// OlderThan reports whether version is an older rule set of the same source
// than any of the stored versions of an event's rows (see olderThanStored).
// Every backend decides with it, so they skip the same events.
func OlderThan(version string, stored []string) bool {
	src, n := parseVersion(version)
	if n < 0 {
		return false
	}
	for _, v := range stored {
		if s, sn := parseVersion(v); s == src && sn > n {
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
	if err := ValidateSession(&s); err != nil {
		return err
	}
	InternSession(&s)
	m.mu.Lock()
	defer m.mu.Unlock()
	t := m.sessions[org]
	if t == nil {
		t = newSessionTable()
		m.sessions[org] = t
	}
	t.put(&s)
	return nil
}

// SessionsByKey implements Store. It reads only the sessions of one access
// key, through the table's index.
func (m *Memory) SessionsByKey(_ context.Context, org, accessKeyID string, from, to time.Time) ([]timeline.Session, error) {
	m.mu.RLock()
	var out []timeline.Session
	if t := m.sessions[org]; t != nil {
		for _, p := range t.byKey[accessKeyID] {
			if p.IssuedAt.After(to) || (!from.IsZero() && p.IssuedAt.Before(from)) {
				continue
			}
			out = append(out, *p)
		}
	}
	m.mu.RUnlock()
	slices.SortFunc(out, compareSessions)
	return out, nil
}

// SessionsByARN implements Store. It reads only the sessions of one session
// ARN, through the table's index.
func (m *Memory) SessionsByARN(_ context.Context, org, sessionARN string, from, to time.Time) ([]timeline.Session, error) {
	if sessionARN == "" {
		return nil, nil
	}
	m.mu.RLock()
	var out []timeline.Session
	if t := m.sessions[org]; t != nil {
		for _, p := range t.byARN[sessionARN] {
			if p.IssuedAt.After(to) || (!from.IsZero() && p.IssuedAt.Before(from)) {
				continue
			}
			out = append(out, *p)
		}
	}
	m.mu.RUnlock()
	slices.SortFunc(out, compareSessions)
	return out, nil
}

// SessionRoles implements Store.
func (m *Memory) SessionRoles(_ context.Context, org, kind string) ([]SessionRole, error) {
	m.mu.RLock()
	var out []SessionRole
	if t := m.sessions[org]; t != nil {
		for rk := range t.roles {
			if rk.kind == kind {
				out = append(out, SessionRole{RoleARN: rk.role, Provider: rk.provider})
			}
		}
	}
	m.mu.RUnlock()
	slices.SortFunc(out, func(a, b SessionRole) int {
		if c := strings.Compare(a.RoleARN, b.RoleARN); c != 0 {
			return c
		}
		return strings.Compare(a.Provider, b.Provider)
	})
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

// CompareSessions is the order SessionsByKey returns sessions in.
func CompareSessions(a, b timeline.Session) int { return compareSessions(a, b) }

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
	Kind     string             `json:"kind"` // "row", "coverage", "session", "dropped" or "raw"
	Org      string             `json:"org,omitempty"`
	Row      *timeline.Row      `json:"row,omitempty"`
	Interval *timeline.Interval `json:"interval,omitempty"`
	Session  *timeline.Session  `json:"session,omitempty"`
	Dropped  *DroppedRecord     `json:"dropped,omitempty"`
	Raw      *RawRecord         `json:"raw,omitempty"`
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
	orgs = orgs[:0]
	for o := range m.dropped {
		orgs = append(orgs, o)
	}
	slices.Sort(orgs)
	for _, o := range orgs {
		recs := make([]DroppedRecord, 0, len(m.dropped[o]))
		for _, r := range m.dropped[o] {
			recs = append(recs, r)
		}
		slices.SortFunc(recs, func(a, b DroppedRecord) int {
			if c := a.OccurredAt.Compare(b.OccurredAt); c != 0 {
				return c
			}
			if c := strings.Compare(a.Key.Tenant, b.Key.Tenant); c != 0 {
				return c
			}
			if c := strings.Compare(a.Key.Source, b.Key.Source); c != 0 {
				return c
			}
			return strings.Compare(a.Key.EventID, b.Key.EventID)
		})
		for i := range recs {
			if err := enc.Encode(snapshotLine{Kind: "dropped", Org: o, Dropped: &recs[i]}); err != nil {
				return fmt.Errorf("store: %w", err)
			}
		}
	}
	// Raw records are written byte for byte as stored: the default HTML
	// escaping would turn a policy's "<" into \u003c, and a re-read of the
	// same record after a load would then look like a changed copy.
	rawEnc := json.NewEncoder(bw)
	rawEnc.SetEscapeHTML(false)
	orgs = orgs[:0]
	for o := range m.raw {
		orgs = append(orgs, o)
	}
	slices.Sort(orgs)
	for _, o := range orgs {
		recs := make([]RawRecord, 0, len(m.raw[o]))
		for _, r := range m.raw[o] {
			recs = append(recs, r)
		}
		slices.SortFunc(recs, func(a, b RawRecord) int {
			if c := a.OccurredAt.Compare(b.OccurredAt); c != 0 {
				return c
			}
			if c := strings.Compare(a.Key.EventID, b.Key.EventID); c != 0 {
				return c
			}
			if c := strings.Compare(a.Key.Tenant, b.Key.Tenant); c != 0 {
				return c
			}
			return strings.Compare(a.Key.Source, b.Key.Source)
		})
		for i := range recs {
			if err := rawEnc.Encode(snapshotLine{Kind: "raw", Org: o, Raw: &recs[i]}); err != nil {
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
	var dropped []DroppedRecord
	var raws []RawRecord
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
		case l.Kind == "dropped" && l.Dropped != nil && l.Dropped.Key.Org == l.Org:
			dropped = append(dropped, *l.Dropped)
		case l.Kind == "raw" && l.Raw != nil && l.Raw.Key.Org == l.Org:
			raws = append(raws, *l.Raw)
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
	// After the rows: ReplaceEvent clears an event's dropped write.
	m.mu.Lock()
	for i := range dropped {
		r := &dropped[i]
		m.setDroppedLocked(r.Key, r.Version, &r.Dropped)
	}
	// And after the rows, as a copy is kept only beside its event's rows.
	for i := range raws {
		m.setRawLocked(raws[i].Key, &raws[i])
	}
	m.mu.Unlock()
	return nil
}
