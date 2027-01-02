package attrib

import (
	"bytes"
	"cmp"
	"compress/flate"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/LuD1161/SimpleChange/internal/store"
	"github.com/LuD1161/SimpleChange/internal/timeline"
)

// EngineVersion names the attribution rules of this binary for stored
// answers (ADR-0022 section 4). Change it in every change that can change
// an actor part (actorPart): a stored answer of another version is never
// read, and the next `timeline attribute` or ingest rebuilds them all.
const EngineVersion = "attrib-1"

// Config is the configuration stored answers depend on: the registered
// platform role keys and the owner map read from --owners. Terraform state
// is not part of it: it feeds only flags, worked out at read.
type Config struct {
	PlatformRoles []string          `json:"platform_roles,omitempty"`
	Owners        map[string]string `json:"owners,omitempty"`
}

// NewConfig is the stored form of a run's configuration: platform roles as
// their keys (PlatformRoleKey), sorted, without repeats. A role ARN that
// is not valid is left out, as New leaves it out.
func NewConfig(platformRoles []string, owners OwnerMap) Config {
	var c Config
	for _, arn := range platformRoles {
		if k, err := PlatformRoleKey(arn); err == nil {
			c.PlatformRoles = append(c.PlatformRoles, k)
		}
	}
	slices.Sort(c.PlatformRoles)
	c.PlatformRoles = slices.Compact(c.PlatformRoles)
	if len(owners) > 0 {
		c.Owners = map[string]string(owners)
	}
	return c
}

// Hash is a stable digest of c (JSON sorts map keys).
func (c Config) Hash() string {
	b, _ := json.Marshal(c) // strings only: cannot fail
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:12])
}

// answerState is the meta row's state: the configuration the answers were
// worked out under, the web identity roles they saw (for trigger 5/6: a
// change in that set reopens the role's answers), and, while a fill runs,
// how far it got.
type answerState struct {
	Config Config              `json:"config"`
	Roles  []store.SessionRole `json:"roles,omitempty"`
	Fill   *store.AnswerKey    `json:"fill,omitempty"`
	// Dict is the preset dictionary every answer is compressed with
	// (answerCodecDict), chosen from the first answers the fill wrote;
	// DictSet says it was chosen (it may be empty).
	Dict    []byte `json:"dict,omitempty"`
	DictSet bool   `json:"dict_set,omitempty"`
}

func decodeState(b []byte) (answerState, error) {
	var s answerState
	if len(b) == 0 {
		return s, nil
	}
	if err := json.Unmarshal(b, &s); err != nil {
		return s, fmt.Errorf("attrib: stored answer state: %w", err)
	}
	return s, nil
}

func (s *answerState) encode() []byte {
	b, _ := json.Marshal(s)
	return b
}

// UpdateOptions configures Update.
type UpdateOptions struct {
	// Config is the configuration to attribute under. With StoredConfig
	// set it is ignored and the stored one is used (ingest, which has no
	// --owners or --platform-role).
	Config       Config
	StoredConfig bool
	// NoFill makes Update do nothing on a store with no answers yet, or
	// whose answers are of another engine version (ingest leaves the
	// first fill to `timeline attribute`, which knows the configuration).
	NoFill bool
	// Batch is how many answers a fill, or an incremental run with many
	// answers, commits at a time; 0 means fillBatch for a fill and 2000
	// for an incremental run. It bounds their memory.
	Batch int
	// Reopens returns extra links to reopen for the inputs written in
	// (after, upTo]: deletion records of session cleanup and the like.
	// Each link goes through the same index lookup as a changed session's.
	Reopens func(ctx context.Context, org string, after, upTo int64) ([]store.Link, error)
	// ConfigLinks turns a configuration change into the links whose
	// answers it can change. ok false (or a nil ConfigLinks) rebuilds every
	// answer instead.
	ConfigLinks func(old, cur Config) (links []store.Link, ok bool)
	Tel         *IncrTelemetry // nil switches telemetry off
	// SessionTel counts the session lookups the run makes.
	SessionTel *Telemetry
	// noRefill keeps the incremental run that follows a fill from
	// refilling again.
	noRefill bool
}

// Update mode names, in UpdateResult.Mode and telemetry.
const (
	ModeCurrent     = "current"     // answers were up to date
	ModeIncremental = "incremental" // changes since the mark attributed
	ModeFill        = "fill"        // first fill (or a resumed one)
	ModeRebuild     = "rebuild"     // engine version or configuration changed
	ModeSkipped     = "skipped"     // NoFill and nothing to update
	// ModeRefill: so many answers were pending that every answer was
	// worked out again with the fill's bulk writes (refillShare).
	ModeRefill = "refill"
)

// When an incremental run finds at least refillMin answers to work out
// (new changes and reopened answers) and they are at least refillShare of
// the store's answers after the run, it rebuilds every answer with the
// fill instead (ModeRefill), on a store that can count its answers
// (store.AnswerCounter). The incremental path looks each event up by key
// and replaces its answer in place, keeping the random-keyed event index
// up to date per answer; the fill streams the events in order, works the
// answers out on several goroutines and, on SQLite, builds that index once
// at the end. So a refill of T answers beats an incremental run of P
// answers when P/T is above the fill's cost per answer divided by the
// incremental path's. On synthetic SQLite stores with UUID event ids
// (TestAttrScale: 500,000 filled changes, then a second part of 170,000,
// 100,000 or 50,000, GOMAXPROCS 4) a refill took 12.8 s against 16.4 s for
// the incremental path with a quarter of the store pending, but 12.2 s
// against 9.6 s with a sixth and 9.7 s against 4.4 s with an eleventh: the
// incremental path cost about five times the fill's per answer. A fifth
// is that break-even; where the event index is further beyond the page
// cache the incremental path costs more per answer and the refill wins by
// more. Below refillMin the incremental path takes seconds whatever the
// share. Both paths store the same answers (TestRefillMatchesIncremental).
// Ingest (NoFill) never refills: it leaves whole rebuilds to `timeline
// attribute`. Tests lower them.
var (
	refillShare = 0.2
	refillMin   = 100_000
)

// UpdateResult says what one Update did.
type UpdateResult struct {
	Mode       string
	Mark       int64 // the mark after the run
	Attributed int   // answers written
	Deleted    int   // answers of events no longer stored
	// Reopened counts the answers each link kind reopened (an answer
	// reopened by two kinds counts under both); "row" counts the new or
	// replaced changes, "reopen" the Reopens hook's links, "config"
	// ConfigLinks'. Link kinds count stored answers only, not new changes.
	Reopened map[string]int
	// New counts the changes stored since the mark (and replaced ones) that
	// were attributed in this run; ReopenedExisting counts stored answers
	// recomputed because a link they recorded changed.
	New              int
	ReopenedExisting int
	Lookups          int // link index lookups, misses included
	Duration         time.Duration
	// ConfigChanged is set when the configuration changed and the answers
	// it can change were reopened through the link index (trigger 10).
	ConfigChanged bool
	// Pending and Stored, set by a refill, are the answers the incremental
	// run found to work out and the answers stored before it. When the new
	// changes alone were enough to refill, Pending counts only them: the
	// reopen lookups are skipped.
	Pending int
	Stored  int64
	// Write is the time spent in the store's answer writes; Workers, set
	// by a fill or refill, how many goroutines worked out its answers.
	Write   time.Duration
	Workers int
}

// Ready reports whether the stored answers of org can be read as they are
// for a run under cfg: filled by this engine version under cfg, and with
// nothing ingested since. why says what is missing, for stderr.
func Ready(ctx context.Context, ans store.Answers, org string, cfg Config) (ok bool, why string, err error) {
	m, found, err := ans.AttrMeta(ctx, org)
	if err != nil {
		return false, "", err
	}
	switch {
	case !found:
		return false, "no stored answers yet", nil
	case m.Engine != EngineVersion:
		return false, "stored answers are of engine version " + m.Engine + ", this binary is " + EngineVersion, nil
	}
	s, err := decodeState(m.State)
	if err != nil {
		return false, "", err
	}
	if s.Fill != nil {
		return false, "the first fill of the stored answers has not finished", nil
	}
	if m.Config != cfg.Hash() {
		return false, "stored answers were worked out under another --owners or --platform-role", nil
	}
	top, err := ans.TopSeq(ctx, org)
	if err != nil {
		return false, "", err
	}
	if top != m.Mark {
		return false, "changes were stored since the answers were", nil
	}
	return true, "", nil
}

// Update brings org's stored answers up to date (ADR-0022): the first run
// fills them, later runs attribute the changes stored since the mark and
// reopen the answers whose inputs changed, through the link index. A
// changed engine version or configuration rebuilds them (configuration:
// unless ConfigLinks turns it into links). It writes through ans, which
// must be st's.
func Update(ctx context.Context, st store.Store, ans store.Answers, org string, o UpdateOptions) (UpdateResult, error) {
	start := time.Now()
	res, err := update(ctx, st, ans, org, o)
	res.Duration = time.Since(start)
	o.Tel.record(&res, err)
	return res, err
}

func update(ctx context.Context, st store.Store, ans store.Answers, org string, o UpdateOptions) (UpdateResult, error) {
	m, found, err := ans.AttrMeta(ctx, org)
	if err != nil {
		return UpdateResult{}, err
	}
	var s answerState
	if found {
		if s, err = decodeState(m.State); err != nil {
			return UpdateResult{}, err
		}
	}
	cfg := o.Config
	if o.StoredConfig {
		cfg = s.Config
	}
	switch {
	case !found || m.Engine != EngineVersion:
		if o.NoFill {
			return UpdateResult{Mode: ModeSkipped, Mark: m.Mark}, nil
		}
		mode := ModeFill
		if found {
			mode = ModeRebuild
		}
		return fill(ctx, st, ans, org, cfg, nil, mode, o)
	case s.Fill != nil:
		if o.NoFill {
			return UpdateResult{Mode: ModeSkipped, Mark: m.Mark}, nil
		}
		if m.Config == cfg.Hash() {
			return fill(ctx, st, ans, org, cfg, &m, ModeFill, o)
		}
		return fill(ctx, st, ans, org, cfg, nil, ModeRebuild, o)
	case m.Config != cfg.Hash():
		diff := o.ConfigLinks
		if diff == nil {
			diff = func(old, cur Config) ([]store.Link, bool) { return ConfigLinks(old, cur), true }
		}
		if links, ok := diff(s.Config, cfg); ok {
			res, err := incremental(ctx, st, ans, org, m, s, cfg, links, o)
			res.ConfigChanged = true
			return res, err
		}
		return fill(ctx, st, ans, org, cfg, nil, ModeRebuild, o)
	}
	return incremental(ctx, st, ans, org, m, s, cfg, nil, o)
}

// stored is the encoded form of an actor part: the Result as JSON and the
// Identity Center sign-in the flags read.
type stored struct {
	Result     Result   `json:"r"`
	SignInKind string   `json:"sk,omitempty"`
	SignInEv   string   `json:"se,omitempty"`
	Origin     []string `json:"o,omitempty"`
}

// The first byte of an encoded answer says how the JSON form of stored
// follows it: answerCodecV1 is DEFLATE of it, answerCodecDict DEFLATE with
// the org's preset dictionary (answerState.Dict). Answers repeat the same
// keys, ARNs and evidence sentences, and one answer is too short for
// DEFLATE to find them in itself: with the dictionary an answer takes
// about a third of the space.
const (
	answerCodecV1   = 1
	answerCodecDict = 2
)

// answerDictMax is the dictionary's size: DEFLATE looks back at most 32 KiB.
const answerDictMax = 32 << 10

// answerJSON is the uncompressed form of an answer.
func answerJSON(r *Result, si signIn) []byte {
	j, _ := json.Marshal(stored{Result: *r, SignInKind: si.kind, SignInEv: si.evidence, Origin: r.origin}) // cannot fail: no channels or funcs
	return j
}

// answerDict chooses the dictionary from the uncompressed answers of the
// first batch a fill writes: as many whole answers as fit. It is never nil.
func answerDict(raw []store.StoredAnswer) []byte {
	d := []byte{}
	for i := range raw {
		if len(d)+len(raw[i].Answer) > answerDictMax {
			break
		}
		d = append(d, raw[i].Answer...)
	}
	return d
}

// answerCodec compresses answers with one dictionary; one per run, not
// safe for concurrent use.
type answerCodec struct {
	w   *flate.Writer
	out bytes.Buffer
}

func newAnswerCodec(dict []byte) *answerCodec {
	w, err := flate.NewWriterDict(io.Discard, flate.BestSpeed, dict)
	if err != nil { // only an invalid level fails, and it is a constant
		panic(err)
	}
	return &answerCodec{w: w}
}

// encode compresses the uncompressed answer j into a new slice.
func (c *answerCodec) encode(j []byte) []byte {
	c.out.Reset()
	c.out.WriteByte(answerCodecDict)
	c.w.Reset(&c.out) // keeps the dictionary
	_, _ = c.w.Write(j)
	_ = c.w.Close()
	return bytes.Clone(c.out.Bytes())
}

// encodeAll compresses each answer of put in place.
func (c *answerCodec) encodeAll(put []store.StoredAnswer) {
	for i := range put {
		put[i].Answer = c.encode(put[i].Answer)
	}
}

// answerReader is a reusable inflater: a new flate reader per answer
// allocated tens of kilobytes, which on a read of every stored answer cost
// more than the attribution it replaced.
type answerReader struct {
	src bytes.Reader
	r   io.ReadCloser
	out bytes.Buffer
}

var answerReaders = sync.Pool{New: func() any {
	d := &answerReader{}
	d.r = flate.NewReader(&d.src)
	return d
}}

func decodeAnswer(b []byte, dict []byte) (Result, signIn, error) {
	if len(b) == 0 || (b[0] != answerCodecV1 && b[0] != answerCodecDict) {
		return Result{}, signIn{}, errors.New("attrib: stored answer in a format this version does not know")
	}
	if b[0] == answerCodecV1 {
		dict = nil
	}
	d := answerReaders.Get().(*answerReader)
	defer answerReaders.Put(d)
	d.src.Reset(b[1:])
	if err := d.r.(flate.Resetter).Reset(&d.src, dict); err != nil {
		return Result{}, signIn{}, fmt.Errorf("attrib: stored answer: %w", err)
	}
	d.out.Reset()
	if _, err := d.out.ReadFrom(io.LimitReader(d.r, 4<<20)); err != nil {
		return Result{}, signIn{}, fmt.Errorf("attrib: stored answer: %w", err)
	}
	var s stored
	if err := json.Unmarshal(d.out.Bytes(), &s); err != nil {
		return Result{}, signIn{}, fmt.Errorf("attrib: stored answer: %w", err)
	}
	if s.Result.Evidence == nil {
		s.Result.Evidence = []string{}
	}
	s.Result.origin = s.Origin
	return s.Result, signIn{kind: s.SignInKind, evidence: s.SignInEv}, nil
}

// storeOwners is the owner map NewForStore builds (the timeline's owner
// tags over the --owners file), read one IAM user at a time when an answer
// asks, so a run that attributes a few changes reads a few users.
type storeOwners struct {
	ctx   context.Context
	st    store.Timeline
	org   string
	extra OwnerMap
	m     map[string]ownerHit
	err   error
}

type ownerHit struct {
	p  string
	ok bool
}

func (s *storeOwners) get(k string) (string, bool) {
	if h, ok := s.m[k]; ok {
		return h.p, h.ok
	}
	var h ownerHit
	if strings.Contains(k, ":user/") {
		rows, err := s.st.EntityRows(s.ctx, s.org, k)
		if err != nil && s.err == nil {
			s.err = fmt.Errorf("attrib: owners: %w", err)
		}
		h.p, h.ok = ownerFromRows(rows)
	}
	if !h.ok {
		h.p, h.ok = s.extra[k]
	}
	s.m[k] = h
	return h.p, h.ok
}

// Owner implements Owners as OwnerMap.Owner does on the merged map.
func (s *storeOwners) Owner(arn string) (string, string, bool) {
	p, ok := s.get(arn)
	if !ok {
		if nameOnly := nameOnlyIAM(arn); nameOnly != arn {
			p, ok = s.get(nameOnly)
		}
	}
	return p, "owner", ok && p != ""
}

// answerEngine is an engine for working out stored answers: the session
// and owner reads of NewForStore, link recording on, no flags.
func answerEngine(ctx context.Context, st store.Store, org string, cfg Config, roles []store.SessionRole, tel *Telemetry) (*Engine, *storeOwners) {
	owners := &storeOwners{ctx: ctx, st: st, org: org, extra: OwnerMap(cfg.Owners), m: map[string]ownerHit{}}
	e := New(Options{Owners: owners, Tel: tel})
	for _, k := range cfg.PlatformRoles {
		e.platform[k] = true
	}
	for _, r := range roles {
		e.addWebRole(r.RoleARN, r.Provider)
	}
	e.readStore(ctx, st, org)
	e.links = map[store.Link]struct{}{}
	return e, owners
}

// answerOf works out the stored answer of one event from its rows (sorted
// by subject).
func answerOf(e *Engine, owners *storeOwners, rows []timeline.Row) (store.StoredAnswer, error) {
	clear(e.links)
	in := InputOf(rows)
	r, si := e.actorPart(&in)
	if err := e.Err(); err != nil {
		return store.StoredAnswer{}, err
	}
	if owners.err != nil {
		return store.StoredAnswer{}, owners.err
	}
	links := make([]store.Link, 0, len(e.links))
	for l := range e.links {
		links = append(links, l)
	}
	slices.SortFunc(links, func(a, b store.Link) int {
		return cmp.Or(cmp.Compare(a.Kind, b.Kind), cmp.Compare(a.Value, b.Value))
	})
	return store.StoredAnswer{AnswerKey: store.AnswerKey{Key: rows[0].EventKey(), OccurredAt: rows[0].OccurredAt},
		Answer: answerJSON(&r, si), Links: links}, nil
}

func sortedRoles(ctx context.Context, st store.Store, org string) ([]store.SessionRole, error) {
	roles, err := st.SessionRoles(ctx, org, timeline.SessionWebIdentity)
	if err != nil {
		return nil, fmt.Errorf("attrib: sessions: %w", err)
	}
	roles = slices.Clone(roles)
	slices.SortFunc(roles, func(a, b store.SessionRole) int {
		return cmp.Or(cmp.Compare(a.RoleARN, b.RoleARN), cmp.Compare(a.Provider, b.Provider))
	})
	return slices.Compact(roles), nil
}

// fillBatch is how many answers a fill commits at a time by default. On
// SQLite each commit (and the WAL checkpoints commits bring) has a fixed
// cost: on TestAttrScale 20,000 answers a commit took the fill's writes
// from about 15 s to 11 s against 2,000. An interrupted fill redoes at
// most one batch, a fraction of a second.
const fillBatch = 20_000

// fill works out every stored event's answer, in event order, committing
// o.Batch answers at a time with the last event done in the meta row, so an
// interrupted fill resumes after it (resume is the meta row it left). The
// mark is the top sequence number at the fill's start; what was ingested
// during the fill is above it, and the incremental run after the fill
// handles it. One goroutine commits the batches, in order, while the next
// batch is worked out (fillAnswers).
func fill(ctx context.Context, st store.Store, ans store.Answers, org string, cfg Config, resume *store.AttrMeta, mode string, o UpdateOptions) (UpdateResult, error) {
	res := UpdateResult{Mode: mode, Reopened: map[string]int{}}
	batch := o.Batch
	if batch <= 0 {
		batch = fillBatch
	}
	var cur store.AttrMeta
	var s answerState
	if resume != nil {
		cur = *resume
		var err error
		if s, err = decodeState(cur.State); err != nil {
			return res, err
		}
	} else {
		if err := ans.ResetAnswers(ctx, org); err != nil {
			return res, err
		}
		top, err := ans.TopSeq(ctx, org)
		if err != nil {
			return res, err
		}
		roles, err := sortedRoles(ctx, st, org)
		if err != nil {
			return res, err
		}
		s = answerState{Config: cfg, Roles: roles, Fill: &store.AnswerKey{}}
		next := store.AttrMeta{Mark: top, Engine: EngineVersion, Config: cfg.Hash(), State: s.encode()}
		// Part of the fill (Fill): the store keeps the indexes the reset
		// dropped for the fill's bulk writes.
		if err := ans.PutAnswers(ctx, org, store.AnswerWrite{Meta: &next, Expect: &store.AttrMeta{None: true}, Fill: true}); err != nil {
			return res, err
		}
		cur = next
	}
	after := *s.Fill
	var put []store.StoredAnswer
	var codec *answerCodec
	// The dictionary is chosen from the first batch's uncompressed
	// answers. Until then the answers stay uncompressed; once it is set
	// (at the first flush, or already in the state of a resumed fill) the
	// workers compress the answers they work out, so the writer does not.
	var dict atomic.Pointer[[]byte]
	if s.DictSet {
		d := s.Dict
		dict.Store(&d)
		codec = newAnswerCodec(s.Dict)
	}
	// The writer commits one batch while the next is collected: at most
	// two batches are held. After a failed write it writes nothing more,
	// and the next flush stops the fill.
	writes := make(chan store.AnswerWrite)
	var (
		werr       error
		wfailed    atomic.Bool
		written    int
		writeTime  time.Duration
		writerDone = make(chan struct{})
	)
	go func() {
		defer close(writerDone)
		for w := range writes {
			if werr != nil {
				continue
			}
			wstart := time.Now()
			if err := ans.PutAnswers(ctx, org, w); err != nil {
				werr = err
				wfailed.Store(true)
				continue
			}
			writeTime += time.Since(wstart)
			written += len(w.Put)
		}
	}()
	errWriteFailed := errors.New("attrib: fill: a write failed")
	flush := func(done bool) error {
		if wfailed.Load() {
			return errWriteFailed
		}
		if len(put) == 0 && !done {
			return nil
		}
		if !s.DictSet {
			s.Dict, s.DictSet = answerDict(put), true
			codec = newAnswerCodec(s.Dict)
			codec.encodeAll(put)
			d := s.Dict
			dict.Store(&d)
		}
		ns := s
		if done {
			ns.Fill = nil
		} else {
			last := put[len(put)-1].AnswerKey
			ns.Fill = &last
		}
		next := cur
		next.State = ns.encode()
		// A fill writes events that have no stored answer yet: the store may
		// skip its per-answer delete and defer the scattering indexes to one
		// sorted build, which it does on the last write (done).
		expect := cur
		writes <- store.AnswerWrite{Put: put, Meta: &next, Expect: &expect, Fill: true, FillEnd: done}
		cur, s, put = next, ns, make([]store.StoredAnswer, 0, batch)
		return nil
	}
	err := fillAnswers(ctx, st, org, cfg, s.Roles, o.SessionTel, after, &dict, func(c *fillChunk) error {
		for i := range c.ans {
			if !c.encoded && s.DictSet {
				c.ans[i].Answer = codec.encode(c.ans[i].Answer)
			}
			put = append(put, c.ans[i])
			if len(put) >= batch {
				if err := flush(false); err != nil {
					return err
				}
			}
		}
		return nil
	}, &res)
	if err == nil {
		err = flush(true)
	}
	close(writes)
	<-writerDone
	res.Attributed += written
	res.Write += writeTime
	switch {
	case werr != nil:
		return res, werr
	case err != nil:
		return res, fmt.Errorf("attrib: fill: %w", err)
	}
	res.Mark = cur.Mark
	// Catch up with what was ingested during the fill.
	o.noRefill = true
	more, err := incremental(ctx, st, ans, org, cur, s, cfg, nil, o)
	res.Attributed += more.Attributed
	res.Deleted += more.Deleted
	res.Lookups += more.Lookups
	res.Write += more.Write
	for k, v := range more.Reopened {
		res.Reopened[k] += v
	}
	res.Mark = more.Mark
	return res, err
}

// fillChunkEvents is how many events a fill hands a worker at a time, and
// fillInFlight how many chunks per worker may be read or worked out ahead
// of the writer: it bounds the fill's memory to a few thousand events.
// Tests lower fillChunkEvents.
var fillChunkEvents = 256

const fillInFlight = 4

// fillWorkers is how many goroutines work out a fill's answers: one per
// CPU the process may use, at most maxFillWorkers. Tests set it.
var fillWorkers = func() int { return min(runtime.GOMAXPROCS(0), maxFillWorkers) }

const maxFillWorkers = 8

// fillChunk is one chunk of consecutive events (in event order) and their
// answers, compressed when encoded is set.
type fillChunk struct {
	seq     int
	events  [][]timeline.Row
	ans     []store.StoredAnswer
	encoded bool
	err     error
}

// fillAnswers works out the answer of every stored event after after (in
// event order) and hands them to put in that order, one chunk at a time, on
// the calling goroutine, which is the only one that writes. Working out an
// answer (session lookups, the rules, JSON and DEFLATE) is pure per event,
// so it runs on fillWorkers goroutines, each with its own engine and owner
// cache over one shared session cache; one goroutine reads the events.
// Answers are the same bytes whichever goroutine works them out: each
// depends only on the event's rows and the store, and the dictionary is
// fixed before any worker compresses with it. An error stops every
// goroutine and is returned.
func fillAnswers(ctx context.Context, st store.Store, org string, cfg Config, roles []store.SessionRole, tel *Telemetry,
	after store.AnswerKey, dict *atomic.Pointer[[]byte], put func(c *fillChunk) error, res *UpdateResult) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	n := max(fillWorkers(), 1)
	res.Workers = n
	jobs := make(chan *fillChunk, n)
	done := make(chan *fillChunk, n)
	// One token per chunk between its read and its write: the writer
	// releases it, so readers and workers stay at most that far ahead.
	tokens := make(chan struct{}, n*fillInFlight)
	var readErr error
	go func() {
		defer close(jobs)
		resuming := after.Key != (timeline.EventKey{})
		c := &fillChunk{}
		send := func() error {
			select {
			case tokens <- struct{}{}:
			case <-ctx.Done():
				return ctx.Err()
			}
			select {
			case jobs <- c:
			case <-ctx.Done():
				return ctx.Err()
			}
			c = &fillChunk{seq: c.seq + 1}
			return nil
		}
		err := st.EventRows(ctx, org, func(page []timeline.Row) error {
			for len(page) > 0 {
				k := page[0].EventKey()
				n := 1
				for n < len(page) && page[n].EventKey() == k {
					n++
				}
				rows := page[:n]
				page = page[n:]
				if resuming && compareAnswerKey(store.AnswerKey{Key: k, OccurredAt: rows[0].OccurredAt}, after) <= 0 {
					continue
				}
				rows = slices.Clone(rows)
				slices.SortFunc(rows, func(a, b timeline.Row) int { return cmp.Compare(a.Subject, b.Subject) })
				c.events = append(c.events, rows)
				if len(c.events) >= fillChunkEvents {
					if err := send(); err != nil {
						return err
					}
				}
			}
			return nil
		})
		if err == nil && len(c.events) > 0 {
			err = send()
		}
		readErr = err // read by the writer after jobs and done are closed
	}()
	engines := answerEngines(ctx, st, org, cfg, roles, tel, n)
	var wg sync.WaitGroup
	for _, w := range engines {
		wg.Go(func() {
			var codec *answerCodec
			for c := range jobs {
				if ctx.Err() != nil {
					c.err = ctx.Err()
				}
				c.ans = make([]store.StoredAnswer, 0, len(c.events))
				for _, rows := range c.events {
					if c.err != nil {
						break
					}
					a, err := answerOf(w.e, w.owners, rows)
					if err != nil {
						c.err = err
						break
					}
					c.ans = append(c.ans, a)
				}
				c.events = nil
				if d := dict.Load(); d != nil && c.err == nil {
					if codec == nil {
						codec = newAnswerCodec(*d)
					}
					codec.encodeAll(c.ans)
					c.encoded = true
				}
				done <- c
			}
		})
	}
	go func() {
		wg.Wait()
		close(done)
	}()
	// Chunks come back in any order; hold the early ones until their turn.
	var firstErr error
	held := map[int]*fillChunk{}
	next := 0
	for c := range done {
		if firstErr != nil {
			continue // drain, so every goroutine ends
		}
		held[c.seq] = c
		for c := held[next]; c != nil; c = held[next] {
			delete(held, next)
			next++
			err := c.err
			if err == nil {
				err = put(c)
			}
			if err != nil {
				firstErr = err
				cancel()
				break
			}
			<-tokens
		}
	}
	if firstErr != nil {
		return firstErr
	}
	if readErr != nil {
		return readErr
	}
	if len(held) > 0 { // cannot happen: every chunk read is worked out
		return errors.New("attrib: fill: a chunk of answers went missing")
	}
	return nil
}

type fillEngine struct {
	e      *Engine
	owners *storeOwners
}

// answerEngines is n engines for working out answers at once: each its own
// (an engine that records links serves one goroutine), all looking
// sessions up through the first one's cache, which is safe to share.
func answerEngines(ctx context.Context, st store.Store, org string, cfg Config, roles []store.SessionRole, tel *Telemetry, n int) []fillEngine {
	out := make([]fillEngine, n)
	for i := range out {
		e, owners := answerEngine(ctx, st, org, cfg, roles, tel)
		if i > 0 {
			e.lookup, e.byARN = out[0].e.lookup, out[0].e.byARN
		}
		out[i] = fillEngine{e: e, owners: owners}
	}
	return out
}

// compareAnswerKey orders answers as the store's EventRows and
// AnswersBetween do: time, event id, tenant, source.
func compareAnswerKey(a, b store.AnswerKey) int {
	return cmp.Or(a.OccurredAt.Compare(b.OccurredAt), strings.Compare(a.Key.EventID, b.Key.EventID),
		strings.Compare(a.Key.Tenant, b.Key.Tenant), strings.Compare(a.Key.Source, b.Key.Source))
}

// incremental attributes the changes stored in (mark, top] and reopens,
// through the link index, the answers that read an input that changed:
// a session's access key and ARN, an IAM user's rows, a web identity role
// that joined or left the role set, and the links of extra (configuration)
// and of the Reopens hook. Everything is written in one transaction with
// the new mark, unless the reopened set is larger than a batch: then the
// answers go in batches first and the mark last, so a run cut short
// redoes them.
func incremental(ctx context.Context, st store.Store, ans store.Answers, org string, m store.AttrMeta, s answerState, cfg Config, extra []store.Link, o UpdateOptions) (UpdateResult, error) {
	res := UpdateResult{Mode: ModeIncremental, Mark: m.Mark, Reopened: map[string]int{}}
	top, err := ans.TopSeq(ctx, org)
	if err != nil {
		return res, err
	}
	cfgChanged := m.Config != cfg.Hash()
	if top == m.Mark && !cfgChanged {
		res.Mode = ModeCurrent
		return res, nil
	}
	// pending holds every answer this run must work out: new changes
	// (stored since the mark) and stored answers reopened by a link. It
	// stores full event keys while they are small; if a refill becomes
	// certain while links are queried, it switches to 128-bit fingerprints.
	hk := newHashKey()
	pending := newPendingTracker(org, hk)
	// A touched link reopens the answers that recorded it, but a session
	// link only those whose event is not older than the session: a call
	// before a session was issued cannot have read it, and a role session
	// name or Identity Center sign-in key repeats across days. from is the
	// earliest event time such an answer can have (zero: every answer).
	type touch struct {
		why  string
		from time.Time
	}
	links := map[store.Link]touch{}
	link := func(l store.Link, why string, from time.Time) {
		if l.Value == "" {
			return
		}
		if old, ok := links[l]; ok {
			if old.from.IsZero() || from.IsZero() {
				old.from = time.Time{}
			} else if from.Before(old.from) {
				old.from = from
			}
			links[l] = old
			return
		}
		links[l] = touch{why: why, from: from}
	}
	if err := ans.ChangedRows(ctx, org, m.Mark, top, func(k timeline.EventKey, subject string) error {
		pending.addNew(k)
		if strings.Contains(subject, ":user/") {
			rows, err := ans.EventRowsOf(ctx, k)
			if err != nil {
				return err
			}
			if ownerRowsChanged(rows) {
				link(store.Link{Kind: store.LinkIAMUser, Value: nameOnlyIAM(subject)}, string(store.LinkIAMUser), time.Time{})
			}
		}
		return nil
	}); err != nil {
		return res, err
	}
	res.New = pending.newCount
	res.Reopened["row"] = res.New
	// The new changes alone can be enough to refill. Then the reopen
	// lookups below (one per key and session ARN of every session stored
	// since the mark, millions on a busy day) would be wasted: the refill
	// works out every answer anyway, so it starts now, and reports only
	// the new changes as pending.
	if refill, stored, err := wantRefill(ctx, ans, org, pending.count(), res.New, o); err != nil {
		return res, err
	} else if refill {
		pendingCount := pending.count()
		pending.clear()
		links = nil
		runtime.GC()
		return refillAll(ctx, st, ans, org, cfg, o, &res, pendingCount, stored, cfgChanged)
	}
	// If pending answers (new changes plus reopened ones) meet the refill
	// rule while links are queried, a refill is certain: the count only
	// grows. At that point swap full event keys for fingerprints, so
	// millions of pending answers stay small.
	storedKnown, storedCount, refillCertain := false, int64(0), false
	counter, hasCounter := ans.(store.AnswerCounter)
	tryHash := func() error {
		if pending.hashed || o.NoFill || o.noRefill || !hasCounter || pending.count() < refillMin {
			return nil
		}
		if !storedKnown {
			n, err := counter.AnswerCount(ctx, org)
			if err != nil {
				return err
			}
			storedCount = n
			storedKnown = true
		}
		// The same comparison as wantRefill, on the same float values: if
		// this is true, refillAtEnd must choose a refill.
		if float64(pending.count()) >= refillShare*float64(storedCount+int64(res.New)) {
			refillCertain = true
			pending.hashKeys()
			if pending.count() >= 100_000 {
				runtime.GC()
			}
		}
		return nil
	}
	type sessionLinker interface {
		ChangedSessionLinks(ctx context.Context, org string, after, upTo int64,
			fn func(accessKeyID, sessionARN string, issuedAt time.Time) error) error
	}
	type answerLinkRanger interface {
		AnswersByLinkRange(ctx context.Context, org string, l store.Link, from, to time.Time, fn func(timeline.EventKey) error) error
	}
	const sessionBucketThreshold = 300_000
	buckets := uint64(1)
	if c, ok := ans.(interface {
		CountChangedSessions(ctx context.Context, org string, after, upTo int64) (int, error)
	}); ok {
		n, err := c.CountChangedSessions(ctx, org, m.Mark, top)
		if err != nil {
			return res, err
		}
		if n > sessionBucketThreshold {
			buckets = 2
		}
	}
	var seenLinks *sessionLinkSet
	runLink := func(h linkHash, l store.Link, t touch) error {
		if l.Value == "" {
			return nil
		}
		existed, update, prevFromKey := seenLinks.begin(h, timeKey(t.from))
		why := t.why
		if existed {
			// The first query came from a changed session's link, whose
			// trigger name is its kind; keep that attribution when a later
			// Reopens/config link names the same link with an earlier bound.
			why = string(l.Kind)
		}
		if !existed {
			res.Lookups++
		}
		if !update {
			return nil
		}
		local := 0
		if existed {
			prevFrom := timeFromKey(prevFromKey)
			if ranger, ok := ans.(answerLinkRanger); ok {
				if err := ranger.AnswersByLinkRange(ctx, org, l, t.from, prevFrom, func(k timeline.EventKey) error {
					if pending.reopen(k) {
						local++
					}
					return tryHash()
				}); err != nil {
					return err
				}
				if local > 0 {
					res.Reopened[why] += local
				}
				return nil
			}
			// Fallback for a store with no bounded query: ask from the
			// earlier bound and for the old bound's count, then add the
			// difference.
			if err := ans.AnswersByLink(ctx, org, l, t.from, func(k timeline.EventKey) error {
				if pending.reopen(k) {
					local++
				}
				return tryHash()
			}); err != nil {
				return err
			}
			prevCount := 0
			if err := ans.AnswersByLink(ctx, org, l, prevFrom, func(k timeline.EventKey) error {
				if pending.countsReopen(k) {
					prevCount++
				}
				return nil
			}); err != nil {
				return err
			}
			if added := local - prevCount; added > 0 {
				res.Reopened[why] += added
			}
			return nil
		}
		if err := ans.AnswersByLink(ctx, org, l, t.from, func(k timeline.EventKey) error {
			if pending.reopen(k) {
				local++
			}
			return tryHash()
		}); err != nil {
			return err
		}
		if local > 0 {
			res.Reopened[t.why] += local
		}
		return nil
	}
	roles, err := sortedRoles(ctx, st, org)
	if err != nil {
		return res, err
	}
	for _, r := range roleDiff(s.Roles, roles) {
		link(store.Link{Kind: store.LinkRole, Value: RoleLinkValue(r)}, string(store.LinkRole), time.Time{})
	}
	for _, l := range extra {
		link(l, "config", time.Time{})
	}
	if o.Reopens != nil {
		more, err := o.Reopens(ctx, org, m.Mark, top)
		if err != nil {
			return res, err
		}
		for _, l := range more {
			link(l, "reopen", time.Time{})
		}
	}
	visitSessions := func(fn func(accessKeyID, sessionARN string, issuedAt time.Time) error) error {
		if l, ok := ans.(sessionLinker); ok {
			return l.ChangedSessionLinks(ctx, org, m.Mark, top, fn)
		}
		return ans.ChangedSessions(ctx, org, m.Mark, top, func(ss *timeline.Session) error {
			return fn(ss.AccessKeyID, ss.SessionARN, ss.IssuedAt)
		})
	}
	for b := uint64(0); b < buckets; b++ {
		seenLinks = &sessionLinkSet{}
		if err := visitSessions(func(accessKeyID, sessionARN string, issuedAt time.Time) error {
			from := time.Time{}
			if !issuedAt.IsZero() {
				// The same skew the live joins allow by key (session), by
				// session ARN (sessionByARN) and for an Identity Center sign-in
				// (ssoSignIn, whose lookup is inside the session's creation
				// window): a call earlier than this cannot read the session.
				from = issuedAt.Add(-sessionSkew)
			}
			for _, sl := range [2]struct {
				kind  store.LinkKind
				value string
			}{{store.LinkAccessKey, accessKeyID}, {store.LinkSessionARN, sessionARN}} {
				if sl.value == "" {
					continue
				}
				h := hk.linkedHash(string(sl.kind), sl.value)
				if h.a%buckets != b {
					continue
				}
				if err := runLink(h, store.Link{Kind: sl.kind, Value: sl.value}, touch{why: string(sl.kind), from: from}); err != nil {
					return err
				}
			}
			return nil
		}); err != nil {
			return res, err
		}
		for l, t := range links {
			h := hk.linkedHash(string(l.Kind), l.Value)
			if h.a%buckets != b {
				continue
			}
			if err := runLink(h, l, t); err != nil {
				return res, err
			}
		}
	}
	seenLinks = nil
	pendingCount := pending.count()
	res.ReopenedExisting = pending.reopenedCount
	doRefill := refillCertain
	storedCountForRefill := storedCount
	if !doRefill {
		var err error
		doRefill, storedCountForRefill, err = wantRefill(ctx, ans, org, pendingCount, res.New, o)
		if err != nil {
			return res, err
		}
	}
	if doRefill {
		pending.clear()
		links = nil
		runtime.GC()
		return refillAll(ctx, st, ans, org, cfg, o, &res, pendingCount, storedCountForRefill, cfgChanged)
	}
	links = nil
	keys := pending.eventKeys()
	pending.clear()
	if len(keys) > 100_000 {
		runtime.GC()
	}
	slices.SortFunc(keys, func(a, b timeline.EventKey) int {
		return cmp.Or(cmp.Compare(a.EventID, b.EventID), cmp.Compare(a.Tenant, b.Tenant), cmp.Compare(a.Source, b.Source))
	})
	e, owners := answerEngine(ctx, st, org, cfg, roles, o.SessionTel)
	s.DictSet = true // a state written before the fill chose one: no dictionary
	codec := newAnswerCodec(s.Dict)
	batch := o.Batch
	if batch <= 0 {
		batch = 2000
	}
	var w store.AnswerWrite
	for _, k := range keys {
		rows, err := ans.EventRowsOf(ctx, k)
		if err != nil {
			return res, err
		}
		if len(rows) == 0 {
			w.Delete = append(w.Delete, k)
			continue
		}
		a, err := answerOf(e, owners, rows)
		if err != nil {
			return res, err
		}
		a.Answer = codec.encode(a.Answer)
		w.Put = append(w.Put, a)
		if len(w.Put)+len(w.Delete) >= batch && len(keys) > batch {
			w.Expect = &m
			wstart := time.Now()
			if err := ans.PutAnswers(ctx, org, w); err != nil {
				return res, err
			}
			res.Write += time.Since(wstart)
			res.Attributed += len(w.Put)
			res.Deleted += len(w.Delete)
			w = store.AnswerWrite{}
		}
	}
	ns := s
	ns.Config, ns.Roles = cfg, roles
	next := store.AttrMeta{Mark: top, Engine: EngineVersion, Config: cfg.Hash(), State: ns.encode()}
	w.Meta, w.Expect = &next, &m
	wstart := time.Now()
	if err := ans.PutAnswers(ctx, org, w); err != nil {
		return res, err
	}
	res.Write += time.Since(wstart)
	res.Attributed += len(w.Put)
	res.Deleted += len(w.Delete)
	res.Mark = top
	return res, nil
}

// refillAll is the refill an incremental run chose (wantRefill), with the
// counts the run found so far (res) carried into its result.
func refillAll(ctx context.Context, st store.Store, ans store.Answers, org string, cfg Config, o UpdateOptions,
	res *UpdateResult, pending int, stored int64, cfgChanged bool) (UpdateResult, error) {
	rr, err := fill(ctx, st, ans, org, cfg, nil, ModeRefill, o)
	rr.New, rr.ReopenedExisting, rr.Pending, rr.Stored = res.New, res.ReopenedExisting, pending, stored
	rr.Lookups += res.Lookups
	rr.Deleted += res.Deleted
	for k, v := range res.Reopened {
		rr.Reopened[k] += v
	}
	rr.ConfigChanged = cfgChanged
	return rr, err
}

// wantRefill reports whether an incremental run with pending answers to
// work out, newCount of them new changes, should rebuild every answer
// instead (refillShare), and how many answers are stored.
func wantRefill(ctx context.Context, ans store.Answers, org string, pending, newCount int, o UpdateOptions) (bool, int64, error) {
	if o.NoFill || o.noRefill || pending < refillMin {
		return false, 0, nil
	}
	c, ok := ans.(store.AnswerCounter)
	if !ok {
		return false, 0, nil
	}
	stored, err := c.AnswerCount(ctx, org)
	if err != nil {
		return false, 0, err
	}
	// New changes have no stored answer yet (a replaced one may, which
	// only makes the share look smaller).
	return float64(pending) >= refillShare*float64(stored+int64(newCount)), stored, nil
}

// ownerRowsChanged reports whether any of an event's rows on an IAM user
// can change the owner tags ownerFromRows reads: a successful delete, or a
// change to its tags with the new value known.
func ownerRowsChanged(rows []timeline.Row) bool {
	for i := range rows {
		r := &rows[i]
		if !strings.Contains(r.Subject, ":user/") || !r.Succeeded() {
			continue
		}
		if r.Action == "delete" {
			return true
		}
		for _, c := range r.Changed {
			if c.Path == "tags" && c.AfterKnown {
				return true
			}
		}
	}
	return false
}

// roleDiff is every role ARN whose web identity providers differ between
// two sorted role sets: added, removed, or with a provider changed.
func roleDiff(old, cur []store.SessionRole) []string {
	provs := func(rs []store.SessionRole) map[string]string {
		m := map[string]string{}
		for _, r := range rs {
			m[r.RoleARN] += r.Provider + "\x00"
		}
		return m
	}
	a, b := provs(old), provs(cur)
	var out []string
	for r, p := range a {
		if b[r] != p {
			out = append(out, r)
		}
	}
	for r := range b {
		if _, ok := a[r]; !ok {
			out = append(out, r)
		}
	}
	slices.Sort(out)
	return out
}

// EachStoredEvent is EachEvent over stored answers: the same events in the
// same order, each actor part read from the store and only the flags
// worked out (by eng, which carries the Terraform state). An event with no
// stored answer is attributed by eng in full, and counted as such in tel.
// The caller checks Ready first.
func EachStoredEvent(ctx context.Context, st store.Timeline, ans store.Answers, org string, eng *Engine, tel *IncrTelemetry, fn func(ev *Event) error) error {
	dict, err := storedDict(ctx, ans, org)
	if err != nil {
		return err
	}
	arns, err := lifetimeARNs(ctx, st, org)
	if err != nil {
		return err
	}
	var ev Event
	got := map[timeline.EventKey][]byte{}
	err = st.EventRows(ctx, org, func(page []timeline.Row) error {
		if len(page) == 0 {
			return nil
		}
		clear(got)
		first := store.AnswerKey{Key: page[0].EventKey(), OccurredAt: page[0].OccurredAt}
		last := store.AnswerKey{Key: page[len(page)-1].EventKey(), OccurredAt: page[len(page)-1].OccurredAt}
		if err := ans.AnswersBetween(ctx, org, first, last, func(a *store.StoredAnswer) error {
			got[a.Key] = a.Answer
			return nil
		}); err != nil {
			return err
		}
		for len(page) > 0 {
			k := page[0].EventKey()
			n := 1
			for n < len(page) && page[n].EventKey() == k {
				n++
			}
			rows := page[:n]
			page = page[n:]
			for i := range rows {
				if a, ok := arns[iamRowKey{k, rows[i].Subject}]; ok {
					rows[i].Subject = a
				}
			}
			slices.SortFunc(rows, func(a, b timeline.Row) int { return cmp.Compare(a.Subject, b.Subject) })
			in := InputOf(rows)
			var r Result
			if b, ok := got[k]; ok {
				part, si, err := decodeAnswer(b, dict)
				if err != nil {
					return err
				}
				r = eng.finishManual(part, &in, si, eng.manual)
				tel.read(true)
			} else {
				r = eng.Attribute(in)
				if err := eng.Err(); err != nil {
					return err
				}
				tel.read(false)
			}
			if in.Write {
				eng.tel.CountWrite(&r)
			}
			ev = Event{Schema: EventSchema, OrgID: k.Org, Source: k.Source, SourceTenant: k.Tenant, SourceEventID: k.EventID,
				OccurredAt: rows[0].OccurredAt, SourceAction: rows[0].SourceAction, Write: in.Write, Subjects: in.Subjects,
				SourceIdent: rows[0].Actor.SourceIdentity, Attribution: r}
			if err := fn(&ev); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return fmt.Errorf("attrib: %w", err)
	}
	return eng.Err()
}

// ConfigLinks is the links a configuration change can change answers
// through (trigger 10): the role link of each platform role added or
// removed, and the IAM user link of each --owners entry added, removed or
// changed.
func ConfigLinks(old, cur Config) []store.Link {
	set := map[store.Link]struct{}{}
	roles := func(c Config) map[string]bool {
		m := map[string]bool{}
		for _, k := range c.PlatformRoles {
			m[k] = true
		}
		return m
	}
	or, nr := roles(old), roles(cur)
	for k := range or {
		if !nr[k] {
			set[store.Link{Kind: store.LinkRole, Value: RoleLinkValue(strings.TrimPrefix(k, "aws:"))}] = struct{}{}
		}
	}
	for k := range nr {
		if !or[k] {
			set[store.Link{Kind: store.LinkRole, Value: RoleLinkValue(strings.TrimPrefix(k, "aws:"))}] = struct{}{}
		}
	}
	for u, p := range old.Owners {
		if q, ok := cur.Owners[u]; !ok || q != p {
			set[store.Link{Kind: store.LinkIAMUser, Value: nameOnlyIAM(u)}] = struct{}{}
		}
	}
	for u := range cur.Owners {
		if _, ok := old.Owners[u]; !ok {
			set[store.Link{Kind: store.LinkIAMUser, Value: nameOnlyIAM(u)}] = struct{}{}
		}
	}
	out := make([]store.Link, 0, len(set))
	for l := range set {
		out = append(out, l)
	}
	slices.SortFunc(out, func(a, b store.Link) int {
		return cmp.Or(cmp.Compare(a.Kind, b.Kind), cmp.Compare(a.Value, b.Value))
	})
	return out
}

// StoreReopens is the Reopens hook over a store's deletion records
// (store.Reopens, written by session cleanup and retention), or nil when
// the store keeps none.
func StoreReopens(st store.Store) func(ctx context.Context, org string, after, upTo int64) ([]store.Link, error) {
	r, ok := store.ReopensOf(st)
	if !ok {
		return nil
	}
	return func(ctx context.Context, org string, after, upTo int64) ([]store.Link, error) {
		var out []store.Link
		err := r.ChangedReopens(ctx, org, after, upTo, func(l store.Link) error {
			out = append(out, l)
			return nil
		})
		return out, err
	}
}

// storedAnswers serves an engine's answers from the store (UseStored).
type storedAnswers struct {
	ctx context.Context
	ans store.Answers
	org string
	tel *IncrTelemetry
	// dict is the answers' dictionary, read with the first answer.
	dict     []byte
	dictRead bool
}

// storedDict reads the dictionary org's answers are compressed with from
// its meta row (none when no answers are stored).
func storedDict(ctx context.Context, ans store.Answers, org string) ([]byte, error) {
	m, ok, err := ans.AttrMeta(ctx, org)
	if err != nil || !ok {
		return nil, err
	}
	s, err := decodeState(m.State)
	return s.Dict, err
}

// UseStored makes Attribute read each event's actor part from ans (the
// caller has checked Ready), working out only manual rows and flags. An
// event with no stored answer, or one that cannot be read, is attributed
// in full. Call it before the engine is used.
func (e *Engine) UseStored(ctx context.Context, ans store.Answers, org string, tel *IncrTelemetry) {
	e.stored = &storedAnswers{ctx: ctx, ans: ans, org: org, tel: tel}
}

func (s *storedAnswers) get(e *Engine, in *Input) (Result, signIn, bool) {
	k := store.AnswerKey{Key: in.Key, OccurredAt: in.OccurredAt}
	var b []byte
	err := s.ans.AnswersBetween(s.ctx, s.org, k, k, func(a *store.StoredAnswer) error {
		if a.Key == in.Key {
			b = a.Answer
		}
		return nil
	})
	if err == nil && b != nil && !s.dictRead {
		s.dict, err = storedDict(s.ctx, s.ans, s.org)
		s.dictRead = err == nil
	}
	if err == nil && b != nil {
		r, si, derr := decodeAnswer(b, s.dict)
		if derr == nil {
			s.tel.read(true)
			return r, si, true
		}
		err = derr
	}
	if err != nil {
		e.setErr(err)
	}
	s.tel.read(false)
	return Result{}, signIn{}, false
}
