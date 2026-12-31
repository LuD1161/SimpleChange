package attrib

import (
	"cmp"
	"context"
	"fmt"
	"slices"
	"sync"
	"time"

	"github.com/LuD1161/SimpleChange/internal/entitykey"
	"github.com/LuD1161/SimpleChange/internal/store"
	"github.com/LuD1161/SimpleChange/internal/timeline"
	"github.com/LuD1161/SimpleChange/internal/view"
)

// EventSchema names the JSON form of Event.
const EventSchema = "simple-change.attribution.v1"

// Event is one stored source event with its attribution.
type Event struct {
	Schema        string    `json:"schema"`
	OrgID         string    `json:"org_id"`
	Source        string    `json:"source"`
	SourceTenant  string    `json:"source_tenant"`
	SourceEventID string    `json:"source_event_id"`
	OccurredAt    time.Time `json:"occurred_at"`
	SourceAction  string    `json:"source_action"`
	// Write is true when the event changed something (a success row).
	Write       bool     `json:"write"`
	Subjects    []string `json:"subjects"`
	SourceIdent string   `json:"source_identity"`
	Attribution Result   `json:"attribution"`
}

// NewForStore builds an engine over the sessions and IAM user owner tags
// stored for org. Sessions are not loaded: the engine looks them up in the
// store per access key as it attributes (store.Store.SessionsByKey, and
// SessionsByARN for the fallback join by session ARN), so its
// memory does not grow with the number of sessions. o.Sessions is ignored;
// owners from o.Owners, when it is an OwnerMap, are added under the ones
// the timeline shows. The engine reads st for as long as it is used.
func NewForStore(ctx context.Context, st store.Store, org string, o Options) (*Engine, error) {
	roles, err := st.SessionRoles(ctx, org, timeline.SessionWebIdentity)
	if err != nil {
		return nil, fmt.Errorf("attrib: sessions: %w", err)
	}
	owners, err := OwnersFromTimeline(ctx, st, org)
	if err != nil {
		return nil, err
	}
	if extra, ok := o.Owners.(OwnerMap); ok {
		for k, v := range extra {
			if _, seen := owners[k]; !seen {
				owners[k] = v
			}
		}
	}
	o.Sessions, o.Owners = nil, owners
	e := New(o)
	for _, r := range roles {
		e.addWebRole(r.RoleARN, r.Provider)
	}
	e.readStore(ctx, st, org)
	return e, nil
}

// readStore makes e look sessions up in st (per access key through a
// keyCache, and by session ARN) instead of in memory.
func (e *Engine) readStore(ctx context.Context, st store.Sessions, org string) {
	byKey := newKeyCache(func(key string) ([]timeline.Session, error) {
		ss, err := st.SessionsByKey(ctx, org, key, time.Time{}, keyCacheTo)
		if err != nil {
			return nil, fmt.Errorf("attrib: sessions of %s: %w", key, err)
		}
		return ss, nil
	})
	e.lookup = byKey.lookup
	e.byARN = func(arn string, from, to time.Time) ([]timeline.Session, error) {
		ss, err := st.SessionsByARN(ctx, org, arn, from, to)
		if err != nil {
			return nil, fmt.Errorf("attrib: sessions with ARN %s: %w", arn, err)
		}
		return ss, nil
	}
}

// keyCacheTo is the upper bound keyCache reads a key's sessions to: every
// storable time (SQLite stores nanoseconds since 1970 in 64 bits).
var keyCacheTo = time.Date(2262, 1, 1, 0, 0, 0, 0, time.UTC)

// keyCacheMax is how many access keys keyCache holds before it starts over.
// An entry is one key and its sessions, almost always one: tens of
// megabytes at most.
const keyCacheMax = 200_000

// keyCache answers SessionsByKey from one read per access key: every
// session that issued the key is read once and each window is cut from
// it, in the store's order. A busy account signs thousands of calls with
// each session's key, so this turns one store query per call into one per
// key. A key the store has no session for is cached too (empty).
type keyCache struct {
	read func(key string) ([]timeline.Session, error)
	mu   sync.Mutex
	m    map[string][]timeline.Session
}

func newKeyCache(read func(key string) ([]timeline.Session, error)) *keyCache {
	return &keyCache{read: read, m: map[string][]timeline.Session{}}
}

// lookup is a SessionLookup: the sessions of key issued in [from, to] (a
// zero from: no lower bound), as store.Sessions.SessionsByKey returns them.
func (c *keyCache) lookup(key string, from, to time.Time) ([]timeline.Session, error) {
	if key == "" {
		return nil, nil
	}
	c.mu.Lock()
	all, ok := c.m[key]
	c.mu.Unlock()
	if !ok {
		var err error
		if all, err = c.read(key); err != nil {
			return nil, err
		}
		c.mu.Lock()
		if len(c.m) >= keyCacheMax {
			c.m = map[string][]timeline.Session{}
		}
		c.m[key] = all
		c.mu.Unlock()
	}
	var out []timeline.Session
	for i := range all {
		if all[i].IssuedAt.After(to) || (!from.IsZero() && all[i].IssuedAt.Before(from)) {
			continue
		}
		out = append(out, all[i])
	}
	return out, nil
}

// AttributeStore attributes every stored event of org, oldest first (then
// by event id). Each event is counted once in the engine's telemetry. It
// holds every event in memory; EachEvent hands them over one at a time.
func AttributeStore(ctx context.Context, st store.Timeline, org string, eng *Engine) ([]Event, error) {
	var out []Event
	err := EachEvent(ctx, st, org, eng, func(ev *Event) error {
		out = append(out, *ev)
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// EachEvent attributes every stored event of org and calls fn with each,
// oldest first, then by event id and tenant, as AttributeStore returns
// them. The store is read in event order (store.Timeline.EventRows), so
// memory holds one page of rows and the IAM lifetime ARNs, not the whole
// timeline. fn must not keep ev. The first session lookup error, or fn's
// error, ends the walk; events already handed to fn stay handed.
func EachEvent(ctx context.Context, st store.Timeline, org string, eng *Engine, fn func(ev *Event) error) error {
	arns, err := lifetimeARNs(ctx, st, org)
	if err != nil {
		return err
	}
	var ev Event
	err = st.EventRows(ctx, org, func(page []timeline.Row) error {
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
			r := eng.Attribute(in)
			if err := eng.Err(); err != nil {
				return err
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

// iamRowKey is one row of an IAM role, user or group: its event and the
// subject it is stored under (the name).
type iamRowKey struct {
	k       timeline.EventKey
	subject string
}

// lifetimeARNs is the full ARN of the lifetime each row of an IAM role,
// user or group falls in (setLifetimeARNs), read one IAM subject at a
// time. IAM subjects are a small part of a timeline, so the map is small.
func lifetimeARNs(ctx context.Context, st store.Timeline, org string) (map[iamRowKey]string, error) {
	subjects, err := st.Subjects(ctx, org)
	if err != nil {
		return nil, fmt.Errorf("attrib: %w", err)
	}
	out := map[iamRowKey]string{}
	for _, s := range subjects {
		if _, _, iam := entitykey.SplitIAMPath(s); !iam {
			continue
		}
		rows, err := st.EntityRows(ctx, org, s)
		if err != nil {
			return nil, fmt.Errorf("attrib: %w", err)
		}
		setLifetimeARNs(org, s, rows)
		for i := range rows {
			if rows[i].Subject != s {
				out[iamRowKey{rows[i].EventKey(), s}] = rows[i].Subject
			}
		}
	}
	return out, nil
}

// setLifetimeARNs gives each row of an IAM role, user or group the full ARN
// of the lifetime it falls in (role/<path>/<name>, from the create that
// started it), as timeline show and export name it. The rows are keyed by
// name; only the derived view knows the lifetimes.
func setLifetimeARNs(org, subject string, rows []timeline.Row) {
	ent := view.Build(org, subject, rows, view.NewCoverage(nil), nil, nil)
	arn := make(map[timeline.EventKey]string, len(ent.Rows))
	for i := range ent.Rows {
		rv := &ent.Rows[i]
		arn[rv.Row.EventKey()] = ent.ARNOf(rv.Incarnation)
	}
	for i := range rows {
		if a, ok := arn[rows[i].EventKey()]; ok {
			rows[i].Subject = a
		}
	}
}
