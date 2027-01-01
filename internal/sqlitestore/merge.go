package sqlitestore

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"reflect"
	"sort"
	"time"

	"github.com/LuD1161/SimpleChange/internal/store"
	"github.com/LuD1161/SimpleChange/internal/timeline"
)

// MergeResult counts the contents copied by DB.MergeFrom. Counts are the
// source rows visited, so a repeated merge can report work even when every
// destination write is unchanged. RecentSessions is the part of Sessions
// that the recent rule selected (it may also be referenced by a change).
type MergeResult struct {
	Events, Rows, Sessions, RecentSessions, Dropped, Raw, Coverage int64
}

// MergeFrom copies SQLite stores into d in bounded batches. It uses the
// normal store writes, which remap interned session strings and allocate
// fresh ingest sequence numbers. Stored attribution answers are deliberately
// not copied: new or changed inputs are picked up by the next attribute run.
// Session selection runs after the rows from every input are present, so a
// session in one part can be retained for a change in another part. A
// source session that had not expired grace before that source's newest
// event is kept too, the recent rule of session cleanup
// (store.SessionRecent): its first change can be in a part merged by a
// later call. grace <= 0 means store.DefaultSessionGrace.
func (d *DB) MergeFrom(ctx context.Context, sources []*DB, batchSize int, grace time.Duration) (MergeResult, error) {
	var result MergeResult
	if batchSize < 1 {
		return result, errors.New("sqlitestore: merge batch size must be positive")
	}
	if len(sources) == 0 {
		return result, errors.New("sqlitestore: merge needs at least one source database")
	}
	if grace <= 0 {
		grace = store.DefaultSessionGrace
	}
	version, err := d.CheckSchema(ctx)
	if err != nil {
		return result, fmt.Errorf("sqlitestore: merge destination schema: %w", err)
	}
	var staged int
	if err := d.db.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM sc_sessions_staged)`).Scan(&staged); err != nil {
		return result, fmt.Errorf("sqlitestore: merge destination staged sessions: %w", err)
	}
	if staged != 0 {
		return result, errors.New("sqlitestore: merge refused: destination has staged sessions; finish or reopen its ingest first")
	}
	target, err := filepath.Abs(d.path)
	if err != nil {
		return result, err
	}
	seen := map[string]bool{}
	for _, src := range sources {
		if src == nil {
			return result, errors.New("sqlitestore: merge source is nil")
		}
		path, err := filepath.Abs(src.path)
		if err != nil {
			return result, err
		}
		if path == target {
			return result, errors.New("sqlitestore: merge source and destination are the same file")
		}
		if seen[path] {
			return result, fmt.Errorf("sqlitestore: duplicate merge source %s", path)
		}
		seen[path] = true
		v, err := src.CheckSchema(ctx)
		if err != nil {
			return result, fmt.Errorf("sqlitestore: merge source schema: %w", err)
		}
		if v != version {
			return result, fmt.Errorf("sqlitestore: merge refused: schema version %d differs from destination version %d", v, version)
		}
		var staged int
		if err := src.db.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM sc_sessions_staged)`).Scan(&staged); err != nil {
			return result, fmt.Errorf("sqlitestore: merge source staged sessions: %w", err)
		}
		if staged != 0 {
			return result, errors.New("sqlitestore: merge refused: source has staged sessions; finish or reopen its ingest first")
		}
	}
	// Validate every source before the first destination write. Schema or
	// staging failures therefore leave the destination untouched.
	orgs := map[string]bool{}
	for _, src := range sources {
		if err := d.copyMergeSource(ctx, src, batchSize, &result, orgs); err != nil {
			return result, err
		}
	}
	ordered := make([]string, 0, len(orgs))
	for org := range orgs {
		ordered = append(ordered, org)
	}
	sort.Strings(ordered)
	for _, org := range ordered {
		if err := d.copyReachableSessions(ctx, org, sources, batchSize, grace, &result); err != nil {
			return result, fmt.Errorf("sqlitestore: merge sessions for org %q: %w", org, err)
		}
	}
	return result, nil
}

func (d *DB) copyMergeSource(ctx context.Context, src *DB, batchSize int, result *MergeResult, orgs map[string]bool) error {
	rows, err := src.db.QueryContext(ctx, `SELECT org_id FROM sc_timeline_rows UNION SELECT org_id FROM sc_dropped_writes UNION SELECT org_id FROM sc_coverage UNION SELECT value FROM sc_sessions s JOIN sc_session_strings x ON x.id = s.org`)
	if err != nil {
		return fmt.Errorf("sqlitestore: merge list organisations: %w", err)
	}
	var names []string
	for rows.Next() {
		var org string
		if err := rows.Scan(&org); err != nil {
			_ = rows.Close()
			return err
		}
		names = append(names, org)
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return err
	}
	_ = rows.Close()
	for _, org := range names {
		orgs[org] = true
		var batch []store.EventBatch
		flush := func() error {
			if len(batch) == 0 {
				return nil
			}
			if _, err := d.ReplaceEvents(ctx, batch); err != nil {
				return err
			}
			batch = nil
			return nil
		}
		if err := src.EventRows(ctx, org, func(page []timeline.Row) error {
			for i := 0; i < len(page); {
				k := page[i].EventKey()
				j := i + 1
				for j < len(page) && page[j].EventKey() == k {
					j++
				}
				b := store.EventBatch{Key: k, Version: page[i].NormalizerVersion, Rows: append([]timeline.Row(nil), page[i:j]...)}
				raws, err := pageRawRecords(ctx, src, org, page[i:j])
				if err != nil {
					return err
				}
				for _, raw := range raws {
					if raw.Key == k {
						x := raw
						b.Raw = &x
						break
					}
				}
				batch = append(batch, b)
				result.Events++
				result.Rows += int64(j - i)
				if b.Raw != nil {
					result.Raw++
				}
				if len(batch) >= batchSize {
					if err := flush(); err != nil {
						return err
					}
				}
				i = j
			}
			return nil
		}); err != nil {
			return fmt.Errorf("sqlitestore: merge rows for org %q: %w", org, err)
		}
		if err := flush(); err != nil {
			return fmt.Errorf("sqlitestore: merge rows for org %q: %w", org, err)
		}

		if err := src.walkDropped(ctx, org, batchSize, func(ds []store.DroppedRecord) error {
			batch := make([]store.EventBatch, 0, len(ds))
			for _, rec := range ds {
				drop := rec.Dropped
				batch = append(batch, store.EventBatch{Key: rec.Key, Version: rec.Version, Dropped: &drop})
			}
			if _, err := d.ReplaceEvents(ctx, batch); err != nil {
				return err
			}
			result.Dropped += int64(len(ds))
			return nil
		}); err != nil {
			return fmt.Errorf("sqlitestore: merge dropped writes for org %q: %w", org, err)
		}

		coverage, err := src.Coverage(ctx, org)
		if err != nil {
			return fmt.Errorf("sqlitestore: merge coverage for org %q: %w", org, err)
		}
		for _, iv := range coverage {
			if err := d.AddCoverage(ctx, org, iv); err != nil {
				return fmt.Errorf("sqlitestore: merge coverage for org %q: %w", org, err)
			}
			result.Coverage++
		}
	}
	return nil
}

type mergeSessionKey struct {
	org, tenant, eventID string
	issued               time.Time
}

func sessionKey(org string, s timeline.Session) mergeSessionKey {
	return mergeSessionKey{org: org, tenant: s.Tenant, eventID: s.EventID, issued: s.IssuedAt.UTC()}
}

// copyReachableSessions follows the same access-key and session-ARN links as
// attribution, across the destination and every source. It also keeps the
// newest web-identity session for each role/provider pair, the fallback used
// by attribution when a change has no matching session key, and every
// source session still recent at that source's newest event (with the
// callers up its chain), which a change in a later part may use.
func (d *DB) copyReachableSessions(ctx context.Context, org string, sources []*DB, batchSize int, grace time.Duration, result *MergeResult) error {
	search := append([]*DB{d}, sources...)
	refs := store.NewSessionRefs()
	if err := d.EventRows(ctx, org, func(rows []timeline.Row) error {
		for i := range rows {
			refs.AddActor(&rows[i].Actor)
		}
		return nil
	}); err != nil {
		return err
	}
	keep, recent := map[mergeSessionKey]bool{}, map[mergeSessionKey]bool{}
	frontier := refs
	doneKeys, doneARNs := map[string]bool{}, map[string]bool{}
	addCaller := func(s timeline.Session) {
		keep[sessionKey(org, s)] = true
		frontier.AddActor(&s.Caller)
	}
	for {
		var keys, arns []string
		for k := range frontier.Keys {
			if !doneKeys[k] {
				doneKeys[k] = true
				keys = append(keys, k)
			}
		}
		for a := range frontier.ARNs {
			if !doneARNs[a] {
				doneARNs[a] = true
				arns = append(arns, a)
			}
		}
		if len(keys)+len(arns) == 0 {
			break
		}
		frontier = store.NewSessionRefs()
		for _, db := range search {
			for _, key := range keys {
				ss, err := db.SessionsByKey(ctx, org, key, time.Time{}, maxTime)
				if err != nil {
					return err
				}
				for _, s := range ss {
					addCaller(s)
				}
			}
			for _, arn := range arns {
				ss, err := db.SessionsByARN(ctx, org, arn, time.Time{}, maxTime)
				if err != nil {
					return err
				}
				for _, s := range ss {
					addCaller(s)
				}
			}
		}
	}
	// Hold one deterministic (newest, then greatest event id/tenant) web
	// identity session per role/provider across all parts. In the same
	// walk, keep each source's recent sessions: the destination's are
	// already stored.
	roles := map[[3]string]timeline.Session{}
	for i, db := range search {
		var newest time.Time
		if i > 0 {
			var err error
			if newest, err = db.newestEvent(ctx, org); err != nil {
				return err
			}
		}
		if err := db.WalkSessions(ctx, org, batchSize, func(ss []timeline.Session) error {
			for _, s := range ss {
				if !newest.IsZero() && store.SessionRecent(&s, newest, grace) {
					recent[sessionKey(org, s)] = true
					addCaller(s)
				}
				if s.Kind != timeline.SessionWebIdentity || s.RoleARN == "" {
					continue
				}
				key, _ := store.SessionRoleKey(&s)
				old, ok := roles[key]
				if !ok || store.CompareSessions(old, s) < 0 {
					roles[key] = s
				}
			}
			return nil
		}); err != nil {
			return err
		}
	}
	for _, s := range roles {
		addCaller(s)
	}
	// Web-identity and recent sessions' callers can themselves be chained,
	// so finish the same closure for any refs they introduced.
	for {
		var keys, arns []string
		for k := range frontier.Keys {
			if !doneKeys[k] {
				doneKeys[k] = true
				keys = append(keys, k)
			}
		}
		for a := range frontier.ARNs {
			if !doneARNs[a] {
				doneARNs[a] = true
				arns = append(arns, a)
			}
		}
		if len(keys)+len(arns) == 0 {
			break
		}
		frontier = store.NewSessionRefs()
		for _, db := range search {
			for _, key := range keys {
				ss, err := db.SessionsByKey(ctx, org, key, time.Time{}, maxTime)
				if err != nil {
					return err
				}
				for _, s := range ss {
					addCaller(s)
				}
			}
			for _, arn := range arns {
				ss, err := db.SessionsByARN(ctx, org, arn, time.Time{}, maxTime)
				if err != nil {
					return err
				}
				for _, s := range ss {
					addCaller(s)
				}
			}
		}
	}
	for _, src := range sources {
		if err := src.WalkSessions(ctx, org, batchSize, func(ss []timeline.Session) error {
			selected := make([]timeline.Session, 0, len(ss))
			for _, s := range ss {
				if !keep[sessionKey(org, s)] {
					continue
				}
				old, ok, err := d.sessionByIdentity(ctx, org, s)
				if err != nil {
					return err
				}
				if ok && sameMergedSession(old, s) {
					continue
				}
				selected = append(selected, s)
				if recent[sessionKey(org, s)] {
					result.RecentSessions++
				}
			}
			if len(selected) == 0 {
				return nil
			}
			first := selected[0]
			key := timeline.EventKey{Org: org, Source: timeline.SourceCloudTrail, Tenant: first.Tenant, EventID: first.EventID}
			if _, err := d.ReplaceEvents(ctx, []store.EventBatch{{Key: key, SessionsOnly: true, Sessions: selected}}); err != nil {
				return err
			}
			result.Sessions += int64(len(selected))
			return nil
		}); err != nil {
			return err
		}
	}
	return nil
}

func sameMergedSession(a, b timeline.Session) bool {
	return a.Kind == b.Kind && a.AccessKeyID == b.AccessKeyID && a.Expires.Equal(b.Expires) &&
		a.RoleARN == b.RoleARN && a.SessionName == b.SessionName && a.SessionARN == b.SessionARN &&
		reflect.DeepEqual(a.Caller, b.Caller) && a.Provider == b.Provider && a.Subject == b.Subject
}

func pageRawRecords(ctx context.Context, src *DB, org string, rows []timeline.Row) ([]store.RawRecord, error) {
	// A page is bounded by EventRows. Each event is queried at most once;
	// repeated rows for that event share the same raw record.
	seen := map[string]bool{}
	var out []store.RawRecord
	for _, row := range rows {
		k := row.EventKey()
		id := k.Source + "\x00" + k.Tenant + "\x00" + k.EventID
		if seen[id] {
			continue
		}
		seen[id] = true
		raw, err := src.RawRecords(ctx, org, k.EventID)
		if err != nil {
			return nil, err
		}
		for _, r := range raw {
			if r.Key == k {
				out = append(out, r)
			}
		}
	}
	return out, nil
}

func (d *DB) walkDropped(ctx context.Context, org string, size int, fn func([]store.DroppedRecord) error) error {
	rows, err := d.db.QueryContext(ctx, `SELECT source, source_tenant, source_event_id, event_source, event_name, region, reason, occurred_at, normalizer_version
FROM sc_dropped_writes WHERE org_id = ? ORDER BY source, source_tenant, source_event_id`, org)
	if err != nil {
		return err
	}
	defer func() { _ = rows.Close() }()
	batch := make([]store.DroppedRecord, 0, size)
	flush := func() error {
		if len(batch) == 0 {
			return nil
		}
		if err := fn(batch); err != nil {
			return err
		}
		batch = make([]store.DroppedRecord, 0, size)
		return nil
	}
	for rows.Next() {
		var r store.DroppedRecord
		var at int64
		if err := rows.Scan(&r.Key.Source, &r.Key.Tenant, &r.Key.EventID, &r.EventSource, &r.EventName, &r.Region, &r.Reason, &at, &r.Version); err != nil {
			return err
		}
		r.Key.Org, r.OccurredAt = org, fromTS(at)
		batch = append(batch, r)
		if len(batch) == size {
			if err := flush(); err != nil {
				return err
			}
		}
	}
	if err := rows.Err(); err != nil {
		return err
	}
	return flush()
}
