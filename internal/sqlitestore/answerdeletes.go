package sqlitestore

import (
	"context"
	"maps"
	"slices"

	"github.com/LuD1161/SimpleChange/internal/store"
)

// hasAnswers reports whether org has stored attribution answers (a meta
// row): only then can a delete leave an answer computed from an input that
// is gone.
func hasAnswers(ctx context.Context, q rowQuerier, org string) (bool, error) {
	var n int
	if err := q.QueryRowContext(ctx, `SELECT count(*) FROM sc_attr_meta WHERE org_id = ?`, org).Scan(&n); err != nil {
		return false, err
	}
	return n > 0, nil
}

// linkRecorded reports whether any stored answer of org recorded l, off
// the unique (org_id, kind, value) index and the (org_id, link, answer)
// index: two lookups, no scan.
func linkRecorded(st *stmts, org string, l store.Link) (bool, error) {
	q, err := st.get(`SELECT EXISTS (SELECT 1 FROM sc_attr_links WHERE org_id = ?1 AND link =
(SELECT id FROM sc_attr_link_values WHERE org_id = ?1 AND kind = ?2 AND value = ?3))`)
	if err != nil {
		return false, err
	}
	var ok bool
	if err := q.QueryRowContext(st.ctx, org, string(l.Kind), l.Value).Scan(&ok); err != nil {
		return false, err
	}
	return ok, nil
}

// cleanupReopens is session cleanup's check (ADR-0022 section 4). Inside
// the delete transaction, before the deletes, it reads the sessions about
// to go (rowids ids, a JSON array), maps each to the links an answer would
// have recorded for it (its access key, which is also the key an Identity
// Center sign-in is stored under, and its session ARN) and writes a
// deletion record for every link a stored answer recorded, under the
// transaction's ingest sequence number. The cleanup rules keep every
// session a stored change can read, so it is expected to write none; it
// returns how many it wrote for the telemetry.
func cleanupReopens(st *stmts, org, ids string) (int, error) {
	ok, err := hasAnswers(st.ctx, st.tx, org)
	if err != nil || !ok {
		return 0, err
	}
	rows, err := st.tx.QueryContext(st.ctx, sessionSelect+`WHERE sid IN (SELECT value FROM json_each(?))`, ids)
	if err != nil {
		return 0, err
	}
	ss, err := scanSessions(rows)
	if err != nil {
		return 0, err
	}
	set := map[store.Link]struct{}{}
	for i := range ss {
		if ss[i].AccessKeyID != "" {
			set[store.Link{Kind: store.LinkAccessKey, Value: ss[i].AccessKeyID}] = struct{}{}
		}
		if ss[i].SessionARN != "" {
			set[store.Link{Kind: store.LinkSessionARN, Value: ss[i].SessionARN}] = struct{}{}
		}
	}
	var hits []store.Link
	for _, l := range sortedLinks(set) {
		ok, err := linkRecorded(st, org, l)
		if err != nil {
			return 0, err
		}
		if ok {
			hits = append(hits, l)
		}
	}
	if err := putReopensTx(st, org, hits); err != nil {
		return 0, err
	}
	return len(hits), nil
}

// retentionAnswers is retention's part of the stored answers, inside
// Prune's transaction, for one org, before its rows are deleted: the
// answers (and their links) of the events whose rows go are deleted with
// them (ADR-0022 section 1, step 2); the owner tags of the IAM users whose
// rows go can move, so their links are written as deletion records; and
// the deletion records the org's mark has passed are removed. Returns the
// answers deleted.
func retentionAnswers(st *stmts, org string, startN int64) (int64, error) {
	ok, err := hasAnswers(st.ctx, st.tx, org)
	if err != nil {
		return 0, err
	}
	if !ok {
		return 0, nil
	}
	users, err := st.tx.QueryContext(st.ctx, `SELECT DISTINCT subject FROM sc_timeline_rows WHERE org_id = ? AND occurred_at < ? AND subject LIKE '%:user/%'`, org, startN)
	if err != nil {
		return 0, err
	}
	var links []store.Link
	for users.Next() {
		var s string
		if err := users.Scan(&s); err != nil {
			_ = users.Close()
			return 0, err
		}
		links = append(links, store.Link{Kind: store.LinkIAMUser, Value: s})
	}
	if err := users.Err(); err != nil {
		_ = users.Close()
		return 0, err
	}
	_ = users.Close()
	if err := putReopensTx(st, org, links); err != nil {
		return 0, err
	}
	if _, err := st.exec(`DELETE FROM sc_attr_links WHERE org_id = ? AND answer IN
(SELECT id FROM sc_attr_answers WHERE org_id = ? AND occurred_at < ?)`, org, org, startN); err != nil {
		return 0, err
	}
	n, err := st.exec(`DELETE FROM sc_attr_answers WHERE org_id = ? AND occurred_at < ?`, org, startN)
	if err != nil {
		return 0, err
	}
	if _, err := st.exec(`DELETE FROM sc_attr_reopens WHERE org_id = ? AND ingest_seq <= (SELECT mark FROM sc_attr_meta WHERE org_id = ?)`, org, org); err != nil {
		return 0, err
	}
	return n, nil
}

func sortedLinks(set map[store.Link]struct{}) []store.Link {
	out := slices.Collect(maps.Keys(set))
	slices.SortFunc(out, func(a, b store.Link) int {
		if a.Kind != b.Kind {
			if a.Kind < b.Kind {
				return -1
			}
			return 1
		}
		if a.Value < b.Value {
			return -1
		}
		if a.Value > b.Value {
			return 1
		}
		return 0
	})
	return out
}
