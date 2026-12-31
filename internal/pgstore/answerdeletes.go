package pgstore

import (
	"context"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/LuD1161/SimpleChange/internal/store"
)

// hasAnswersTx reports whether org has stored attribution answers (a meta
// row): only then can a delete leave an answer computed from an input that
// is gone.
func hasAnswersTx(ctx context.Context, tx pgx.Tx, org string) (bool, error) {
	var ok bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM sc_attr_meta WHERE org_id = $1)`, org).Scan(&ok); err != nil {
		return false, err
	}
	return ok, nil
}

// linkRecordedTx reports whether any stored answer of org recorded l: the
// unique (org, kind, value) index, then the (org, link, answer) index.
func linkRecordedTx(ctx context.Context, tx pgx.Tx, org string, l store.Link) (bool, error) {
	var ok bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS (
  SELECT 1 FROM sc_attr_links l JOIN sc_attr_link_values v ON v.org_id = l.org_id AND v.id = l.link
  WHERE v.org_id = $1 AND v.kind = $2 AND v.value = $3)`, org, string(l.Kind), l.Value).Scan(&ok); err != nil {
		return false, err
	}
	return ok, nil
}

func sortedStoreLinks(set map[store.Link]struct{}) []store.Link {
	out := slices.Collect(maps.Keys(set))
	slices.SortFunc(out, func(a, b store.Link) int {
		if a.Kind != b.Kind {
			if a.Kind < b.Kind {
				return -1
			}
			return 1
		}
		return strings.Compare(a.Value, b.Value)
	})
	return out
}

// cleanupReopensTx is session cleanup's check (ADR-0022 section 4).
// Inside the delete transaction, before the deletes, it reads the sessions
// matched by where (the delete's own predicate, under the org lock), maps
// each to the links an answer would have recorded for it (its access key,
// which is also the key an Identity Center sign-in is stored under, and
// its session ARN) and returns the links a stored answer recorded. The
// cleanup rules keep every session a stored change can read, so it is
// expected to return none.
func cleanupReopensTx(ctx context.Context, tx pgx.Tx, org, where string, args ...any) ([]store.Link, error) {
	ok, err := hasAnswersTx(ctx, tx, org)
	if err != nil || !ok {
		return nil, err
	}
	rows, err := tx.Query(ctx, `SELECT s.access_key_id,
CASE WHEN s.arn_prefix = 0 THEN s.arn_tail ELSE
  (SELECT d.value FROM sc_session_strings d WHERE d.org_id = s.org_id AND d.id = s.arn_prefix) || s.arn_tail END
FROM sc_sessions s WHERE `+where, args...)
	if err != nil {
		return nil, err
	}
	set := map[store.Link]struct{}{}
	for rows.Next() {
		var key, arn string
		if err := rows.Scan(&key, &arn); err != nil {
			rows.Close()
			return nil, err
		}
		if key != "" {
			set[store.Link{Kind: store.LinkAccessKey, Value: key}] = struct{}{}
		}
		if arn != "" {
			set[store.Link{Kind: store.LinkSessionARN, Value: arn}] = struct{}{}
		}
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return nil, err
	}
	rows.Close()
	var hits []store.Link
	for _, l := range sortedStoreLinks(set) {
		ok, err := linkRecordedTx(ctx, tx, org, l)
		if err != nil {
			return nil, err
		}
		if ok {
			hits = append(hits, l)
		}
	}
	return hits, nil
}

// retentionAnswersTx is retention's part of the stored answers (ADR-0022
// section 1, step 2), inside Prune's transaction for one org, before the
// rows are deleted: the owner tags of the IAM users whose rows go can
// move, so their links are returned as deletion records; answers (and
// their links) whose event occurred before startNs go; deletion records
// the org's mark has passed are removed. The caller writes the returned
// links and counts the answers deleted.
func retentionAnswersTx(ctx context.Context, tx pgx.Tx, org string, start time.Time, startNs int64) (users []store.Link, deleted int64, err error) {
	rows, err := tx.Query(ctx, `SELECT DISTINCT subject FROM sc_timeline_rows
WHERE org_id = $1 AND occurred_at < $2 AND subject LIKE '%:user/%' ORDER BY subject`, org, start)
	if err != nil {
		return nil, 0, err
	}
	for rows.Next() {
		var s string
		if err := rows.Scan(&s); err != nil {
			rows.Close()
			return nil, 0, err
		}
		users = append(users, store.Link{Kind: store.LinkIAMUser, Value: s})
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return nil, 0, err
	}
	rows.Close()
	if _, err := tx.Exec(ctx, `DELETE FROM sc_attr_links WHERE org_id = $1 AND answer IN
(SELECT id FROM sc_attr_answers WHERE org_id = $1 AND occurred_at < $2)`, org, startNs); err != nil {
		return nil, 0, err
	}
	tag, err := tx.Exec(ctx, `DELETE FROM sc_attr_answers WHERE org_id = $1 AND occurred_at < $2`, org, startNs)
	if err != nil {
		return nil, 0, err
	}
	if _, err := tx.Exec(ctx, `DELETE FROM sc_attr_reopens WHERE org_id = $1 AND ingest_seq <= (SELECT mark FROM sc_attr_meta WHERE org_id = $1)`, org); err != nil {
		return nil, 0, err
	}
	return users, tag.RowsAffected(), nil
}
