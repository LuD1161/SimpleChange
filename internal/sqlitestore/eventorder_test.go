package sqlitestore

import (
	"strings"
	"testing"
)

// EventRows reads the timeline in pages in event order. Without an index
// carrying the whole order, SQLite sorts every page query in a temp b-tree
// and reads the whole remaining table before LIMIT can return a page.
func TestTimelineRowsEventOrderIndex(t *testing.T) {
	d := migrated(t, nil)
	queries := map[string]struct {
		sql  string
		args []any
	}{
		"first page": {
			`SELECT ` + rowColumns + ` FROM sc_timeline_rows WHERE org_id = ?
ORDER BY ` + eventOrder + ` LIMIT ?`, []any{"o", 5000},
		},
		"after a row": {
			`SELECT ` + rowColumns + ` FROM sc_timeline_rows WHERE org_id = ? AND occurred_at >= ?
AND (` + eventOrder + `) > (?, ?, ?, ?, ?)
ORDER BY ` + eventOrder + ` LIMIT ?`, []any{"o", int64(1), int64(1), "e", "t", "s", "sub", 5000},
		},
	}
	for name, q := range queries {
		rows, err := d.db.QueryContext(ctx, `EXPLAIN QUERY PLAN `+q.sql, q.args...)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		var plan []string
		for rows.Next() {
			var id, parent, notused int
			var detail string
			if err := rows.Scan(&id, &parent, &notused, &detail); err != nil {
				_ = rows.Close()
				t.Fatal(err)
			}
			plan = append(plan, detail)
		}
		_ = rows.Close()
		joined := strings.Join(plan, "; ")
		if !strings.Contains(joined, "USING INDEX sc_timeline_rows_time") {
			t.Errorf("%s does not use sc_timeline_rows_time: %s", name, joined)
		}
		if strings.Contains(joined, "TEMP B-TREE") {
			t.Errorf("%s sorts in a temp b-tree: %s", name, joined)
		}
	}
}
