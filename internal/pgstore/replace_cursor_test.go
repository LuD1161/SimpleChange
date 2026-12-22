package pgstore

import (
	"context"
	"testing"
	"time"

	"github.com/LuD1161/SimpleChange/internal/store"
	"github.com/LuD1161/SimpleChange/internal/store/storetest"
	"github.com/LuD1161/SimpleChange/internal/timeline"
)

// ReplaceEventsCursor writes a page's rows and the stream's cursor in one
// transaction: after it, both the rows and the cursor are there.
func TestReplaceEventsCursor(t *testing.T) {
	d, _ := migrated(t)
	ctx := context.Background()
	scope, _ := Scope(acct, "us-east-1", "management")

	r := storetest.Row(org, "e1", "arn:aws:s3:::example-bucket", 0)
	r.OccurredAt = time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC)
	batch := []store.EventBatch{{Key: r.EventKey(), Version: r.NormalizerVersion, Rows: []timeline.Row{r}}}
	cur := Cursor{OrgID: "o", Source: src, Scope: scope, Cursor: `{"oldest":"2026-05-01T12:00:00Z","done":false}`}

	res, err := d.ReplaceEventsCursor(ctx, batch, cur)
	if err != nil {
		t.Fatalf("ReplaceEventsCursor: %v", err)
	}
	if len(res) != 1 || res[0].Written != 1 {
		t.Fatalf("result = %+v, want one written row", res)
	}
	// The rows committed.
	rows, err := d.EntityRows(ctx, "o", "arn:aws:s3:::example-bucket")
	if err != nil || len(rows) != 1 {
		t.Fatalf("EntityRows = %d rows, %v; want 1", len(rows), err)
	}
	// The cursor committed in the same call.
	got, ok, err := d.GetCursor(ctx, "o", src, scope)
	if err != nil || !ok || got.Cursor != cur.Cursor {
		t.Fatalf("GetCursor = %+v ok=%v err=%v; want %q", got, ok, err, cur.Cursor)
	}

	// An empty batch still advances the cursor (a page that normalized to
	// nothing records its progress).
	done := Cursor{OrgID: "o", Source: src, Scope: scope, Cursor: `{"oldest":"2026-02-01T00:00:00Z","done":true}`}
	if _, err := d.ReplaceEventsCursor(ctx, nil, done); err != nil {
		t.Fatalf("empty-batch cursor: %v", err)
	}
	got, ok, err = d.GetCursor(ctx, "o", src, scope)
	if err != nil || !ok || got.Cursor != done.Cursor {
		t.Fatalf("GetCursor after empty batch = %+v ok=%v err=%v; want %q", got, ok, err, done.Cursor)
	}
}

// A cursor whose scope is malformed is rejected before anything is written, so
// the batch's rows do not land without a valid cursor.
func TestReplaceEventsCursorRejectsBadScope(t *testing.T) {
	d, _ := migrated(t)
	ctx := context.Background()

	r := storetest.Row(org, "e2", "arn:aws:s3:::example-other", 0)
	r.OccurredAt = time.Date(2026, 5, 2, 12, 0, 0, 0, time.UTC)
	batch := []store.EventBatch{{Key: r.EventKey(), Version: r.NormalizerVersion, Rows: []timeline.Row{r}}}
	bad := Cursor{OrgID: "o", Source: src, Scope: "not-a-valid-scope", Cursor: "{}"}

	if _, err := d.ReplaceEventsCursor(ctx, batch, bad); err == nil {
		t.Fatal("ReplaceEventsCursor accepted a malformed scope")
	}
	rows, err := d.EntityRows(ctx, "o", "arn:aws:s3:::example-other")
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 0 {
		t.Fatalf("rows written despite the rejected cursor: %d", len(rows))
	}
}
