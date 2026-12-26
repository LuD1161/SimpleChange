package awsingest

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/LuD1161/SimpleChange/internal/source"
)

// LookupPosition is the position saved per LookupEvents stream (ADR-0008):
// Oldest is the earliest eventTime committed for the stream, where a rerun
// walks back from; Done marks the stream read to the window start, so a
// rerun skips it. Its JSON is the cursor text the store keeps.
type LookupPosition struct {
	Oldest time.Time `json:"oldest"`
	Done   bool      `json:"done"`
}

// lookupWriter is the StoreWriter of a Backfiller read as a source.Source:
// it keeps positions as their JSON in c.
type lookupWriter struct{ c source.Consumer }

func (w lookupWriter) Resume(ctx context.Context, scope string) (time.Time, bool, error) {
	text, err := w.c.Resume(ctx, scope)
	if err != nil || text == "" {
		return time.Time{}, false, err
	}
	var p LookupPosition
	if err := json.Unmarshal([]byte(text), &p); err != nil {
		return time.Time{}, false, fmt.Errorf("backfill: cursor %s: %w", scope, err)
	}
	return p.Oldest, p.Done, nil
}

func (w lookupWriter) Page(ctx context.Context, scope string, raw [][]byte, oldest time.Time, done bool) error {
	val, err := json.Marshal(LookupPosition{Oldest: oldest.UTC(), Done: done})
	if err != nil {
		return err
	}
	return w.c.Batch(ctx, source.Batch{Scope: scope, Ref: "lookupevents:" + scope, Records: raw, Position: string(val)})
}

// trailWriter is the ObjectWriter of a TrailReader read as a
// source.Source: it keeps positions as their JSON in c.
type trailWriter struct{ c source.Consumer }

func (w trailWriter) ResumeKey(ctx context.Context, scope string) (TrailPosition, error) {
	var pos TrailPosition
	text, err := w.c.Resume(ctx, scope)
	if err != nil || text == "" {
		return pos, err
	}
	if err := json.Unmarshal([]byte(text), &pos); err != nil {
		return pos, fmt.Errorf("backfill: cursor %s: %w", scope, err)
	}
	return pos, nil
}

func (w trailWriter) Object(ctx context.Context, scope, src string, raw [][]byte, pos TrailPosition) error {
	val, err := json.Marshal(pos)
	if err != nil {
		return err
	}
	return w.c.Batch(ctx, source.Batch{Scope: scope, Ref: src, Records: raw, Position: string(val)})
}

var (
	_ source.Source = (*Backfiller)(nil)
	_ source.Source = (*TrailReader)(nil)
)
