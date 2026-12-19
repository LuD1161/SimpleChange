package store

import (
	"context"
	"time"

	"github.com/LuD1161/SimpleChange/internal/telemetry"
	"github.com/LuD1161/SimpleChange/internal/timeline"
)

// Instrumented times the entity reads of any backend into tel, so both
// backends report store.entity_reads the same way. Everything else passes
// through. A nil tel returns s itself.
func Instrumented(s Store, tel *telemetry.Store) Store {
	if tel == nil {
		return s
	}
	return instrumented{Store: s, tel: tel}
}

type instrumented struct {
	Store
	tel *telemetry.Store
}

func (i instrumented) EntityRows(ctx context.Context, org, subject string) ([]timeline.Row, error) {
	start := time.Now()
	rows, err := i.Store.EntityRows(ctx, org, subject)
	i.tel.EntityRead(time.Since(start))
	return rows, err
}
