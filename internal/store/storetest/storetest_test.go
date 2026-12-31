package storetest

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/LuD1161/SimpleChange/internal/sqlitestore"
	"github.com/LuD1161/SimpleChange/internal/store"
)

// The suite itself is checked against the in-memory store, the reference
// every other backend must match.
func TestMemory(t *testing.T) {
	Run(t, func(*testing.T) store.Store { return store.NewMemory() }, Options{})
}

// The random-graph comparison the SQL stores run, checked against a second
// in-memory store, so a fault in the comparison itself shows here.
func TestMemoryPruneSessionsMatchesMemory(t *testing.T) {
	PruneSessionsMatchesMemory(t, func(*testing.T) store.Store { return store.NewMemory() })
}

// db prune resets the in-memory store's growth gate too.
func TestMemoryPruneSessionsGateAfterDBPrune(t *testing.T) {
	m := store.NewMemory()
	PruneSessionsGateAfterDBPrune(t, m, func(start time.Time) error {
		_, err := m.Prune(context.Background(), start, true)
		return err
	})
}

// The interrupt checks need a store that reads and deletes in separate
// transactions; they run here against SQLite so a fault in the checks
// themselves shows in this package too (the SQL stores' own tests run
// them as well).
func TestSQLitePruneSessionsInterrupted(t *testing.T) {
	open := func(t *testing.T) *sqlitestore.DB {
		d, err := sqlitestore.Open(context.Background(), filepath.Join(t.TempDir(), "sc.db"), sqlitestore.Options{Create: true})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(d.Close)
		if _, err := d.Migrate(context.Background()); err != nil {
			t.Fatal(err)
		}
		return d
	}
	hook, batch := sqlitestore.PruneTestHooks()
	t.Run("between batches", func(t *testing.T) { PruneSessionsInterrupted(t, open(t), hook, batch) })
	t.Run("before deletes", func(t *testing.T) { PruneSessionsInterruptedBeforeDeletes(t, open(t), hook, batch) })
}

func sqliteStore(t *testing.T) *sqlitestore.DB {
	t.Helper()
	d, err := sqlitestore.Open(context.Background(), filepath.Join(t.TempDir(), "sc.db"), sqlitestore.Options{Create: true})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(d.Close)
	if _, err := d.Migrate(context.Background()); err != nil {
		t.Fatal(err)
	}
	return d
}

// The suites only the database stores implement run here against SQLite,
// so a fault in a suite itself shows in this package too (each SQL store's
// own tests run them as well).
func TestSQLiteDatabaseSuites(t *testing.T) {
	RunAnswers(t, func(t *testing.T) AnswerStore { return sqliteStore(t) })
	RunReopens(t, func(t *testing.T) ReopenStore { return sqliteStore(t) })
	RunManualActors(t, func(t *testing.T) ManualStore { return sqliteStore(t) })
	RunCursors(t, func(t *testing.T) CursorStore { return sqliteStore(t) })
	RunAccounts(t, func(t *testing.T) store.Accounts { return sqliteStore(t) })
	RunGeneration(t, func(t *testing.T) GenerationStore { return sqliteStore(t) })
}

func TestSQLiteAttributionFailsAfterClose(t *testing.T) {
	d := sqliteStore(t)
	d.Close()
	AttributionFailsAfterClose(t, d, "o")
}
