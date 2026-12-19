package harness

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"

	"github.com/LuD1161/SimpleChange/internal/pgstore"
	"github.com/LuD1161/SimpleChange/internal/store"
)

// harnessRun is where one harness ingest keeps its timeline. Without a
// database URL it is the JSONL snapshot at state, under org "local", as
// before. With SIMPLE_CHANGE_DATABASE_URL set (a migrated database, the
// runtime role is enough) it is the Postgres store, under an org of its
// own: the forward and reversed ingests, and earlier harness runs on the
// same database, never share rows, so the order check still compares two
// independent timelines. Scores are then measured on Postgres.
type harnessRun struct {
	state, org string
	dbURL      string
}

// backendName is the store the harness scores, for the score line.
func backendName() string {
	if os.Getenv(pgstore.URLEnv) != "" {
		return "postgres"
	}
	return "jsonl"
}

func newRun(dir, name string) harnessRun {
	r := harnessRun{state: filepath.Join(dir, name+".jsonl"), org: "local", dbURL: os.Getenv(pgstore.URLEnv)}
	if r.dbURL != "" {
		b := make([]byte, 6)
		_, _ = rand.Read(b)
		r.org = "harness-" + hex.EncodeToString(b) + "-" + name
	}
	return r
}

// args are the flags that point a command at this run's timeline.
func (r harnessRun) args() []string { return []string{"--state", r.state, "--org", r.org} }

// open returns the run's store for in-process reads.
func (r harnessRun) open(t *testing.T) store.Store {
	t.Helper()
	if r.dbURL != "" {
		d, err := pgstore.Open(context.Background(), r.dbURL, pgstore.Options{MaxConns: 4})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(d.Close)
		return d
	}
	m := store.NewMemory()
	f, err := os.Open(r.state)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	if err := m.Load(f); err != nil {
		t.Fatal(err)
	}
	return m
}
