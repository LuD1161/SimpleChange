package server

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"github.com/LuD1161/SimpleChange/internal/store"
)

// Source hands out the current store and a generation number that changes
// whenever the store does.
type Source interface {
	Current() (store.Store, uint64)
}

// Static is a Source over a store that does not change (tests, benchmarks).
type Static struct{ Store store.Store }

// Current implements Source.
func (s Static) Current() (store.Store, uint64) { return s.Store, 1 }

// FileSource serves the timeline snapshot file that `timeline ingest`
// writes. Ingest replaces the file atomically (write, sync, rename) at every
// checkpoint, so the server picks up a running backfill's progress by
// re-reading the file when its size or modification time changes. Reads never
// take the ingest lock and never block ingest.
type FileSource struct {
	path string
	cur  atomic.Pointer[fileSnap]
	mu   sync.Mutex // serializes reloads
}

type fileSnap struct {
	st      *store.Memory
	gen     uint64
	modTime time.Time
	size    int64
}

// NewFileSource loads path; a missing file is an empty store, so the page
// can be opened before the first ingest has written anything.
func NewFileSource(path string) (*FileSource, error) {
	f := &FileSource{path: path}
	f.cur.Store(&fileSnap{st: store.NewMemory()})
	if _, err := f.Reload(); err != nil {
		return nil, err
	}
	return f, nil
}

// Current implements Source.
func (f *FileSource) Current() (store.Store, uint64) {
	s := f.cur.Load()
	return s.st, s.gen
}

// Reload re-reads the file if it changed and reports whether it did.
func (f *FileSource) Reload() (bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	old := f.cur.Load()
	fi, err := os.Stat(f.path)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("state: %w", err)
	}
	if old.gen > 0 && fi.ModTime().Equal(old.modTime) && fi.Size() == old.size {
		return false, nil
	}
	file, err := os.Open(f.path)
	if err != nil {
		return false, fmt.Errorf("state: %w", err)
	}
	defer func() { _ = file.Close() }()
	m := store.NewMemory()
	if err := m.Load(file); err != nil {
		return false, fmt.Errorf("state %s: %w", f.path, err)
	}
	f.cur.Store(&fileSnap{st: m, gen: old.gen + 1, modTime: fi.ModTime(), size: fi.Size()})
	return true, nil
}

// Watch reloads the file every interval until ctx ends. A failed reload is
// logged and the last good snapshot stays in place.
func (f *FileSource) Watch(ctx context.Context, every time.Duration, log *slog.Logger) {
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if _, err := f.Reload(); err != nil {
				log.Warn("state not reloaded; serving the last good copy", "err", err)
			}
		}
	}
}
