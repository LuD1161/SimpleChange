package cli

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"time"
)

// The state file is a whole snapshot that ingest reads, changes and writes
// back. Two ingests into one state at once would each write their own
// snapshot and the last one would drop the other's rows, so ingest holds an
// exclusive lock on "<state>.lock" from before it reads the state until the
// new snapshot is renamed into place. show and export only read, and a
// snapshot is only ever replaced by rename, so they need no lock.

// lockPoll is how often a waiting ingest retries the lock.
const lockPoll = 20 * time.Millisecond

// lockState takes the exclusive lock of the state at path, waiting until it
// is free or ctx is done. The returned function releases it.
func lockState(ctx context.Context, path string) (func(), error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return nil, err
	}
	name := path + ".lock"
	for {
		unlock, ok, err := tryLock(name)
		if err != nil {
			return nil, fmt.Errorf("locking %s: %w", name, err)
		}
		if ok {
			return unlock, nil
		}
		select {
		case <-ctx.Done():
			return nil, fmt.Errorf("locking %s: another ingest holds it: %w", name, ctx.Err())
		case <-time.After(lockPoll):
		}
	}
}
