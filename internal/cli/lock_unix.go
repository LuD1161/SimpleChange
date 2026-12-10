//go:build unix

package cli

import (
	"errors"
	"os"
	"syscall"
)

// tryLock takes a non-blocking flock on name. The kernel releases it if the
// process dies, so a crashed ingest never leaves the state locked. The lock
// file itself is left in place; only the flock on it matters.
func tryLock(name string) (func(), bool, error) {
	f, err := os.OpenFile(name, os.O_RDWR|os.O_CREATE, 0o644)
	if err != nil {
		return nil, false, err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		_ = f.Close()
		if errors.Is(err, syscall.EWOULDBLOCK) {
			return nil, false, nil
		}
		return nil, false, err
	}
	return func() {
		_ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
		_ = f.Close()
	}, true, nil
}

// staleHint says what a lock timeout means here: flock is released when
// its holder exits, so the lock is held by a running process.
const staleHint = "another ingest into this state is still running"

// syncDir makes a rename in dir durable. A variable so tests can make it fail.
var syncDir = syncDirOS

func syncDirOS(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer func() { _ = d.Close() }()
	return d.Sync()
}
