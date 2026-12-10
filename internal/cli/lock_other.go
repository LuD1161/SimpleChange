//go:build !unix

package cli

import (
	"errors"
	"os"
)

// staleHint says what a lock timeout means here: the lock file is not
// removed when its holder dies, so it may be left by a crashed ingest.
const staleHint = "another ingest may be running; if none is, a crashed one left the lock file behind: remove it"

// tryLock creates name exclusively. Unlike flock, a lock file left by a
// crashed ingest stays until it is removed by hand; lockState gives up after
// lockWait with an error that names the file.
func tryLock(name string) (func(), bool, error) {
	f, err := os.OpenFile(name, os.O_RDWR|os.O_CREATE|os.O_EXCL, 0o644)
	if errors.Is(err, os.ErrExist) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	_ = f.Close()
	return func() { _ = os.Remove(name) }, true, nil
}

// syncDir is a no-op where directories cannot be synced. A variable so
// tests can make it fail.
var syncDir = func(string) error { return nil }
