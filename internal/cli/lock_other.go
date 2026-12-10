//go:build !unix

package cli

import (
	"errors"
	"os"
)

// tryLock creates name exclusively. Unlike flock, a lock file left by a
// crashed ingest stays until it is removed by hand; the error from
// lockState names the file.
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

// syncDir is a no-op where directories cannot be synced.
func syncDir(string) error { return nil }
