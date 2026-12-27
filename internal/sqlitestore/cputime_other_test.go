//go:build !unix

package sqlitestore

import "time"

// testCPUTime is unavailable here; the scaling test skips.
func testCPUTime() time.Duration { return 0 }
