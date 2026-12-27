//go:build unix

package sqlitestore

import (
	"syscall"
	"time"
)

// testCPUTime returns the CPU time (user plus system) this process has
// used. Unlike wall time on a busy machine, it does not grow with what
// other processes are doing.
func testCPUTime() time.Duration {
	var ru syscall.Rusage
	if err := syscall.Getrusage(syscall.RUSAGE_SELF, &ru); err != nil {
		return 0
	}
	return time.Duration(ru.Utime.Sec)*time.Second + time.Duration(ru.Utime.Usec)*time.Microsecond +
		time.Duration(ru.Stime.Sec)*time.Second + time.Duration(ru.Stime.Usec)*time.Microsecond
}
