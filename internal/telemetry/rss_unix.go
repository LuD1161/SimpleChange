//go:build linux || darwin

package telemetry

import (
	"runtime"
	"syscall"
)

// PeakRSSBytes is the process's peak resident memory so far, read once,
// when the summary is written.
func PeakRSSBytes() uint64 {
	var ru syscall.Rusage
	if err := syscall.Getrusage(syscall.RUSAGE_SELF, &ru); err != nil || ru.Maxrss <= 0 {
		return 0
	}
	// Linux reports kilobytes, macOS bytes.
	if runtime.GOOS == "darwin" {
		return uint64(ru.Maxrss)
	}
	return uint64(ru.Maxrss) * 1024
}
