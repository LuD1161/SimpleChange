//go:build !linux && !darwin

package telemetry

// PeakRSSBytes is 0 where getrusage is not available.
func PeakRSSBytes() uint64 { return 0 }
