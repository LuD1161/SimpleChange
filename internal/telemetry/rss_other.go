//go:build !unix

package telemetry

// PeakRSS returns 0: this platform's peak resident set size is not read.
func PeakRSS() uint64 { return 0 }
