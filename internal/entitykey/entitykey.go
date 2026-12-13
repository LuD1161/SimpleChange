// Package entitykey builds the canonical keys SimpleChange stores for the
// resources and people in a timeline: aws:<normalised ARN> and person:<uuid>.
// Two spellings of one resource must give one key, or its history splits in
// two. Every key is built here, never by string concatenation.
//
// Each constructor returns the key and an error. The error wraps ErrInvalid
// and means the input does not name a resource of that kind. A returned key
// always matches ^(aws|person):\S+$, and building a key from the same resource
// always gives the same string.
//
// The format follows the entity_key convention in the project design
// (docs/design-v1.md §2 in the hub repo), so other tools that read these keys
// can join on them.
package entitykey

import (
	"errors"
	"fmt"
	"strings"
	"sync/atomic"
)

// ErrInvalid is wrapped by every error this package returns.
var ErrInvalid = errors.New("entitykey: invalid")

// Telemetry: in-memory atomic counters only (a single uncontended-cheap add per
// call, no I/O). Read them with ReadStats.
var built, rejected atomic.Uint64

// Stats is a snapshot of the package counters since process start.
type Stats struct {
	Built    uint64 // keys returned
	Rejected uint64 // inputs refused with ErrInvalid
}

// ReadStats returns the current counters.
func ReadStats() Stats { return Stats{Built: built.Load(), Rejected: rejected.Load()} }

func invalid(format string, args ...any) error {
	rejected.Add(1)
	return fmt.Errorf("%w: %s", ErrInvalid, fmt.Sprintf(format, args...))
}

func ok(key string) (string, error) {
	built.Add(1)
	return key, nil
}

// Person returns person:<uuid>. id is the platform's person id, a UUID; the
// key uses the lowercase canonical form, since RFC 9562 says UUID text is
// case-insensitive on input and lowercase on output.
func Person(id string) (string, error) {
	if !isUUID(id) {
		return "", invalid("person id %q is not a UUID", id)
	}
	return ok("person:" + strings.ToLower(id))
}

func isUUID(s string) bool {
	if len(s) != 36 {
		return false
	}
	for i := 0; i < 36; i++ {
		c := s[i]
		switch {
		case i == 8 || i == 13 || i == 18 || i == 23:
			if c != '-' {
				return false
			}
		case c >= '0' && c <= '9', c >= 'a' && c <= 'f', c >= 'A' && c <= 'F':
		default:
			return false
		}
	}
	return true
}
