package storetest

import (
	"testing"

	"github.com/LuD1161/SimpleChange/internal/store"
)

// The suite itself is checked against the in-memory store, the reference
// every other backend must match.
func TestMemory(t *testing.T) {
	Run(t, func(*testing.T) store.Store { return store.NewMemory() }, Options{})
}
