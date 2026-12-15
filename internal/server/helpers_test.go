package server

import (
	"bytes"
	"log/slog"
	"sync"
)

// lockedBuffer is a log sink safe for a background goroutine to write while
// the test reads it.
type lockedBuffer struct {
	mu sync.Mutex
	b  *bytes.Buffer
}

func (l *lockedBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

var sinks sync.Map // *bytes.Buffer -> *lockedBuffer

func sinkOf(b *bytes.Buffer) *lockedBuffer {
	v, _ := sinks.LoadOrStore(b, &lockedBuffer{b: b})
	return v.(*lockedBuffer)
}

// slogText logs everything to b, through a lock shared with syncString.
func slogText(b *bytes.Buffer) *slog.Logger {
	return slog.New(slog.NewTextHandler(sinkOf(b), &slog.HandlerOptions{Level: slog.LevelDebug}))
}

func syncString(b *bytes.Buffer) string {
	l := sinkOf(b)
	l.mu.Lock()
	defer l.mu.Unlock()
	return b.String()
}
