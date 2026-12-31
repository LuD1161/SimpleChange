package sqlitestore

import (
	"context"
	"database/sql"
	"sync"
)

// lazyStmt is a statement prepared once, on first use, for a query run once
// per attributed call. Passing fixed SQL to QueryContext makes the driver
// parse and plan it again on every call, which costs more than the indexed
// read itself. database/sql re-prepares the statement on each pooled
// connection as needed, and SQLite re-prepares it after a schema change. A
// failed prepare is not kept, so a lookup made before migrations ran does
// not fail for the life of the store.
type lazyStmt struct {
	query string

	mu sync.Mutex
	st *sql.Stmt
}

func (l *lazyStmt) get(db *sql.DB) (*sql.Stmt, error) {
	l.mu.Lock()
	st := l.st
	l.mu.Unlock()
	if st != nil {
		return st, nil
	}
	// Prepared outside the lock: preparing takes a pool connection, and
	// the lock must never wait on the pool. Background: the statement
	// outlives the call that prepares it.
	st, err := db.PrepareContext(context.Background(), l.query)
	if err != nil {
		return nil, err
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.st != nil {
		// Another call prepared it first; keep that one.
		_ = st.Close()
		return l.st, nil
	}
	l.st = st
	return st, nil
}

func (l *lazyStmt) close() {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.st != nil {
		_ = l.st.Close()
		l.st = nil
	}
}
