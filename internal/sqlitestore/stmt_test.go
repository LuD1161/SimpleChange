package sqlitestore

import (
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/LuD1161/SimpleChange/internal/timeline"
)

// The session lookups are prepared on first use. A lookup before the
// tables exist fails, and that failure is not kept: once migrations ran,
// the same store answers. Concurrent lookups share the prepared statements,
// and Close releases them.
func TestSessionLookupStatements(t *testing.T) {
	d, err := Open(ctx, filepath.Join(t.TempDir(), "sc.db"), Options{Create: true})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(d.Close)
	if _, err := d.SessionsByKey(ctx, "o", "ASIAEXAMPLE000000001", time.Time{}, time.Now()); err == nil {
		t.Fatal("lookup before migrations: want an error")
	}
	if _, err := d.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	at := time.Date(2026, 11, 3, 9, 0, 0, 0, time.UTC)
	arn := "arn:aws:sts::111111111111:assumed-role/deploy/alice@example.com"
	s := timeline.Session{Tenant: "111111111111", EventID: "e-1", Kind: timeline.SessionAssumeRole,
		AccessKeyID: "ASIAEXAMPLE000000001", IssuedAt: at, Expires: at.Add(time.Hour),
		RoleARN: "arn:aws:iam::111111111111:role/deploy", SessionName: "alice@example.com", SessionARN: arn,
		Caller: timeline.Actor{Type: "IAMUser", SourceIdentity: "arn:aws:iam::111111111111:user/alice"}}
	if err := d.PutSession(ctx, "o", s); err != nil {
		t.Fatal(err)
	}

	var wg sync.WaitGroup
	errs := make(chan error, 16)
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 20 {
				k, err := d.SessionsByKey(ctx, "o", s.AccessKeyID, time.Time{}, at.Add(time.Minute))
				if err == nil && len(k) != 1 {
					t.Errorf("by key: %d sessions, want 1", len(k))
				}
				if err != nil {
					errs <- err
					return
				}
				a, err := d.SessionsByARN(ctx, "o", arn, time.Time{}, at.Add(time.Minute))
				if err == nil && len(a) != 1 {
					t.Errorf("by arn: %d sessions, want 1", len(a))
				}
				if err != nil {
					errs <- err
					return
				}
			}
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}
	d.Close()
	d.Close()
	if d.byKey.st != nil || d.byARN.st != nil {
		t.Fatal("Close left a prepared statement open")
	}
}
