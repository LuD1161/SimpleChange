package pgstore

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"net/url"
	"os"
	"strings"
	"sync"
	"testing"

	"github.com/jackc/pgx/v5"
)

// TestDatabaseURLEnv names a Postgres server the integration tests may use.
// The role in it must be able to CREATE DATABASE and CREATE ROLE: each run
// creates its own migrate and runtime roles and a database per test, and
// drops them at the end. Point it at a throwaway server only. Without it
// the tests that need a database are skipped.
const TestDatabaseURLEnv = "SIMPLE_CHANGE_TEST_DATABASE_URL"

// cluster is the per-run test setup: the admin URL and two roles.
type cluster struct {
	admin            *url.URL
	migrate, runtime string // role names
	migratePW        string
	runtimePW        string

	mu  sync.Mutex
	dbs []string
}

var testCluster *cluster

func TestMain(m *testing.M) {
	code, err := run(m)
	if err != nil {
		fmt.Fprintln(os.Stderr, "pgstore tests:", err)
		code = 1
	}
	os.Exit(code)
}

func run(m *testing.M) (int, error) {
	raw := os.Getenv(TestDatabaseURLEnv)
	if raw == "" {
		return m.Run(), nil
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme == "" {
		return 0, fmt.Errorf("%s must be a postgres:// URL", TestDatabaseURLEnv)
	}
	suffix := randHex(4)
	c := &cluster{admin: u, migrate: "sc_test_migrate_" + suffix, runtime: "sc_test_runtime_" + suffix, migratePW: randHex(12), runtimePW: randHex(12)}
	ctx := context.Background()
	if err := c.adminExec(ctx,
		fmt.Sprintf("CREATE ROLE %s LOGIN PASSWORD '%s'", c.migrate, c.migratePW),
		fmt.Sprintf("CREATE ROLE %s LOGIN PASSWORD '%s'", c.runtime, c.runtimePW),
	); err != nil {
		return 0, err
	}
	testCluster = c
	code := m.Run()
	c.mu.Lock()
	var drops []string
	for _, db := range c.dbs {
		drops = append(drops, "DROP DATABASE IF EXISTS "+db+" WITH (FORCE)")
	}
	c.mu.Unlock()
	drops = append(drops, "DROP ROLE IF EXISTS "+c.migrate, "DROP ROLE IF EXISTS "+c.runtime)
	return code, c.adminExec(ctx, drops...)
}

func randHex(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func (c *cluster) adminExec(ctx context.Context, stmts ...string) error {
	conn, err := pgx.Connect(ctx, c.admin.String())
	if err != nil {
		return redactErr(err, c.admin.String())
	}
	defer func() { _ = conn.Close(ctx) }()
	for _, s := range stmts {
		if _, err := conn.Exec(ctx, s); err != nil {
			return fmt.Errorf("%s: %w", strings.SplitN(s, " PASSWORD", 2)[0], err)
		}
	}
	return nil
}

func (c *cluster) urlFor(db, role, pw string) string {
	u := *c.admin
	u.User = url.UserPassword(role, pw)
	u.Path = "/" + db
	return u.String()
}

// testDB is one fresh database owned by the run's migrate role.
type testDB struct {
	name       string
	migrateURL string
	runtimeURL string
}

// freshDB creates an empty database for one test, or skips the test when
// no test server is configured.
func freshDB(t testing.TB) testDB {
	t.Helper()
	c := testCluster
	if c == nil {
		t.Skip("set " + TestDatabaseURLEnv + " to run the Postgres integration tests")
	}
	name := "sc_test_" + randHex(6)
	c.mu.Lock()
	c.dbs = append(c.dbs, name)
	c.mu.Unlock()
	// Postgres 15 no longer lets every role create in schema public; the
	// owner of the database (the migrate role) still can.
	if err := c.adminExec(context.Background(), "CREATE DATABASE "+name+" OWNER "+c.migrate,
		"GRANT CONNECT ON DATABASE "+name+" TO "+c.runtime); err != nil {
		t.Fatal(err)
	}
	return testDB{name: name, migrateURL: c.urlFor(name, c.migrate, c.migratePW), runtimeURL: c.urlFor(name, c.runtime, c.runtimePW)}
}

// open connects to url and closes the store when the test ends.
func open(t testing.TB, rawURL string, tel *Telemetry) *DB {
	t.Helper()
	d, err := Open(context.Background(), rawURL, Options{MaxConns: 4, Tel: tel})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(d.Close)
	return d
}

// migrated returns a fresh, migrated database opened as the runtime role.
func migrated(t *testing.T) (*DB, testDB) {
	t.Helper()
	db := freshDB(t)
	m := open(t, db.migrateURL, nil)
	if _, err := m.Migrate(context.Background(), testCluster.runtime); err != nil {
		t.Fatal(err)
	}
	return open(t, db.runtimeURL, &Telemetry{}), db
}

// benchDB is a migrated database opened as the runtime role, for benchmarks.
func benchDB(b *testing.B, tel *Telemetry) *DB {
	b.Helper()
	db := freshDB(b)
	if _, err := open(b, db.migrateURL, nil).Migrate(context.Background(), testCluster.runtime); err != nil {
		b.Fatal(err)
	}
	return open(b, db.runtimeURL, tel)
}
