package sqlitestore

import (
	"testing"

	"github.com/LuD1161/SimpleChange/internal/store/storetest"
)

// The deletion record and manual actor suites (ADR-0022), which Postgres
// runs too.
func TestSharedReopens(t *testing.T) {
	storetest.RunReopens(t, func(t *testing.T) storetest.ReopenStore { return migrated(t, nil) })
}

func TestSharedManualActors(t *testing.T) {
	storetest.RunManualActors(t, func(t *testing.T) storetest.ManualStore { return migrated(t, nil) })
}

// Manual actor rows are an audit trail: the table refuses a delete and any
// update other than one revoke.
func TestManualActorRowsAppendOnly(t *testing.T) {
	d := migrated(t, nil)
	if _, err := d.db.ExecContext(ctx, `INSERT INTO sc_attr_manual (org_id, principal, principal_kind, actor_kind, actor_id, reason, set_by, set_at)
VALUES ('o', '222222222222', 'account', 'service', 'backup', '', 'admin@example.com', 1)`); err != nil {
		t.Fatal(err)
	}
	if _, err := d.db.ExecContext(ctx, `DELETE FROM sc_attr_manual`); err == nil {
		t.Error("delete allowed")
	}
	if _, err := d.db.ExecContext(ctx, `UPDATE sc_attr_manual SET actor_id = 'other'`); err == nil {
		t.Error("content update allowed")
	}
	if _, err := d.db.ExecContext(ctx, `UPDATE sc_attr_manual SET revoked_by = 'admin@example.com', revoked_at = 2`); err != nil {
		t.Errorf("revoke refused: %v", err)
	}
	if _, err := d.db.ExecContext(ctx, `UPDATE sc_attr_manual SET revoked_by = 'x@example.com', revoked_at = 3`); err == nil {
		t.Error("second revoke allowed")
	}
}
