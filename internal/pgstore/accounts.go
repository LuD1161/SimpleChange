package pgstore

import (
	"context"
	"slices"
	"time"

	"github.com/LuD1161/SimpleChange/internal/store"
	"github.com/jackc/pgx/v5"
)

// Account is one connected AWS account of an organisation (store.Account).
type Account = store.Account

// Scope names one readable stream of an account (store.Scope).
func Scope(account, region, eventClass string) (string, error) {
	return store.Scope(account, region, eventClass)
}

// UpsertAccount stores an account, or updates the role, external ID and
// regions of one the organisation already connected. It reports whether
// the account is new. A zero ConnectedAt is the time of the call.
func (d *DB) UpsertAccount(ctx context.Context, a Account) (inserted bool, err error) {
	if err := a.Validate(); err != nil {
		return false, err
	}
	regions := slices.Clone(a.Regions)
	slices.Sort(regions)
	regions = slices.Compact(regions)
	if regions == nil {
		regions = []string{}
	}
	at := a.ConnectedAt
	if at.IsZero() {
		at = time.Now()
	}
	// xmax is 0 only on a row this statement inserted.
	err = d.pool.QueryRow(ctx, `
INSERT INTO sc_aws_accounts (org_id, account_id, role_arn, external_id, regions, connected_at)
VALUES ($1, $2, $3, $4, $5, $6)
ON CONFLICT (org_id, account_id) DO UPDATE
   SET role_arn = EXCLUDED.role_arn, external_id = EXCLUDED.external_id, regions = EXCLUDED.regions
RETURNING xmax = 0`, a.OrgID, a.AccountID, a.RoleARN, a.ExternalID, regions, at.UTC()).Scan(&inserted)
	if err != nil {
		return false, d.wrap("upsert account "+a.AccountID, err)
	}
	if d.tel != nil {
		d.tel.AccountUpserts.Add(1)
	}
	return inserted, nil
}

// Accounts lists an organisation's connected accounts by account id.
func (d *DB) Accounts(ctx context.Context, org string) ([]Account, error) {
	rows, err := d.pool.Query(ctx, `
SELECT org_id, account_id, role_arn, external_id, regions, connected_at
  FROM sc_aws_accounts WHERE org_id = $1 ORDER BY account_id`, org)
	if err != nil {
		return nil, d.wrap("list accounts", err)
	}
	out, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (Account, error) {
		var a Account
		err := r.Scan(&a.OrgID, &a.AccountID, &a.RoleARN, &a.ExternalID, &a.Regions, &a.ConnectedAt)
		return a, err
	})
	if err != nil {
		return nil, d.wrap("list accounts", err)
	}
	return out, nil
}
