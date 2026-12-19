package pgstore

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

// Account is one connected AWS account of an organisation.
type Account struct {
	OrgID     string
	AccountID string // 12 digits
	// RoleARN is the read-only role SimpleChange assumes in the account.
	RoleARN string
	// ExternalID is the value the role's trust policy requires.
	ExternalID string
	// Regions are the regions to read, sorted and without duplicates once
	// stored.
	Regions []string
	// ConnectedAt is when the account was first connected; an update
	// keeps the first value.
	ConnectedAt time.Time
}

// accountFields has Account's fields without its methods, so String can
// format a copy without calling itself.
type accountFields Account

// String formats the account as %+v would, with the external ID replaced
// the way RedactURL replaces a password. The external ID is the shared
// value the role's trust policy checks; it never belongs in logs or error
// messages. %v, %+v and %s all use this.
func (a Account) String() string {
	return fmt.Sprintf("%+v", a.masked())
}

// GoString is %#v, with the external ID masked as in String.
func (a Account) GoString() string {
	return "pgstore.Account" + strings.TrimPrefix(fmt.Sprintf("%#v", a.masked()), "pgstore.accountFields")
}

func (a Account) masked() accountFields {
	f := accountFields(a)
	if f.ExternalID != "" {
		f.ExternalID = redacted
	}
	return f
}

var (
	accountID = regexp.MustCompile(`^[0-9]{12}$`)
	// arn:<partition>:iam::<account>:role/<path/name>
	roleARN = regexp.MustCompile(`^arn:(aws|aws-cn|aws-us-gov):iam::([0-9]{12}):role/[\w+=,.@/-]{1,512}$`)
	// us-east-1, eu-central-2, us-gov-west-1, ap-southeast-4, cn-north-1
	regionName = regexp.MustCompile(`^[a-z]{2}(-[a-z]+)+-[0-9]{1,2}$`)
)

// Validate checks an account before it is stored.
func (a *Account) Validate() error {
	if a.OrgID == "" {
		return errors.New("account: org id is empty")
	}
	if !accountID.MatchString(a.AccountID) {
		return fmt.Errorf("account %q: want 12 digits", a.AccountID)
	}
	m := roleARN.FindStringSubmatch(a.RoleARN)
	if m == nil {
		return fmt.Errorf("account %s: role ARN %q: want arn:aws:iam::<account>:role/<name>", a.AccountID, a.RoleARN)
	}
	if m[2] != a.AccountID {
		return fmt.Errorf("account %s: role ARN is in account %s; the read-only role must be in the account it reads", a.AccountID, m[2])
	}
	if a.ExternalID == "" {
		return fmt.Errorf("account %s: external ID is empty", a.AccountID)
	}
	for _, r := range a.Regions {
		if !regionName.MatchString(r) {
			return fmt.Errorf("account %s: region %q is not a region name", a.AccountID, r)
		}
	}
	return nil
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

// Scope names one readable stream of an account: <account>/<region>/<event
// class>. Coverage is kept per event class, so cursors are too.
func Scope(account, region, eventClass string) (string, error) {
	if !accountID.MatchString(account) {
		return "", fmt.Errorf("scope: account %q: want 12 digits", account)
	}
	if !regionName.MatchString(region) {
		return "", fmt.Errorf("scope: region %q is not a region name", region)
	}
	if eventClass == "" || strings.ContainsAny(eventClass, "/ ") {
		return "", fmt.Errorf("scope: event class %q", eventClass)
	}
	return account + "/" + region + "/" + eventClass, nil
}
