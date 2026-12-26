package store

import (
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"
)

// redacted replaces a secret wherever one would be shown.
const redacted = "xxxxx"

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
// the way a database URL's password is replaced when it is shown. The external ID is the shared
// value the role's trust policy checks; it never belongs in logs or error
// messages. %v, %+v and %s all use this.
func (a Account) String() string {
	return fmt.Sprintf("%+v", a.masked())
}

// GoString is %#v, with the external ID masked as in String.
func (a Account) GoString() string {
	return "store.Account" + strings.TrimPrefix(fmt.Sprintf("%#v", a.masked()), "store.accountFields")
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
