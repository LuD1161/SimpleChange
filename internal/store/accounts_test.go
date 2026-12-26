package store

import (
	"fmt"
	"strings"
	"testing"
)

const testAcct = "111111111111"

func testAccount(o, id string, regions ...string) Account {
	return Account{OrgID: o, AccountID: id, RoleARN: "arn:aws:iam::" + id + ":role/simple-change-read", ExternalID: "ext-00000000-0000-4000-8000-000000000001", Regions: regions}
}

func TestAccountValidate(t *testing.T) {
	ok := testAccount("org-a", testAcct, "us-east-1", "us-gov-west-1", "cn-north-1")
	if err := ok.Validate(); err != nil {
		t.Fatal(err)
	}
	for name, mut := range map[string]func(a *Account){
		"org":          func(a *Account) { a.OrgID = "" },
		"12 digits":    func(a *Account) { a.AccountID = "1111" },
		"role ARN":     func(a *Account) { a.RoleARN = "arn:aws:iam::111111111111:user/someone" },
		"must be in":   func(a *Account) { a.RoleARN = "arn:aws:iam::222222222222:role/simple-change-read" },
		"external ID":  func(a *Account) { a.ExternalID = "" },
		"not a region": func(a *Account) { a.Regions = []string{"us-east-1", "everywhere"} },
	} {
		a := ok
		mut(&a)
		err := a.Validate()
		if err == nil || !strings.Contains(err.Error(), name) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestScope(t *testing.T) {
	if s, err := Scope(testAcct, "us-east-1", "management"); err != nil || s != testAcct+"/us-east-1/management" {
		t.Errorf("%q %v", s, err)
	}
	for _, c := range [][3]string{{"1", "us-east-1", "data"}, {testAcct, "nowhere", "data"}, {testAcct, "us-east-1", ""}, {testAcct, "us-east-1", "a/b"}} {
		if _, err := Scope(c[0], c[1], c[2]); err == nil {
			t.Errorf("%v accepted", c)
		}
	}
}

func TestAccountStringMasksExternalID(t *testing.T) {
	a := testAccount("org-a", testAcct, "us-east-1")
	a.ExternalID = "ext-id-secret-1234"
	for _, f := range []string{"%v", "%+v", "%s", "%#v"} {
		for _, v := range []any{a, &a} {
			out := fmt.Sprintf(f, v)
			if strings.Contains(out, a.ExternalID) {
				t.Errorf("%s shows the external ID: %s", f, out)
			}
			if !strings.Contains(out, "xxxxx") || !strings.Contains(out, testAcct) || !strings.Contains(out, a.RoleARN) {
				t.Errorf("%s: %s", f, out)
			}
		}
	}
	if out := fmt.Sprintf("%#v", a); !strings.HasPrefix(out, "store.Account{") {
		t.Errorf("%%#v type name: %s", out)
	}
	if a.ExternalID != "ext-id-secret-1234" {
		t.Error("formatting changed the account")
	}
	empty := Account{AccountID: testAcct}
	if strings.Contains(empty.String(), "xxxxx") {
		t.Errorf("an empty external ID is shown as masked: %s", empty)
	}
}

func TestCursorValidate(t *testing.T) {
	ok := Cursor{OrgID: "org-a", Source: "aws.cloudtrail", Scope: testAcct + "/us-east-1/management"}
	if err := ok.Validate(); err != nil {
		t.Fatal(err)
	}
	for name, mut := range map[string]func(c *Cursor){
		"no org":      func(c *Cursor) { c.OrgID = "" },
		"no source":   func(c *Cursor) { c.Source = "" },
		"two parts":   func(c *Cursor) { c.Scope = testAcct + "/us-east-1" },
		"bad account": func(c *Cursor) { c.Scope = "1/us-east-1/management" },
		"bad region":  func(c *Cursor) { c.Scope = testAcct + "/nowhere/management" },
		"empty class": func(c *Cursor) { c.Scope = testAcct + "/us-east-1/" },
	} {
		c := ok
		mut(&c)
		if err := c.Validate(); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
