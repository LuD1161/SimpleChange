package store

import "testing"

func TestSessionNameColumn(t *testing.T) {
	const arn = "arn:aws:sts::111111111111:assumed-role/example-role/deploy"
	for _, c := range []struct{ name, arn, column string }{
		{"deploy", arn, ""},
		{"other", arn, "other"},
		{"", arn, "/"},
		{"deploy", "", "deploy"},
		{"", "", ""},
		{"no-slash", "no-slash", ""},
		{"", "ends/", "/"},
	} {
		got := SessionNameColumn(c.name, c.arn)
		if got != c.column {
			t.Errorf("column of %q with ARN %q is %q, want %q", c.name, c.arn, got, c.column)
		}
		if back := SessionNameFrom(got, c.arn); back != c.name {
			t.Errorf("%q with ARN %q reads back as %q", c.name, c.arn, back)
		}
	}
	// A row written before names were left out holds the name itself.
	if got := SessionNameFrom("deploy", arn); got != "deploy" {
		t.Errorf("an older row's name reads as %q", got)
	}
}
