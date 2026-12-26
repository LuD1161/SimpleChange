package unexplained

import (
	"testing"

	"github.com/LuD1161/SimpleChange/internal/rules"
)

func TestWebHelpers(t *testing.T) {
	rs, err := rules.Default()
	if err != nil {
		t.Fatal(err)
	}
	if got := TypeLabel(rs, "iam_user"); got != "IAM user" {
		t.Errorf("TypeLabel(iam_user) = %q", got)
	}
	if got := TypeLabel(rs, "not_a_type"); got != "not_a_type" {
		t.Errorf("unknown type: %q", got)
	}
	if got := TypeLabel(nil, "s3_bucket"); got != "s3_bucket" {
		t.Errorf("no rule set: %q", got)
	}
	if ShortName("arn:aws:iam::111111111111:role/ops/deploy") != "ops/deploy" || RoleName("arn:aws:iam::111111111111:role/ops/deploy") != "deploy" {
		t.Error("ShortName or RoleName")
	}
	a := Actor{Type: "IAMUser", SourceIdentity: "arn:aws:iam::111111111111:user/alice"}
	if got := IdentityText(&a); got != "IAM user alice" {
		t.Errorf("IdentityText = %q", got)
	}
	ix := &Index{changes: []Change{{ID: "a"}, {ID: "b"}}}
	if all := ix.All(); len(all) != 2 || all[0].ID != "a" {
		t.Errorf("All = %v", all)
	}
}
