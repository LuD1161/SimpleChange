package entitykey

import "testing"

func TestIAMPath(t *testing.T) {
	cases := []struct{ arn, name, path string }{
		{"arn:aws:iam::111111111111:role/service/app/deployer", "arn:aws:iam::111111111111:role/deployer", "/service/app/"},
		{"arn:aws:iam::111111111111:role/deployer", "arn:aws:iam::111111111111:role/deployer", "/"},
		{"arn:aws:iam::111111111111:user/people/ana", "arn:aws:iam::111111111111:user/ana", "/people/"},
		{"arn:aws:iam::111111111111:role/aws-reserved/sso.amazonaws.com/AWSReservedSSO_A_1", "arn:aws:iam::111111111111:role/AWSReservedSSO_A_1", "/aws-reserved/sso.amazonaws.com/"},
	}
	for _, c := range cases {
		name, path, ok := SplitIAMPath(c.arn)
		if !ok || name != c.name || path != c.path {
			t.Errorf("%s: %s %s %v", c.arn, name, path, ok)
		}
		if back := WithIAMPath(name, path); back != c.arn {
			t.Errorf("WithIAMPath(%s, %s) = %s", name, path, back)
		}
	}
	for _, arn := range []string{"arn:aws:s3:::b", "arn:aws:iam::111111111111:policy/p/x", "not an arn", "arn:aws:iam::111111111111:role/"} {
		if got, _, ok := SplitIAMPath(arn); ok || got != arn {
			t.Errorf("%s split: %s %v", arn, got, ok)
		}
	}
	for _, c := range [][2]string{{"arn:aws:s3:::b", "/x/"}, {"arn:aws:iam::111111111111:role/x", "nope"}, {"arn:aws:iam::111111111111:role/a/x", "/p/"}, {"x", "/p/"}} {
		if got := WithIAMPath(c[0], c[1]); got != c[0] {
			t.Errorf("WithIAMPath(%s, %s) = %s", c[0], c[1], got)
		}
	}
}
