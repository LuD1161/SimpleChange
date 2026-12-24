package cli

import (
	"testing"

	"github.com/LuD1161/SimpleChange/internal/timeline"
)

func TestCallerText(t *testing.T) {
	for _, c := range []struct {
		a    timeline.Actor
		want string
	}{
		{timeline.Actor{Type: "AssumedRole", SourceIdentity: "arn:aws:sts::111111111111:assumed-role/deploy/run-1",
			IssuerARN: "arn:aws:iam::111111111111:role/ci/deploy"},
			"arn:aws:sts::111111111111:assumed-role/deploy/run-1 (role arn:aws:iam::111111111111:role/ci/deploy)"},
		{timeline.Actor{Type: "AssumedRole", SourceIdentity: "arn:aws:sts::111111111111:assumed-role/deploy/run-1"},
			"arn:aws:sts::111111111111:assumed-role/deploy/run-1 (role arn:aws:iam::111111111111:role/deploy, path not in the record)"},
		{timeline.Actor{Type: "AWSAccount", SourceIdentity: "cloudformation.amazonaws.com", AccountID: "222222222222"},
			"account 222222222222 (through cloudformation.amazonaws.com)"},
		{timeline.Actor{Type: "AWSAccount", AccountID: "222222222222"}, "account 222222222222"},
		{timeline.Actor{Type: "IAMUser", SourceIdentity: "arn:aws:iam::111111111111:user/carol"}, "arn:aws:iam::111111111111:user/carol"},
	} {
		if got := callerText(&c.a, "111111111111"); got != c.want {
			t.Errorf("callerText(%+v) = %q, want %q", c.a, got, c.want)
		}
	}
}
