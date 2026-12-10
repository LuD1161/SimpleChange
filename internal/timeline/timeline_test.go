package timeline

import (
	"testing"
	"time"
)

func TestCompareIsTotal(t *testing.T) {
	t0 := time.Date(2026, 10, 25, 0, 0, 0, 0, time.UTC)
	base := Row{OccurredAt: t0, Source: "aws.cloudtrail", SourceEventID: "b", SourceTenant: "1", Subject: "s", Outcome: OutcomeSuccess}
	later, a, tenant, subj := base, base, base, base
	later.OccurredAt = t0.Add(time.Second)
	a.SourceEventID = "a"
	tenant.SourceTenant = "2"
	subj.Subject = "t"
	for _, c := range []struct {
		x, y Row
		want int
	}{{base, later, -1}, {later, base, 1}, {a, base, -1}, {base, tenant, -1}, {base, subj, -1}, {base, base, 0}} {
		if got := Compare(&c.x, &c.y); got != c.want {
			t.Errorf("Compare = %d, want %d", got, c.want)
		}
	}
	if !base.Succeeded() || base.Key().EventKey != base.EventKey() || base.Key().Subject != "s" {
		t.Error("key or outcome helpers wrong")
	}
	if tenant.Key() == base.Key() {
		t.Error("tenant is not part of the row key")
	}
}
