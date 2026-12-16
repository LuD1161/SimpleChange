package view

import (
	"testing"
	"time"

	"github.com/LuD1161/SimpleChange/internal/timeline"
)

func TestIAMPathIncarnations(t *testing.T) {
	const role = "arn:aws:iam::111111111111:role/app"
	at := func(m int) time.Time { return time.Date(2026, 10, 25, 0, m, 0, 0, time.UTC) }
	row := func(id, action, path string, m int) timeline.Row {
		return timeline.Row{Subject: role, Source: timeline.SourceCloudTrail, SourceEventID: id, Action: action, SubjectPath: path,
			OccurredAt: at(m), Outcome: timeline.OutcomeSuccess, Changed: []timeline.Changed{{Path: "p"}}}
	}
	rows := []timeline.Row{
		row("u0", "update", "", 0), // before any create: path not known
		row("d0", "delete", "", 1),
		row("c1", "create", "/service/", 2),
		row("d1", "delete", "", 3),
		row("c2", "create", "/batch/", 4),
	}
	e := Build("o", role, rows, NewCoverage(nil), nil, nil)
	if len(e.Incarnations) != 3 || !e.Incarnations[0].PathUnknown || e.Incarnations[0].ARN != role ||
		e.Incarnations[1].ARN != "arn:aws:iam::111111111111:role/service/app" || e.Incarnations[2].ARN != "arn:aws:iam::111111111111:role/batch/app" {
		t.Fatalf("%+v", e.Incarnations)
	}
	if inc, exact := e.IncarnationOfARN("arn:aws:iam::111111111111:role/service/app"); !exact || inc.ID != e.Incarnations[1].ID {
		t.Errorf("service: %+v %v", inc, exact)
	}
	if inc, exact := e.IncarnationOfARN("arn:aws:iam::111111111111:role/other/app"); exact || inc.ID != e.Incarnations[0].ID {
		t.Errorf("other: %+v %v", inc, exact)
	}
	for i, want := range []string{role, "arn:aws:iam::111111111111:role/service/app", "arn:aws:iam::111111111111:role/batch/app"} {
		if got := e.ARNOf(e.Incarnations[i].ID); got != want {
			t.Errorf("ARNOf(%s) = %s, want %s", e.Incarnations[i].ID, got, want)
		}
	}
	if got := e.ARNOf(""); got != role {
		t.Errorf("ARNOf outside any lifetime = %s", got)
	}
	known := Build("o", role, rows[2:], NewCoverage(nil), nil, nil)
	if inc, _ := known.IncarnationOfARN("arn:aws:iam::111111111111:role/other/app"); inc != nil {
		t.Errorf("no lifetime can be that ARN: %+v", inc)
	}
	bucket := Build("o", "arn:aws:s3:::b", []timeline.Row{{Subject: "arn:aws:s3:::b", Action: "create", OccurredAt: at(0), Outcome: timeline.OutcomeSuccess}}, NewCoverage(nil), nil, nil)
	if bucket.Incarnations[0].ARN != "arn:aws:s3:::b" || bucket.Incarnations[0].PathUnknown {
		t.Errorf("bucket %+v", bucket.Incarnations[0])
	}
}
