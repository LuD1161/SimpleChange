package normalize

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/LuD1161/SimpleChange/internal/telemetry"
	"github.com/LuD1161/SimpleChange/internal/timeline"
	"github.com/LuD1161/SimpleChange/internal/view"
)

const (
	instanceARN = "arn:aws:ec2:us-east-1:111111111111:instance/i-0example0000001"
	functionARN = "arn:aws:lambda:us-east-1:111111111111:function:orders-api"
	sfnARN      = "arn:aws:states:us-east-1:111111111111:stateMachine:orders"
)

// changesOf is a row's changes as path|op -> after JSON, "?" for a value
// the log does not carry.
func changesOf(r timeline.Row) map[string]string {
	got := map[string]string{}
	for _, ch := range r.Changed {
		v := string(ch.After)
		if !ch.AfterKnown {
			v = "?"
		}
		got[ch.Path+"|"+ch.Op] = v
	}
	return got
}

// Rule set 21: ModifyInstanceAttribute and UpdateFunctionConfiguration name
// each field the request changes, and fall back to the whole-entity path
// only when the request names none they know. userData and environment are
// recorded as changed without their values.
func TestRuleSet21FieldPaths(t *testing.T) {
	cases := []struct {
		source, name, extra, subject string
		want                         map[string]string
	}{
		{"ec2.amazonaws.com", "ModifyInstanceAttribute",
			`"requestParameters":{"instanceId":"i-0example0000001","instanceType":{"value":"m7g.large"}},"responseElements":{"_return":true}`,
			instanceARN, map[string]string{"instanceType|": `"m7g.large"`}},
		{"ec2.amazonaws.com", "ModifyInstanceAttribute",
			`"requestParameters":{"instanceId":"i-0example0000001","disableApiTermination":{"value":true},"groupSet":{"items":[{"groupId":"sg-0example1"}]}},"responseElements":{"_return":true}`,
			instanceARN, map[string]string{"disableApiTermination|": `true`, "groupSet|": `{"items":[{"groupId":"sg-0example1"}]}`}},
		{"ec2.amazonaws.com", "ModifyInstanceAttribute",
			`"requestParameters":{"instanceId":"i-0example0000001","userData":{"value":"IyEvYmluL2Jhc2gKZXhwb3J0IFRPS0VOPWV4YW1wbGU="}},"responseElements":{"_return":true}`,
			instanceARN, map[string]string{"userData|": "?"}},
		{"ec2.amazonaws.com", "ModifyInstanceAttribute",
			`"requestParameters":{"instanceId":"i-0example0000001","attribute":"kernel","value":"aki-0example"},"responseElements":{"_return":true}`,
			instanceARN, map[string]string{"kernel|": "?"}},
		{"ec2.amazonaws.com", "ModifyInstanceAttribute",
			`"requestParameters":{"instanceId":"i-0example0000001","attribute":"userData","value":"IyEvYmluL2Jhc2gKZXhwb3J0IFRPS0VOPWV4YW1wbGU="},"responseElements":{"_return":true}`,
			instanceARN, map[string]string{"userData|": "?"}},
		{"ec2.amazonaws.com", "ModifyInstanceAttribute",
			`"requestParameters":{"instanceId":"i-0example0000001","someFutureAttribute":{"value":"x"}},"responseElements":{"_return":true}`,
			instanceARN, map[string]string{"*|": "?"}},
		{"lambda.amazonaws.com", "UpdateFunctionConfiguration20150331v2",
			`"requestParameters":{"functionName":"orders-api","timeout":60},"responseElements":{"functionName":"orders-api","timeout":60}`,
			functionARN, map[string]string{"timeout|": `60`}},
		{"lambda.amazonaws.com", "UpdateFunctionConfiguration20150331v2",
			`"requestParameters":{"functionName":"orders-api","memorySize":512,"environment":{"variables":{"DB_PASSWORD":"example-not-a-secret-0000"}}},"responseElements":{"functionName":"orders-api"}`,
			functionARN, map[string]string{"memorySize|": `512`, "environment|": "?"}},
		{"lambda.amazonaws.com", "UpdateFunctionConfiguration20150331v2",
			`"requestParameters":{"functionName":"orders-api","revisionId":"11111111-2222-3333-4444-555555555555"},"responseElements":{"functionName":"orders-api"}`,
			functionARN, map[string]string{"*|": "?"}},
		// A setting no change names, next to one that has a path: the row
		// says only that the function changed, so the earlier value of the
		// unnamed setting is not kept as known.
		{"lambda.amazonaws.com", "UpdateFunctionConfiguration20150331v2",
			`"requestParameters":{"functionName":"orders-api","timeout":30,"someFutureSetting":{"enabled":true}},"responseElements":{"functionName":"orders-api"}`,
			functionARN, map[string]string{"*|": "?"}},
		// A run started through a version or an alias lands on its state
		// machine.
		{"states.amazonaws.com", "StartExecution",
			`"requestParameters":{"stateMachineArn":"arn:aws:states:us-east-1:111111111111:stateMachine:orders:3","name":"run-2"},"responseElements":{"executionArn":"arn:aws:states:us-east-1:111111111111:execution:orders:run-2"}`,
			sfnARN, map[string]string{"executions|add": `"arn:aws:states:us-east-1:111111111111:execution:orders:run-2"`}},
		{"states.amazonaws.com", "StartSyncExecution",
			`"requestParameters":{"stateMachineArn":"arn:aws:states:us-east-1:111111111111:stateMachine:orders:prod","name":"run-3"},"responseElements":{"executionArn":"arn:aws:states:us-east-1:111111111111:express:orders:run-3:00000000-0000-4000-8000-000000000003"}`,
			sfnARN, map[string]string{"executions|add": `"arn:aws:states:us-east-1:111111111111:express:orders:run-3:00000000-0000-4000-8000-000000000003"`}},
	}
	for _, c := range cases {
		rows, res := newN(telemetry.NewIngest(observed)).Normalize(parse(t, writeRec(t, c.source, c.name, c.extra)), "ref", observed)
		if res != Change || len(rows) != 1 {
			t.Errorf("%s %s: result %d, %d rows", c.name, c.extra, res, len(rows))
			continue
		}
		if rows[0].Subject != c.subject || rows[0].Action != "update" {
			t.Errorf("%s: row %s %s", c.name, rows[0].Subject, rows[0].Action)
		}
		got := changesOf(rows[0])
		if len(got) != len(c.want) {
			t.Errorf("%s %s: changes %v, want %v", c.name, c.extra, got, c.want)
			continue
		}
		for k, v := range c.want {
			if got[k] != v {
				t.Errorf("%s %s: %s = %s, want %s", c.name, c.extra, k, got[k], v)
			}
		}
		b, _ := json.Marshal(rows[0])
		for _, s := range []string{"IyEvYmluL2Jhc2g", "example-not-a-secret", "DB_PASSWORD"} {
			if strings.Contains(string(b), s) {
				t.Errorf("%s: the row holds %q: %s", c.name, s, b)
			}
		}
	}
}

// A configuration change between two code deploys leaves the code paths'
// earlier values known: the before of the second deploy is the first.
// Before rule set 21 the configuration change was a whole-entity write,
// which made every earlier value unknown.
func TestConfigurationChangeKeepsOtherPathsBefore(t *testing.T) {
	n := newN(nil)
	recs := []struct{ id, name, extra string }{
		{"e1", "UpdateFunctionCode20150331v2", `"requestParameters":{"functionName":"orders-api","s3Bucket":"artifacts-111111111111","s3Key":"orders-api/aaaa.zip","publish":true},"responseElements":{"functionName":"orders-api","codeSha256":"c2hhMQ=="}`},
		{"e2", "UpdateFunctionConfiguration20150331v2", `"requestParameters":{"functionName":"orders-api","timeout":60},"responseElements":{"functionName":"orders-api","timeout":60}`},
		{"e3", "UpdateFunctionCode20150331v2", `"requestParameters":{"functionName":"orders-api","s3Bucket":"artifacts-111111111111","s3Key":"orders-api/bbbb.zip","publish":true},"responseElements":{"functionName":"orders-api","codeSha256":"c2hhMg=="}`},
	}
	var rows []timeline.Row
	for i, r := range recs {
		got, res := n.Normalize(parse(t, writeRec(t, "lambda.amazonaws.com", r.name, r.extra)), "ref", observed)
		if res != Change || len(got) != 1 {
			t.Fatalf("%s: result %d, %d rows", r.id, res, len(got))
		}
		got[0].SourceEventID = r.id
		got[0].OccurredAt = got[0].OccurredAt.Add(time.Duration(i) * time.Minute)
		rows = append(rows, got[0])
	}
	cov := view.NewCoverage([]timeline.Interval{{
		Stream: timeline.Stream{Source: timeline.SourceCloudTrail, Tenant: rows[0].SourceTenant, Region: rows[0].SourceRegion, EventClass: rows[0].EventClass},
		From:   rows[0].OccurredAt.Add(-time.Hour), To: rows[2].OccurredAt.Add(time.Hour), Status: timeline.CoverageBackfilled,
	}})
	e := view.Build("o", functionARN, rows, cov, n.Rules, &telemetry.Read{})
	for _, rv := range e.Rows {
		if rv.Row.SourceEventID != "e3" {
			continue
		}
		for _, c := range rv.Changes {
			if c.Path == "code/s3Key" {
				if c.Before == nil || !c.Before.Known || c.Before.From != "e1" {
					t.Errorf("code/s3Key before %+v, want known from e1", c.Before)
				}
				return
			}
		}
	}
	t.Fatal("no code/s3Key change on e3")
}
