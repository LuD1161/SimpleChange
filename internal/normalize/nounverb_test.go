package normalize

import (
	"slices"
	"strings"
	"testing"
)

// An access key has its own ID and lifetime, so it is the noun of its rows
// (hub ADR-0002, "Noun and verb", rules 1 and 4, and its example table):
// CreateAccessKey is create on the key, UpdateAccessKey is update with path
// status, DeleteAccessKey is delete, and the user goes in related. Before
// rule set v11 the rows landed on the user (grant/revoke accessKeys), so a
// key had no timeline of its own. Records are the drift-audit repro (D01),
// synthetic: account 111111111111, invented ids.
func TestAccessKeyIsItsOwnEntity(t *testing.T) {
	const (
		key   = "AKIAEXAMPLECAROL0001"
		carol = "arn:aws:iam::111111111111:user/carol"
		admin = `"userIdentity":{"type":"IAMUser","arn":"arn:aws:iam::111111111111:user/alice-admin","accountId":"111111111111","accessKeyId":"AKIAEXAMPLEALICE0001","userName":"alice-admin"}`
	)
	cases := []struct {
		name, body, action, paths string
	}{
		{"CreateAccessKey", `"requestParameters":{"userName":"carol"},"responseElements":{"accessKey":{"accessKeyId":"` + key + `","status":"Active","userName":"carol","createDate":"2026-11-30T10:00:08Z"}}`, "create", ""},
		{"UpdateAccessKey", `"requestParameters":{"userName":"carol","accessKeyId":"` + key + `","status":"Inactive"}`, "update", `status="Inactive"`},
		{"DeleteAccessKey", `"requestParameters":{"userName":"carol","accessKeyId":"` + key + `"}`, "delete", ""},
	}
	n := newN(nil)
	for _, c := range cases {
		rows, res := n.Normalize(parse(t, `{`+head+`,"eventSource":"iam.amazonaws.com","eventName":"`+c.name+`",`+admin+`,`+c.body+`}`), "ref", observed)
		if res != Change || len(rows) != 1 {
			t.Fatalf("%s: result %v, %d rows, want 1 row", c.name, res, len(rows))
		}
		r := rows[0]
		var paths []string
		for _, ch := range r.Changed {
			if ch.Op != "" {
				t.Errorf("%s: path %s has op %q", c.name, ch.Path, ch.Op)
			}
			paths = append(paths, ch.Path+"="+string(ch.After))
		}
		got := ""
		if len(paths) > 0 {
			got = paths[0]
		}
		if r.Subject != key || r.EntityKey != "aws:"+key || r.EntityType != "iam_access_key" || r.Action != c.action ||
			got != c.paths || len(paths) > 1 || !slices.Equal(r.Related, []string{carol}) {
			t.Errorf("%s: subject %s key %s type %s action %s paths %v related %v; want %s on the key, paths %q, related the user",
				c.name, r.Subject, r.EntityKey, r.EntityType, r.Action, paths, r.Related, c.action, c.paths)
		}
	}
	// A failed call with no key id (a failed create has no response, a
	// denied record no request parameters) cannot name the key. It is kept
	// as a failed update of the user's accessKeys, value not in the log; a
	// failed call that names its key stays on the key.
	for _, c := range []struct {
		name, rec, subject, typ string
	}{
		{"failed create", `"eventName":"CreateAccessKey","errorCode":"LimitExceeded",` + admin + `,"requestParameters":{"userName":"carol"},"responseElements":null`, carol, "iam_user"},
		{"failed create for the caller", `"eventName":"CreateAccessKey","errorCode":"LimitExceeded",` + admin + `,"requestParameters":{},"responseElements":null`, "arn:aws:iam::111111111111:user/alice-admin", "iam_user"},
		{"failed delete without a key id", `"eventName":"DeleteAccessKey","errorCode":"ValidationError",` + admin + `,"requestParameters":{"userName":"carol"}`, carol, "iam_user"},
		{"denied update", `"eventName":"UpdateAccessKey","errorCode":"AccessDenied","errorMessage":"User: arn:aws:iam::111111111111:user/alice-admin is not authorized to perform: iam:UpdateAccessKey on resource: user carol",` + admin + `,"requestParameters":null`, carol, "iam_user"},
		{"denied delete", `"eventName":"DeleteAccessKey","errorCode":"AccessDenied","errorMessage":"User: arn:aws:iam::111111111111:user/alice-admin is not authorized to perform: iam:DeleteAccessKey on resource: user carol",` + admin + `,"requestParameters":null`, carol, "iam_user"},
		{"failed update of a named key", `"eventName":"UpdateAccessKey","errorCode":"NoSuchEntity",` + admin + `,"requestParameters":{"userName":"carol","accessKeyId":"` + key + `","status":"Inactive"}`, key, "iam_access_key"},
	} {
		rows, _ := n.Normalize(parse(t, `{`+head+`,"eventSource":"iam.amazonaws.com",`+c.rec+`}`), "ref", observed)
		if len(rows) != 1 || rows[0].Succeeded() || rows[0].Subject != c.subject || rows[0].EntityType != c.typ || rows[0].Action != "update" {
			t.Errorf("%s: %+v", c.name, rows)
			continue
		}
		if c.typ == "iam_user" && (len(rows[0].Changed) != 1 || rows[0].Changed[0].Path != "accessKeys" || rows[0].Changed[0].AfterKnown) {
			t.Errorf("%s: changed %+v, want accessKeys, value not in the log", c.name, rows[0].Changed)
		}
	}
	// A successful call never writes the user row.
	rows, _ := n.Normalize(parse(t, `{`+head+`,"eventSource":"iam.amazonaws.com","eventName":"DeleteAccessKey",`+admin+`,"requestParameters":{"userName":"carol"}}`), "ref", observed)
	if len(rows) != 0 {
		t.Errorf("a successful DeleteAccessKey with no key id made rows %+v", rows)
	}
}

// The eight calls rule set v7 gave richer verbs (grant, revoke, enable,
// disable, add_member, remove_member) are update on their parent, with a
// path (hub ADR-0002 review v3.2 #3, and "Noun and verb" rules 2, 3 and 5).
// Records are the drift-audit repro (D02), synthetic.
func TestRicherVerbsAreUpdates(t *testing.T) {
	const (
		admin = `"userIdentity":{"type":"IAMUser","arn":"arn:aws:iam::111111111111:user/alice-admin","accountId":"111111111111","accessKeyId":"AKIAEXAMPLEALICE0001","userName":"alice-admin"}`
		mfa   = "arn:aws:iam::111111111111:mfa/carol"
		trail = "arn:aws:cloudtrail:us-east-1:111111111111:trail/test-trail"
	)
	cases := []struct {
		source, name, params string
		paths                []string // one per row, in row order
	}{
		{"iam", "CreateLoginProfile", `{"userName":"carol","passwordResetRequired":true}`, []string{"loginProfile,passwordResetRequired"}},
		{"iam", "DeleteLoginProfile", `{"userName":"carol"}`, []string{"loginProfile"}},
		{"iam", "EnableMFADevice", `{"userName":"carol","serialNumber":"` + mfa + `"}`, []string{"mfaDevices"}},
		{"iam", "DeactivateMFADevice", `{"userName":"carol","serialNumber":"` + mfa + `"}`, []string{"mfaDevices"}},
		{"iam", "AddUserToGroup", `{"userName":"carol","groupName":"devs"}`, []string{"groups", "members"}},
		{"iam", "RemoveUserFromGroup", `{"userName":"carol","groupName":"devs"}`, []string{"groups", "members"}},
		{"cloudtrail", "StopLogging", `{"name":"` + trail + `"}`, []string{"logging"}},
		{"cloudtrail", "StartLogging", `{"name":"` + trail + `"}`, []string{"logging"}},
	}
	n := newN(nil)
	for _, c := range cases {
		rows, _ := n.Normalize(parse(t, `{`+head+`,"eventSource":"`+c.source+`.amazonaws.com","eventName":"`+c.name+`",`+admin+`,"requestParameters":`+c.params+`}`), "ref", observed)
		if len(rows) != len(c.paths) {
			t.Errorf("%s: %d rows, want %d", c.name, len(rows), len(c.paths))
			continue
		}
		for i, r := range rows {
			var paths []string
			for _, ch := range r.Changed {
				paths = append(paths, ch.Path)
			}
			if r.Action != "update" || strings.Join(paths, ",") != c.paths[i] {
				t.Errorf("%s row %d: action %s paths %v, want update %s", c.name, i, r.Action, paths, c.paths[i])
			}
		}
	}
}
