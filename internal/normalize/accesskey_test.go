package normalize

import (
	"slices"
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
	// A failed create has no key id in its response: nothing was created,
	// so there is no row.
	rows, _ := n.Normalize(parse(t, `{`+head+`,"eventSource":"iam.amazonaws.com","eventName":"CreateAccessKey","errorCode":"LimitExceeded",`+admin+`,"requestParameters":{"userName":"carol"},"responseElements":null}`), "ref", observed)
	if len(rows) != 0 {
		t.Errorf("failed CreateAccessKey made %d rows", len(rows))
	}
}
