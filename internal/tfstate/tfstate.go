// Package tfstate indexes Terraform state so attribution can answer "is this
// changed AWS resource declared in Terraform, and at what address?".
//
// It reads state format version 4 (Terraform 0.12 and later) and keeps, for
// each managed AWS resource instance, only its type, its address (such as
// module.net.aws_security_group.web["a"]), its arn and its id. Every other
// attribute is skipped by the JSON decoder and never decoded into a value,
// kept, logged or written. The raw state bytes are read and buffered while
// parsing, but state carries passwords, private keys and tokens, and none of
// them may reach the index, a log line or telemetry. An arn or id that the state itself marks
// sensitive is dropped as well.
//
// Lookups are by ARN, normalised the way timeline subjects are
// (internal/entitykey), so an IAM role with a path in state matches the
// name-only ARN CloudTrail rows carry. A resource whose state has no arn
// attribute is matched by Terraform type and id, derived from the ARN (a
// security group's sg- id, a bucket's name). A type+id match never crosses
// accounts: a resource whose state ARN names an account matches only changes
// in that account, since one state may cover several accounts that reuse a
// name.
package tfstate

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strconv"
	"strings"

	"github.com/LuD1161/SimpleChange/internal/attrib"
	"github.com/LuD1161/SimpleChange/internal/entitykey"
)

// FormatVersion is the state format this package reads.
const FormatVersion = 4

// ErrFormat is wrapped by every error about a state's content.
var ErrFormat = errors.New("tfstate: unreadable state")

// State describes one state that was read: never its content.
type State struct {
	Source           string   `json:"source"`
	Serial           uint64   `json:"serial"`
	Lineage          string   `json:"lineage"`
	TerraformVersion string   `json:"terraform_version,omitempty"`
	Instances        int      `json:"instances"` // managed AWS resource instances indexed
	Accounts         []string `json:"accounts"`  // accounts the state covers
	// AccountsDerived is true when Accounts came from the ARNs in the state,
	// not from the configuration.
	AccountsDerived bool `json:"accounts_derived"`
}

// hit is where one resource is declared.
type hit struct {
	address string
	state   int // index into Index.states
	// owner is "partition:account" from the resource's own ARN, or "" when
	// the state has no arn for it or the ARN carries no account (an S3
	// bucket).
	owner string
}

// Index maps AWS resources to their Terraform addresses. Build it with Add
// (or Load), then share it: Lookup is safe for concurrent use once no more
// states are added.
type Index struct {
	byARN    map[string]hit   // entitykey.AWS of the name-only ARN
	byTypeID map[string][]hit // tfType + "\x00" + id; names repeat across accounts
	accounts map[string]bool
	states   []State
	tel      *Telemetry
}

// New returns an empty index. tel may be nil (telemetry off).
func New(tel *Telemetry) *Index {
	return &Index{byARN: map[string]hit{}, byTypeID: map[string][]hit{}, accounts: map[string]bool{}, tel: tel}
}

// States lists the states read, in the order they were added.
func (x *Index) States() []State { return slices.Clone(x.states) }

// str decodes a JSON string and ignores any other JSON value, so a state
// whose arn or id is not a string still parses.
type str string

func (s *str) UnmarshalJSON(b []byte) error {
	if len(b) > 0 && b[0] == '"' {
		var v string
		if err := json.Unmarshal(b, &v); err != nil {
			return err
		}
		*s = str(v)
	}
	return nil
}

// kept is the only part of an instance's attributes that is decoded. The
// decoder skips every other key without keeping its value.
type kept struct {
	ARN str `json:"arn"`
	ID  str `json:"id"`
}

// sensitive is an instance's sensitive_attributes: a list of paths. Only
// whether a path is exactly the top-level arn or id matters here; the
// paths name attributes and hold no values.
type sensitive struct{ arn, id bool }

func (s *sensitive) UnmarshalJSON(b []byte) error {
	var paths []json.RawMessage
	if json.Unmarshal(b, &paths) != nil {
		return nil // an unknown shape marks nothing; the attributes are dropped anyway
	}
	for _, p := range paths {
		var steps []struct {
			Type  string          `json:"type"`
			Value json.RawMessage `json:"value"`
		}
		// Terraform 1.x writes [[{"type":"get_attr","value":"password"}]];
		// newer versions wrap the path in {"value": [...], "type": ...}.
		if json.Unmarshal(p, &steps) != nil {
			var wrapped struct {
				Value json.RawMessage `json:"value"`
			}
			if json.Unmarshal(p, &wrapped) != nil || json.Unmarshal(wrapped.Value, &steps) != nil {
				continue
			}
		}
		if len(steps) == 0 || steps[0].Type != "get_attr" {
			continue
		}
		var name string
		if json.Unmarshal(steps[0].Value, &name) != nil {
			continue
		}
		switch name {
		case "arn":
			s.arn = true
		case "id":
			s.id = true
		}
	}
	return nil
}

type rawInstance struct {
	IndexKey   json.RawMessage `json:"index_key"`
	Attributes kept            `json:"attributes"`
	Sensitive  sensitive       `json:"sensitive_attributes"`
}

type rawResource struct {
	Module    string        `json:"module"`
	Mode      string        `json:"mode"`
	Type      string        `json:"type"`
	Name      string        `json:"name"`
	Instances []rawInstance `json:"instances"`
}

type rawState struct {
	Version          *int          `json:"version"`
	TerraformVersion string        `json:"terraform_version"`
	Serial           uint64        `json:"serial"`
	Lineage          string        `json:"lineage"`
	Resources        []rawResource `json:"resources"`
}

// Add parses one state and adds its resources. source names it in errors
// and telemetry (a path or s3:// URI, never content). accounts are the
// account ids the state covers; when empty they are derived from the ARNs
// in the state. A resource already indexed from an earlier state keeps its
// first address and the conflict is counted.
func (x *Index) Add(source string, r io.Reader, accounts []string) error {
	defer x.tel.since(cParseNS, x.tel.now())
	var st rawState
	dec := json.NewDecoder(r)
	if err := dec.Decode(&st); err != nil {
		x.tel.add(cStatesFailed, 1)
		// Decoder errors carry an offset or a Go type, never the value.
		return fmt.Errorf("%w: %s: %w", ErrFormat, source, err)
	}
	if st.Version == nil || *st.Version != FormatVersion {
		x.tel.add(cStatesFailed, 1)
		v := "missing"
		if st.Version != nil {
			v = strconv.Itoa(*st.Version)
		}
		return fmt.Errorf("%w: %s: state format version %s, want %d", ErrFormat, source, v, FormatVersion)
	}
	info := State{Source: source, Serial: st.Serial, Lineage: st.Lineage, TerraformVersion: st.TerraformVersion}
	id := len(x.states)
	derived := map[string]bool{}
	for i := range st.Resources {
		res := &st.Resources[i]
		x.tel.add(cResources, 1)
		switch {
		case res.Mode != "managed":
			x.tel.add(cSkippedData, uint64(len(res.Instances)))
			continue
		case !strings.HasPrefix(res.Type, "aws_"):
			x.tel.add(cSkippedNotAWS, uint64(len(res.Instances)))
			continue
		}
		for j := range res.Instances {
			in := &res.Instances[j]
			arn, rid := string(in.Attributes.ARN), string(in.Attributes.ID)
			if in.Sensitive.arn {
				arn = ""
				x.tel.add(cSensitiveDropped, 1)
			}
			if in.Sensitive.id {
				rid = ""
				x.tel.add(cSensitiveDropped, 1)
			}
			h := hit{address: address(res, in.IndexKey), state: id}
			indexed := false
			if key, ok := arnKey(arn); ok {
				indexed = true
				h.owner = ownerOfKey(key)
				if a := accountOfKey(key); a != "" && a != "aws" {
					derived[a] = true
				}
				x.put(x.byARN, key, h)
			}
			if rid != "" && idTypes[res.Type] {
				indexed = true
				k := res.Type + "\x00" + rid
				// One state may declare the same name in several accounts
				// (a role per account): keep one hit per state and account.
				if !slices.ContainsFunc(x.byTypeID[k], func(o hit) bool { return o.state == id && o.owner == h.owner }) {
					x.byTypeID[k] = append(x.byTypeID[k], h)
				}
			}
			if indexed {
				info.Instances++
				x.tel.add(cInstances, 1)
			} else {
				x.tel.add(cNoKey, 1)
			}
		}
	}
	if len(accounts) == 0 {
		for a := range derived {
			accounts = append(accounts, a)
		}
		info.AccountsDerived = true
	}
	info.Accounts = slices.Sorted(slices.Values(slices.Compact(slices.Sorted(slices.Values(accounts)))))
	for _, a := range info.Accounts {
		x.accounts[a] = true
	}
	x.states = append(x.states, info)
	x.tel.add(cStatesRead, 1)
	return nil
}

func (x *Index) put(m map[string]hit, key string, h hit) {
	if old, ok := m[key]; ok {
		if old.address != h.address {
			x.tel.add(cConflicts, 1)
		}
		return
	}
	m[key] = h
}

// address builds a resource instance's address: [module path.]type.name
// [index]. The module path is stored in state already in address form.
func address(res *rawResource, key json.RawMessage) string {
	var b strings.Builder
	if res.Module != "" {
		b.WriteString(res.Module)
		b.WriteByte('.')
	}
	b.WriteString(res.Type)
	b.WriteByte('.')
	b.WriteString(res.Name)
	key = bytes.TrimSpace(key)
	switch {
	case len(key) == 0 || string(key) == "null":
	case key[0] == '"':
		var s string
		if json.Unmarshal(key, &s) == nil {
			b.WriteString("[" + strconv.Quote(s) + "]")
		}
	default: // count index
		b.WriteString("[" + string(key) + "]")
	}
	return b.String()
}

// arnKey is the key an ARN is indexed and looked up by: the timeline's
// entity key of its name-only form.
func arnKey(arn string) (string, bool) {
	if arn == "" {
		return "", false
	}
	if nameOnly, _, iam := entitykey.SplitIAMPath(arn); iam {
		arn = nameOnly
	}
	k, err := entitykey.AWS(arn)
	return k, err == nil
}

// keyParts splits an entity key (aws:arn:partition:service:region:account:resource).
func keyParts(key string) (service, account, resource string) {
	p := strings.SplitN(key, ":", 7)
	if len(p) != 7 {
		return "", "", ""
	}
	return p[3], p[5], p[6]
}

func accountOfKey(key string) string { _, a, _ := keyParts(key); return a }

// ownerOfKey is "partition:account" of an entity key, or "" when the ARN
// names no account. Account ids are compared with their partition, so the
// same digits in another partition are another account.
func ownerOfKey(key string) string {
	p := strings.SplitN(key, ":", 7)
	if len(p) != 7 || p[5] == "" {
		return ""
	}
	return p[2] + ":" + p[5]
}

// idType says how to find a resource by Terraform type and id when its
// state has no arn: the ARN service, the resource prefix, the Terraform
// type, and how the id is spelled in state.
type idType struct {
	service, prefix, tfType string
	ids                     func(rest string) []string
}

func same(rest string) []string { return []string{rest} }

// idTypeTable covers the resource types CloudTrail rows name whose
// Terraform id is a plain identifier derivable from the ARN.
var idTypeTable = []idType{
	{"ec2", "security-group/", "aws_security_group", same},
	{"ec2", "instance/", "aws_instance", same},
	{"ec2", "volume/", "aws_ebs_volume", same},
	{"ec2", "snapshot/", "aws_ebs_snapshot", same},
	{"ec2", "vpc/", "aws_vpc", same},
	{"ec2", "subnet/", "aws_subnet", same},
	{"ec2", "vpc-flow-log/", "aws_flow_log", same},
	{"iam", "role/", "aws_iam_role", same},
	{"iam", "user/", "aws_iam_user", same},
	{"iam", "group/", "aws_iam_group", same},
	{"lambda", "function:", "aws_lambda_function", func(r string) []string { n, _, _ := strings.Cut(r, ":"); return []string{n} }},
	{"logs", "log-group:", "aws_cloudwatch_log_group", func(r string) []string { return []string{strings.TrimSuffix(r, ":*")} }},
	// A hierarchical parameter /a/b has the ARN parameter/a/b.
	{"ssm", "parameter/", "aws_ssm_parameter", func(r string) []string { return []string{"/" + r, r} }},
	{"cloudtrail", "trail/", "aws_cloudtrail", same},
	// A bucket ARN's resource is the bucket name; regional S3 resources
	// (access points and the like) have a "/" and are not buckets.
	{"s3", "", "aws_s3_bucket", func(r string) []string {
		if strings.Contains(r, "/") {
			return nil
		}
		return []string{r}
	}},
}

var idTypes = func() map[string]bool {
	m := map[string]bool{}
	for _, t := range idTypeTable {
		m[t.tfType] = true
	}
	return m
}()

// IDTypes lists the Terraform types matched by id when their state has no
// arn, for the docs: the ARN service and resource prefix, and the type.
func IDTypes() [][3]string {
	out := make([][3]string, 0, len(idTypeTable))
	for _, t := range idTypeTable {
		out = append(out, [3]string{t.service, t.prefix, t.tfType})
	}
	return out
}

// Lookup implements attrib.ManagedIndex. account is the account the change
// was made in; it decides coverage for an ARN without an account (an S3
// bucket). An ARN with an account is judged by its own account.
//
// Known is true only when a loaded state covers that account: a miss in a
// covered account is "not in code", anything else stays unknown.
func (x *Index) Lookup(account, arn string) attrib.Managed {
	x.tel.add(cLookups, 1)
	key, ok := arnKey(arn)
	if !ok {
		x.tel.add(cUnknown, 1)
		return attrib.Managed{}
	}
	service, acct, resource := keyParts(key)
	if acct == "" {
		acct = account
	}
	owner := ""
	if acct != "" {
		owner = strings.SplitN(key, ":", 4)[2] + ":" + acct
	}
	if h, ok := x.byARN[key]; ok {
		x.tel.add(cHits, 1)
		return attrib.Managed{Known: true, InCode: true, Address: h.address}
	}
	otherAccount := false
	for i := range idTypeTable {
		t := &idTypeTable[i]
		rest, ok := strings.CutPrefix(resource, t.prefix)
		if t.service != service || !ok || rest == "" {
			continue
		}
		for _, id := range t.ids(rest) {
			for _, h := range x.byTypeID[t.tfType+"\x00"+id] {
				if x.matches(h, owner, acct) {
					x.tel.add(cHitsByID, 1)
					return attrib.Managed{Known: true, InCode: true, Address: h.address}
				}
				if h.owner != "" {
					otherAccount = true
				}
			}
		}
		break
	}
	if otherAccount {
		x.tel.add(cOtherAccount, 1)
	}
	if acct != "" && x.accounts[acct] {
		x.tel.add(cMisses, 1)
		return attrib.Managed{Known: true}
	}
	x.tel.add(cUnknown, 1)
	return attrib.Managed{}
}

// matches reports whether a type+id hit may stand for a resource whose
// "partition:account" is owner (account acct). IAM names and bucket names
// repeat across accounts. When the hit's own ARN names an account, that
// partition and account must be the change's: a state covering several
// accounts says nothing about which of them holds this resource, and a
// change in an unknown account matches none of them. Only a hit with no
// account of its own (no arn in state, or an S3 bucket) falls back to
// whether its state covers acct.
func (x *Index) matches(h hit, owner, acct string) bool {
	if h.owner != "" {
		return h.owner == owner
	}
	if acct == "" {
		return true
	}
	return x.covers(h.state, acct)
}

// covers reports whether state i covers account acct.
func (x *Index) covers(i int, acct string) bool {
	if acct == "" {
		return true
	}
	return slices.Contains(x.states[i].Accounts, acct)
}
