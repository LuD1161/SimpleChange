package entitykey

import (
	"errors"
	"math/rand"
	"regexp"
	"strings"
	"testing"
)

// schemaPattern is the entity_key pattern for the two prefixes this package builds.
var schemaPattern = regexp.MustCompile(`^(aws|person):\S+$`)

const uuid = "0192f3a4-aaaa-7000-8000-00000000000a"

type tc struct {
	name, in, want string // want == "" means the input must be refused
}

func runAWS(t *testing.T, cases []tc) {
	t.Helper()
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got, err := AWS(c.in)
			if c.want == "" {
				if err == nil || !errors.Is(err, ErrInvalid) {
					t.Fatalf("AWS(%q) = %q, %v; want ErrInvalid", c.in, got, err)
				}
				return
			}
			if err != nil {
				t.Fatalf("AWS(%q): %v", c.in, err)
			}
			if got != c.want {
				t.Fatalf("AWS(%q) = %q, want %q", c.in, got, c.want)
			}
			if !schemaPattern.MatchString(got) {
				t.Fatalf("key %q does not match %s", got, schemaPattern)
			}
		})
	}
}

func TestAWS(t *testing.T) {
	runAWS(t, []tc{
		{"plain iam role", "arn:aws:iam::111111111111:role/Deploy", "aws:arn:aws:iam::111111111111:role/Deploy"},
		{"iam role with path keeps case", "arn:aws:iam::111111111111:role/Team/Sub/Deploy", "aws:arn:aws:iam::111111111111:role/Team/Sub/Deploy"},
		{"iam with a region is made region-less", "arn:aws:iam:us-east-1:111111111111:user/Alice", "aws:arn:aws:iam::111111111111:user/Alice"},
		{"iam managed policy", "arn:aws:iam::aws:policy/ReadOnlyAccess", "aws:arn:aws:iam::aws:policy/ReadOnlyAccess"},
		{"iam without account", "arn:aws:iam:::role/Deploy", ""},
		{"organizations region dropped", "arn:aws:organizations:us-east-1:111111111111:account/o-exampleorg/111111111111", "aws:arn:aws:organizations::111111111111:account/o-exampleorg/111111111111"},
		{"service and region lowercased", "arn:aws:EC2:US-EAST-1:111111111111:instance/i-0AbC", "aws:arn:aws:ec2:us-east-1:111111111111:instance/i-0AbC"},
		{"resource case preserved", "arn:aws:lambda:eu-west-1:111111111111:function:MyFunc", "aws:arn:aws:lambda:eu-west-1:111111111111:function:MyFunc"},
		{"resource with colons", "arn:aws:logs:us-east-1:111111111111:log-group:/aws/lambda/x:*", ""}, // wildcard
		{"resource with colons ok", "arn:aws:logs:us-east-1:111111111111:log-group:/aws/lambda/x", "aws:arn:aws:logs:us-east-1:111111111111:log-group:/aws/lambda/x"},
		{"surrounding whitespace trimmed", "  arn:aws:iam::111111111111:role/Deploy\n", "aws:arn:aws:iam::111111111111:role/Deploy"},
		{"partition cn", "arn:aws-cn:ec2:cn-north-1:111111111111:vpc/vpc-1", "aws:arn:aws-cn:ec2:cn-north-1:111111111111:vpc/vpc-1"},
		{"partition us-gov", "arn:aws-us-gov:iam::111111111111:role/Deploy", "aws:arn:aws-us-gov:iam::111111111111:role/Deploy"},
		{"partition us-gov region", "arn:aws-us-gov:ec2:us-gov-west-1:111111111111:instance/i-1", "aws:arn:aws-us-gov:ec2:us-gov-west-1:111111111111:instance/i-1"},
		{"partition iso", "arn:aws-iso:ec2:us-iso-east-1:111111111111:instance/i-1", "aws:arn:aws-iso:ec2:us-iso-east-1:111111111111:instance/i-1"},
		{"unknown partition", "arn:azure:iam::111111111111:role/x", ""},
		{"uppercase partition is not folded", "arn:AWS:iam::111111111111:role/x", ""},
		{"uppercase arn literal", "ARN:aws:iam::111111111111:role/x", ""},
		{"s3 bucket", "arn:aws:s3:::example-bucket", "aws:arn:aws:s3:::example-bucket"},
		{"s3 account setting keeps its account", "arn:aws:s3::111111111111:account-public-access-block", "aws:arn:aws:s3::111111111111:account-public-access-block"},
		{"s3 bucket of that name stays a bucket", "arn:aws:s3:::account-public-access-block/key", "aws:arn:aws:s3:::account-public-access-block"},
		{"s3 object to bucket", "arn:aws:s3:::example-bucket/path/to/Object.txt", "aws:arn:aws:s3:::example-bucket"},
		{"s3 object with colon in key", "arn:aws:s3:::example-bucket/a:b/c", "aws:arn:aws:s3:::example-bucket"},
		{"s3 object key with wildcard still reduces", "arn:aws:s3:::example-bucket/logs/*", "aws:arn:aws:s3:::example-bucket"},
		{"s3 trailing slash", "arn:aws:s3:::example-bucket/", "aws:arn:aws:s3:::example-bucket"},
		{"s3 bucket with region and account filled in", "arn:aws:s3:us-east-1:111111111111:example-bucket", "aws:arn:aws:s3:::example-bucket"},
		{"s3 legacy uppercase bucket preserved", "arn:aws:s3:::Legacy_Bucket/key", "aws:arn:aws:s3:::Legacy_Bucket"},
		{"s3 gov bucket", "arn:aws-us-gov:s3:::example-bucket/k", "aws:arn:aws-us-gov:s3:::example-bucket"},
		{"s3 wildcard bucket", "arn:aws:s3:::*", ""},
		{"s3 empty bucket with key", "arn:aws:s3:::/key", ""},
		{"s3 empty access point name", "arn:aws:s3:us-west-2:111111111111:accesspoint//x", ""},
		{"s3 empty resource", "arn:aws:s3:::", ""},
		{"s3 access point", "arn:aws:s3:us-west-2:111111111111:accesspoint/example-ap", "aws:arn:aws:s3:us-west-2:111111111111:accesspoint/example-ap"},
		{"s3 access point object", "arn:aws:s3:us-west-2:111111111111:accesspoint/example-ap/object/k", "aws:arn:aws:s3:us-west-2:111111111111:accesspoint/example-ap"},
		{"s3 job keeps region and account", "arn:aws:s3:us-west-2:111111111111:job/job-1", "aws:arn:aws:s3:us-west-2:111111111111:job/job-1"},
		{"too few fields", "arn:aws:iam::111111111111", ""},
		{"empty", "", ""},
		{"not an arn", "example-bucket", ""},
		{"empty resource", "arn:aws:ec2:us-east-1:111111111111:", ""},
		{"empty service", "arn:aws::us-east-1:111111111111:x", ""},
		{"bad service chars", "arn:aws:e_c2:us-east-1:111111111111:x", ""},
		{"bad region", "arn:aws:ec2:useast1:111111111111:x", ""},
		{"bad region empty segment", "arn:aws:ec2:us--1:111111111111:x", ""},
		{"bad region trailing", "arn:aws:ec2:us-east-x:111111111111:x", ""},
		{"short account", "arn:aws:ec2:us-east-1:1111:x", ""},
		{"letters in account", "arn:aws:ec2:us-east-1:11111111111a:x", ""},
		{"empty account allowed for ami", "arn:aws:ec2:us-east-1::image/ami-0abc", "aws:arn:aws:ec2:us-east-1::image/ami-0abc"},
		{"wildcard resource", "arn:aws:ec2:us-east-1:111111111111:instance/*", ""},
		{"wildcard question", "arn:aws:ec2:us-east-1:111111111111:instance/i-?", ""},
		{"wildcard account", "arn:aws:ec2:us-east-1:*:instance/i-1", ""},
		{"internal whitespace", "arn:aws:ec2:us-east-1:111111111111:instance/i 1", ""},
		{"control char", "arn:aws:ec2:us-east-1:111111111111:instance/i\x7f1", ""},
	})
}

func TestPerson(t *testing.T) {
	cases := []tc{
		{"person", uuid, "person:" + uuid},
		{"person upper", strings.ToUpper(uuid), "person:" + uuid},
		{"person email", "alice@example.com", ""},
		{"person empty", "", ""},
		{"person non-hex", "0192f3a4-aaaa-7000-8000-00000000000g", ""},
		{"person no hyphens", strings.ReplaceAll(uuid, "-", ""), ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got, err := Person(c.in)
			if c.want == "" {
				if !errors.Is(err, ErrInvalid) {
					t.Fatalf("Person(%q) = %q, %v; want ErrInvalid", c.in, got, err)
				}
				return
			}
			if err != nil || got != c.want {
				t.Fatalf("Person(%q) = %q, %v; want %q", c.in, got, err, c.want)
			}
		})
	}
}

func TestSameResourceSameKey(t *testing.T) {
	rng := rand.New(rand.NewSource(1)) // fixed seed: reproducible
	pick := func(xs ...string) string { return xs[rng.Intn(len(xs))] }
	mixCase := func(s string) string {
		b := []byte(s)
		for i := range b {
			if rng.Intn(2) == 0 {
				b[i] = []byte(strings.ToUpper(string(b[i])))[0]
			}
		}
		return string(b)
	}
	const n = 2000
	for i := 0; i < n; i++ {
		// S3: object ARNs at any depth, with or without region/account, all one bucket.
		bucket := pick("example-bucket", "logs-111111111111", "a.b.c")
		keyPart := pick("", "/", "/a", "/a/b/c.txt", "/Weird Key", "/x:y")
		region, acct := pick("", "us-east-1"), pick("", "111111111111")
		if region == "" {
			acct = ""
		}
		part := pick("aws", "aws-cn", "aws-us-gov")
		a1 := mustAWS(t, "arn:"+part+":s3:::"+bucket)
		a2 := mustAWS(t, "arn:"+part+":s3:"+region+":"+acct+":"+bucket+keyPart)
		a3 := mustAWS(t, " arn:"+part+":S3:::"+bucket+keyPart+" ")
		if a1 != a2 || a1 != a3 {
			t.Fatalf("s3 spellings differ: %q %q %q", a1, a2, a3)
		}
		// IAM: any region, mixed-case service, same resource.
		name := pick("Deploy", "role/x", "user/Alice")
		b1 := mustAWS(t, "arn:"+part+":iam::111111111111:"+name)
		b2 := mustAWS(t, "arn:"+part+":"+mixCase("iam")+":"+pick("us-east-1", "eu-west-1", "")+":111111111111:"+name)
		if b1 != b2 {
			t.Fatalf("iam spellings differ: %q %q", b1, b2)
		}
		// Regional service: case of service and region does not matter.
		reg := pick("us-east-1", "eu-west-2", "ap-southeast-1")
		c1 := mustAWS(t, "arn:aws:ec2:"+reg+":111111111111:instance/i-0Ab")
		c2 := mustAWS(t, "arn:aws:"+mixCase("ec2")+":"+mixCase(reg)+":111111111111:instance/i-0Ab")
		if c1 != c2 {
			t.Fatalf("ec2 spellings differ: %q %q", c1, c2)
		}
		// Idempotence: building from a key's ARN gives the key back.
		if again := mustAWS(t, strings.TrimPrefix(a2, "aws:")); again != a2 {
			t.Fatalf("not idempotent: %q -> %q", a2, again)
		}
		// Person: case of hex does not matter.
		u := uuid
		if p1, p2 := must(t)(Person(u)), must(t)(Person(mixCase(u))); p1 != p2 {
			t.Fatalf("person: %q %q", p1, p2)
		}
	}
}

func mustAWS(t testing.TB, arn string) string {
	t.Helper()
	return must(t)(AWS(arn))
}

// must adapts a (string, error) constructor result to a plain string.
func must(t testing.TB) func(string, error) string {
	return func(s string, err error) string {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
}

func TestStats(t *testing.T) {
	before := ReadStats()
	_, _ = AWS("arn:aws:iam::111111111111:role/x")
	_, _ = AWS("nope")
	after := ReadStats()
	if after.Built != before.Built+1 || after.Rejected != before.Rejected+1 {
		t.Fatalf("stats %+v -> %+v", before, after)
	}
}

func FuzzAWS(f *testing.F) {
	for _, s := range []string{
		"arn:aws:iam::111111111111:role/Deploy",
		"arn:aws:s3:::example-bucket/key",
		"arn:aws-us-gov:ec2:us-gov-west-1:111111111111:instance/i-1",
		"arn:aws:s3:us-west-2:111111111111:accesspoint/ap/object/k",
		"arn:aws:iam:us-east-1:111111111111:user/A",
		"", "arn", "arn:::::", "arn:aws:s3:::/x", "arn:aws:s3:::*", "arn:aws:ec2:US-EAST-1:111111111111:x\n",
	} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, arn string) {
		key, err := AWS(arn)
		if err != nil {
			if !errors.Is(err, ErrInvalid) {
				t.Fatalf("error does not wrap ErrInvalid: %v", err)
			}
			return
		}
		// Any accepted input yields a schema-valid key, and normalising is idempotent.
		if !schemaPattern.MatchString(key) {
			t.Fatalf("AWS(%q) = %q does not match the schema pattern", arn, key)
		}
		again, err := AWS(strings.TrimPrefix(key, "aws:"))
		if err != nil || again != key {
			t.Fatalf("not idempotent: %q -> %q, %v", key, again, err)
		}
	})
}

var sink string

func BenchmarkAWS(b *testing.B) {
	for _, bc := range []struct{ name, arn string }{
		{"iam_already_canonical", "arn:aws:iam::111111111111:role/Team/Deploy"},
		{"iam_with_region", "arn:aws:iam:us-east-1:111111111111:role/Team/Deploy"},
		{"s3_object", "arn:aws:s3:::example-bucket/path/to/some/object.txt"},
		{"mixed_case_ec2", "arn:aws:EC2:US-EAST-1:111111111111:instance/i-0abc123def456"},
	} {
		b.Run(bc.name, func(b *testing.B) {
			b.ReportAllocs()
			for i := 0; i < b.N; i++ {
				sink, _ = AWS(bc.arn)
			}
		})
	}
}

// BenchmarkCounterOnly measures the telemetry cost in isolation: the two atomic
// adds a call makes, so it can be compared with BenchmarkAWS.
func BenchmarkCounterOnly(b *testing.B) {
	for i := 0; i < b.N; i++ {
		built.Add(1)
	}
}
