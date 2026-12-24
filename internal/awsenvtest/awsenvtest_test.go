package awsenvtest

import (
	"os"
	"strings"
	"testing"
)

func TestIsolateUnsetsTheDevelopersAWSVariables(t *testing.T) {
	t.Setenv("AWS_PROFILE", "developer-profile")
	t.Setenv("AWS_ENDPOINT_URL_S3", "https://s3.example.com")
	Isolate(t)
	for _, kv := range os.Environ() {
		k, v, _ := strings.Cut(kv, "=")
		if !strings.HasPrefix(k, "AWS_") {
			continue
		}
		switch k {
		case "AWS_CONFIG_FILE", "AWS_SHARED_CREDENTIALS_FILE":
			if _, err := os.Stat(v); !os.IsNotExist(err) {
				t.Fatalf("%s = %q exists", k, v)
			}
		case "AWS_EC2_METADATA_DISABLED":
			if v != "true" {
				t.Fatalf("%s = %q", k, v)
			}
		default:
			t.Fatalf("%s is still set", k)
		}
	}
}
