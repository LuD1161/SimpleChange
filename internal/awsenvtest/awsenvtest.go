// Package awsenvtest keeps tests that build real AWS SDK clients away from
// the developer's own AWS environment. Without it, a test inherits whatever
// the shell holds: AWS_PROFILE naming a profile the test's config file does
// not have fails the SDK's config load, and a service-specific endpoint
// (AWS_ENDPOINT_URL_S3) or role (AWS_ROLE_ARN) silently redirects the test's
// calls. Only tests import it.
package awsenvtest

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Isolate unsets, for the rest of the test, every AWS_ variable of the
// process environment, points the shared config and credentials files at
// files that do not exist in a fresh temporary directory, and turns off the
// EC2 instance metadata lookup. Set the variables the test needs after it.
// It uses t.Setenv, so the test must not run in parallel.
func Isolate(t testing.TB) {
	t.Helper()
	for _, kv := range os.Environ() {
		k, _, _ := strings.Cut(kv, "=")
		if strings.HasPrefix(k, "AWS_") {
			t.Setenv(k, "") // restores the developer's value after the test
			if err := os.Unsetenv(k); err != nil {
				t.Fatal(err)
			}
		}
	}
	dir := t.TempDir()
	t.Setenv("AWS_CONFIG_FILE", filepath.Join(dir, "no-aws-config"))
	t.Setenv("AWS_SHARED_CREDENTIALS_FILE", filepath.Join(dir, "no-aws-credentials"))
	t.Setenv("AWS_EC2_METADATA_DISABLED", "true")
}
