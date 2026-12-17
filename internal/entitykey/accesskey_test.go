package entitykey

import (
	"errors"
	"testing"
)

func TestAccessKey(t *testing.T) {
	for in, want := range map[string]string{
		"AKIAEXAMPLECAROL0001":    "aws:AKIAEXAMPLECAROL0001",
		" AKIAEXAMPLECAROL0001\n": "aws:AKIAEXAMPLECAROL0001",
		"AKIA_EXAMPLE_lower_0001": "aws:AKIA_EXAMPLE_lower_0001",
		"AKIAEXAMPLE":             "", // shorter than the API's 16
		"AKIAEXAMPLE-CAROL0001":   "",
		"arn:aws:iam::1:user/x":   "",
		"AKIAEXAMPLECAROL0001 x":  "",
		"":                        "",
	} {
		got, err := AccessKey(in)
		if want == "" {
			if !errors.Is(err, ErrInvalid) {
				t.Errorf("AccessKey(%q) = %q, %v; want ErrInvalid", in, got, err)
			}
			continue
		}
		if err != nil || got != want || !schemaPattern.MatchString(got) {
			t.Errorf("AccessKey(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
}
