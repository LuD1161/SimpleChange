package pgstore

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

func TestRedactURL(t *testing.T) {
	for in, want := range map[string]string{
		"postgres://app:s3cr%40t@db.example.com:5432/sc?sslmode=require": "postgres://app:xxxxx@db.example.com:5432/sc?sslmode=require",
		"postgres://app@db.example.com/sc":                               "postgres://app@db.example.com/sc",
		"postgres://db.example.com/sc?user=app&password=hunter2":         "postgres://db.example.com/sc?user=app&password=xxxxx",
		"host=db.example.com user=app password=hunter2 dbname=sc":        "host=db.example.com user=app password=xxxxx dbname=sc",
		"host=db.example.com password='a b c' dbname=sc":                 "host=db.example.com password=xxxxx dbname=sc",
		"": "",
	} {
		if got := RedactURL(in); got != want {
			t.Errorf("RedactURL(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestRedactErr(t *testing.T) {
	raw := "postgres://app:p%40ss-word-123@db.example.com/sc"
	cause := errors.New("cannot reach " + raw + " (password p@ss-word-123, escaped p%40ss-word-123)")
	err := redactErr(cause, raw)
	msg := err.Error()
	for _, leak := range []string{"p@ss-word-123", "p%40ss-word-123"} {
		if strings.Contains(msg, leak) {
			t.Errorf("message leaks %q: %s", leak, msg)
		}
	}
	if !strings.Contains(msg, "postgres://app:xxxxx@db.example.com/sc") {
		t.Errorf("message lost the redacted URL: %s", msg)
	}
	if !errors.Is(err, cause) {
		t.Error("redaction broke errors.Is")
	}
	if redactErr(nil, raw) != nil {
		t.Error("nil error")
	}
	kv := redactErr(errors.New("bad: host=h password=topsecret"), "host=h password=topsecret")
	if strings.Contains(kv.Error(), "topsecret") {
		t.Errorf("key=value leak: %v", kv)
	}
}

// Neither a URL that does not parse nor one whose server refuses the
// connection may put its password in the error.
func TestOpenErrorsHidePassword(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	for _, raw := range []string{
		"postgres://app:hunter2-secret@127.0.0.1:1/sc?connect_timeout=2",
		"postgres://app:hunter2-secret@127.0.0.1:1/sc?sslmode=nonsense",
		"postgres://app:hunter2-secret@[::1/sc",
		"host=127.0.0.1 port=notaport user=app password=hunter2-secret",
	} {
		_, err := Open(ctx, raw, Options{ConnectTimeout: 2 * time.Second, MaxConns: 1})
		if err == nil {
			t.Errorf("%s: opened", RedactURL(raw))
			continue
		}
		if strings.Contains(err.Error(), "hunter2-secret") {
			t.Errorf("error leaks the password: %v", err)
		}
	}
}

func TestResolveURL(t *testing.T) {
	env := func(v string) func(string) string {
		return func(k string) string {
			if k == URLEnv {
				return v
			}
			return ""
		}
	}
	if u, err := ResolveURL("", env("postgres://env")); err != nil || u != "postgres://env" {
		t.Errorf("env: %q %v", u, err)
	}
	if u, err := ResolveURL("postgres://flag", env("postgres://env")); err != nil || u != "postgres://flag" {
		t.Errorf("flag: %q %v", u, err)
	}
	if _, err := ResolveURL("", env("")); !errors.Is(err, ErrNoURL) {
		t.Errorf("none: %v", err)
	}
}

func TestTelemetryNil(t *testing.T) {
	var tel *Telemetry
	tel.cursorSave("x", false)
	if tel.Snapshot() != nil {
		t.Error("nil snapshot")
	}
	if len(TelemetryFields()) == 0 {
		t.Error("no fields")
	}
	if baseName("a/b.sql") != "b.sql" || baseName("b.sql") != "b.sql" {
		t.Error("baseName")
	}
}
