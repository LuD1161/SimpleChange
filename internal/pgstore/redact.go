package pgstore

import (
	"net/url"
	"regexp"
	"strings"
)

// redacted replaces a password wherever one would be shown.
const redacted = "xxxxx"

// kvPassword matches a password in a key=value connection string or a URL
// query: password=secret, password='a secret', ?password=secret&...
var kvPassword = regexp.MustCompile(`(?i)(password\s*=\s*)('(?:[^'\\]|\\.)*'|[^\s&]+)`)

// RedactURL returns the database URL with its password replaced, safe to
// print. It handles the URL form (postgres://user:pw@host/db), a password
// query parameter, and the key=value form (host=h password=pw).
func RedactURL(raw string) string {
	if u, err := url.Parse(raw); err == nil && u.Scheme != "" && u.User != nil {
		if _, ok := u.User.Password(); ok {
			u.User = url.UserPassword(u.User.Username(), redacted)
		}
		// u.String escapes the placeholder's characters; none need it.
		raw = u.String()
	}
	return kvPassword.ReplaceAllString(raw, "${1}"+redacted)
}

// passwords lists every password raw carries, in each form RedactURL knows.
func passwords(raw string) []string {
	var out []string
	if u, err := url.Parse(raw); err == nil && u.User != nil {
		if pw, ok := u.User.Password(); ok && pw != "" {
			out = append(out, pw)
			// the escaped form appears in messages that quote the URL
			if esc := url.UserPassword("", pw).String(); len(esc) > 2 {
				out = append(out, strings.TrimPrefix(esc, ":"))
			}
		}
	}
	for _, m := range kvPassword.FindAllStringSubmatch(raw, -1) {
		v := strings.Trim(m[2], "'")
		if v != "" {
			out = append(out, v)
			if q, err := url.QueryUnescape(v); err == nil && q != v {
				out = append(out, q)
			}
		}
	}
	return out
}

// redactedError carries an error whose message had the database password
// removed. Unwrap keeps errors.Is and errors.As working on the cause; the
// cause's own message is never shown by this package.
type redactedError struct {
	msg   string
	cause error
}

func (e *redactedError) Error() string { return e.msg }
func (e *redactedError) Unwrap() error { return e.cause }

// redactErr returns err with the URL and every password in it replaced.
func redactErr(err error, raw string) error {
	if err == nil {
		return nil
	}
	msg := err.Error()
	if raw != "" {
		msg = strings.ReplaceAll(msg, raw, RedactURL(raw))
	}
	for _, pw := range passwords(raw) {
		msg = strings.ReplaceAll(msg, pw, redacted)
	}
	msg = kvPassword.ReplaceAllString(msg, "${1}"+redacted)
	return &redactedError{msg: msg, cause: err}
}
