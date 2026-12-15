package server

import (
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"fmt"
	"net/http"
	"strings"
)

// Auth says which org a request acts for. Every read is scoped to that org:
// the store is queried with it, so another org's rows are never even looked
// at, and an id from another org is "not found" exactly like a made-up one.
//
// In the separate UI app the org comes from Studio's session; this server has two
// stand-ins: SingleOrg for a local install, and Tokens for several orgs.
type Auth interface {
	Org(r *http.Request) (string, error)
}

// ErrUnauthenticated is returned when a request carries no valid credential.
var ErrUnauthenticated = errors.New("unauthenticated")

// SingleOrg serves one org to every request. It is meant for a local
// install, where the server listens on the loopback interface only.
type SingleOrg string

// Org implements Auth.
func (s SingleOrg) Org(*http.Request) (string, error) { return string(s), nil }

// Tokens maps bearer tokens to orgs. Only SHA-256 digests of the tokens are
// kept, and they are compared in constant time.
type Tokens struct {
	entries []tokenEntry
}

type tokenEntry struct {
	digest [sha256.Size]byte
	org    string
}

// TokensEnv is the environment variable ParseTokens reads in the CLI.
const TokensEnv = "SIMPLE_CHANGE_API_TOKENS"

// ParseTokens reads "org=token,org=token". Tokens come from the environment,
// never from flags or files in the repo, so they stay out of shell history
// and process listings.
func ParseTokens(s string) (*Tokens, error) {
	t := &Tokens{}
	for _, part := range strings.Split(s, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		org, tok, ok := strings.Cut(part, "=")
		if !ok || org == "" || len(tok) < 16 {
			// The value is never echoed: it holds secrets.
			return nil, fmt.Errorf("%s: each entry must be org=token with a token of at least 16 characters", TokensEnv)
		}
		t.entries = append(t.entries, tokenEntry{digest: sha256.Sum256([]byte(tok)), org: org})
	}
	if len(t.entries) == 0 {
		return nil, fmt.Errorf("%s holds no tokens", TokensEnv)
	}
	return t, nil
}

// Org implements Auth.
func (t *Tokens) Org(r *http.Request) (string, error) {
	h := r.Header.Get("Authorization")
	tok, ok := strings.CutPrefix(h, "Bearer ")
	if !ok || tok == "" {
		return "", ErrUnauthenticated
	}
	d := sha256.Sum256([]byte(tok))
	org := ""
	for _, e := range t.entries {
		if subtle.ConstantTimeCompare(d[:], e.digest[:]) == 1 {
			org = e.org
		}
	}
	if org == "" {
		return "", ErrUnauthenticated
	}
	return org, nil
}
