package store

import (
	"errors"
	"fmt"
	"strings"
	"time"
)

// Cursor is where a reader of one stream stopped, so an interrupted read
// resumes there instead of starting over.
type Cursor struct {
	OrgID  string
	Source string // the rows' source id, such as aws.cloudtrail
	Scope  string // Scope(account, region, event class)
	// Cursor is opaque to the store: a page token, a time window, or both
	// encoded as the reader likes.
	Cursor    string
	UpdatedAt time.Time
	// LastError is why the last read stopped; empty when it did not fail.
	LastError string
}

// Validate checks a cursor before it is saved.
func (c *Cursor) Validate() error {
	if c.OrgID == "" || c.Source == "" {
		return errors.New("cursor: org id and source are required")
	}
	p := strings.Split(c.Scope, "/")
	if len(p) != 3 {
		return fmt.Errorf("cursor: scope %q: want <account>/<region>/<event class>", c.Scope)
	}
	_, err := Scope(p[0], p[1], p[2])
	return err
}
