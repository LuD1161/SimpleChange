package store

import "context"

// Reopens are the deletion records of ADR-0022 section 4: an input removed
// from the store that a stored answer may have read, written as the links it
// carried with a fresh ingest sequence number. A record is an input change
// like a stored session: the next attribution run looks each link up in the
// answers' link index and recomputes what it finds, so no command prints an
// answer computed from an input that is gone.
//
// Session cleanup writes one for every deleted session whose links a stored
// answer recorded (a check: its rules keep every session a stored change can
// read, so the count is expected to stay 0), and retention writes the IAM
// user links of the users whose rows it deletes (their owner tags can move).
// Kept only by a database store, like Answers; the conformance suite is
// storetest.RunReopens.
type Reopens interface {
	// PutReopens writes links as deletion records of org in one write
	// transaction that takes one new ingest sequence number (on Postgres
	// under the org's ingest lock, ADR-0022 section 1), so TopSeq rises
	// and a run whose mark is below it sees them. Writing no link writes
	// nothing and takes no number.
	PutReopens(ctx context.Context, org string, links []Link) error
	// ChangedReopens calls fn with the link of each of org's deletion
	// records whose sequence number is in (after, upTo], in no particular
	// order; a link written twice is reported twice.
	ChangedReopens(ctx context.Context, org string, after, upTo int64, fn func(l Link) error) error
}
