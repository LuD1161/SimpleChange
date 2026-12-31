package store

import (
	"context"
	"errors"
	"time"
)

// ManualActors are the manual rows of ADR-0022 section 5: a person's
// statement that a principal, over a time range, was a given actor. The
// store only keeps them, append-only: rows are never updated or deleted, and
// a revoke records who revoked the row and when. Package attrib applies them
// when it reads an answer; setting or revoking one reopens nothing. Kept only
// by a database store, like Answers; the conformance suite is
// storetest.RunManualActors.
type ManualActors interface {
	// PutManualActor stores a new row of org and returns its id, which is
	// greater than every id the store returned before. ID, Revoked fields
	// are ignored.
	PutManualActor(ctx context.Context, org string, m ManualActor) (int64, error)
	// RevokeManualActor records that by revoked row id of org at at. A row
	// that does not exist, belongs to another org or is already revoked
	// fails with ErrManualActorNotFound or ErrManualActorRevoked and
	// changes nothing.
	RevokeManualActor(ctx context.Context, org string, id int64, by string, at time.Time) error
	// ManualActors returns org's rows in id order: every row with all set,
	// else only the rows not revoked.
	ManualActors(ctx context.Context, org string, all bool) ([]ManualActor, error)
}

// ErrManualActorNotFound means no row of the org has the id.
var ErrManualActorNotFound = errors.New("store: no manual actor row with that id")

// ErrManualActorRevoked means the row was already revoked.
var ErrManualActorRevoked = errors.New("store: the manual actor row is already revoked")

// ManualActor is one manual row.
type ManualActor struct {
	ID int64
	// Principal is what the row names: an IAM user ARN, a role ARN, a
	// session ARN, an access key ID or an account ID, as given.
	Principal string
	// PrincipalKind is attrib's name for the kind of Principal.
	PrincipalKind string
	// ActorKind and ActorID are the actor the row states.
	ActorKind string
	ActorID   string
	// From and To bound the range, From inclusive, To exclusive; a zero
	// time is no bound.
	From, To time.Time
	Reason   string
	SetBy    string
	SetAt    time.Time
	// RevokedBy is empty while the row is in force.
	RevokedBy string
	RevokedAt time.Time
}
