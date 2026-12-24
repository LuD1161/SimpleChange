package normalize

import (
	"github.com/LuD1161/SimpleChange/internal/cloudtrail"
	"github.com/LuD1161/SimpleChange/internal/timeline"
)

// Reasons a write record produced no timeline row (DropReason). Each is
// stored with the event (store.Dropped) and shown on the Unexplained page,
// docs/adr/0012.
const (
	// DropFailed: the call failed (the record has an errorCode), so it
	// changed nothing, and no rule makes a row for this failure.
	DropFailed = "failed"
	// DropReadOnlyUnknown: the call has no rule and the record has no
	// readOnly flag (older CloudTrail records), so it is not presumed to
	// be a write and no no-rule row is kept.
	DropReadOnlyUnknown = "readonly_unknown"
	// DropServiceEvent: an AWS service event (eventType AwsServiceEvent)
	// with no rule: AWS acted, not a caller.
	DropServiceEvent = "aws_service_event"
	// DropNoRow: a successful write from which no row could be built: a
	// rule lists the call but a condition excluded this record (an S3
	// Control call on something other than a bucket) or a field it reads
	// was missing, and no no-rule row could be kept in its place.
	DropNoRow = "no_row_built"
	// DropNoRuleOff: the call has no rule and the rule set keeps no
	// no-rule rows (it does not declare the no_rule entity type).
	DropNoRuleOff = "no_rule_rows_off"
)

// DropReasons lists every reason, in the order the page shows them.
var DropReasons = []string{DropFailed, DropReadOnlyUnknown, DropServiceEvent, DropNoRow, DropNoRuleOff}

// DropReason says why a record that Normalize returned res and rows for is
// a write that produced no row, or "" when it is not one: it made rows, it
// is a read or a call the rule set lists as not a change, it is on the
// reviewed ignore list, or it is a data event. Data events (object reads
// and writes, function invokes) are not configuration and arrive in a
// volume that would swamp the store; they were never changes (ADR-0011)
// and are left out here too, which the page says.
func (n *Normalizer) DropReason(rec *cloudtrail.Record, res Result, rows []timeline.Row) string {
	switch {
	case res == ReadOnly || res == NotChange || res == Ignored:
		return ""
	case res.Writes() && len(rows) > 0:
		return ""
	case rec.EventClass() == "data":
		return ""
	case rec.ErrorCode != "":
		return DropFailed
	case res == Change:
		return DropNoRow
	case rec.ReadOnly == nil:
		return DropReadOnlyUnknown
	case rec.EventType == "AwsServiceEvent":
		return DropServiceEvent
	case !n.Rules.KeepsNoRule():
		return DropNoRuleOff
	}
	// A successful management write with no rule and readOnly false is
	// kept as a no-rule row whenever the rule set keeps them; one that
	// reaches here had no account or region to name a subject with.
	return DropNoRow
}
