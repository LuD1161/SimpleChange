package cli

import (
	"flag"
	"fmt"
	"time"

	"github.com/LuD1161/SimpleChange/internal/ingest"
	"github.com/LuD1161/SimpleChange/internal/store"
)

// sessionGraceUsage is the --session-grace help, shared by ingest and
// backfill.
const sessionGraceUsage = "how long an STS session that no stored change uses is kept after it expired, counted back from the newest event in the store; at the end of the run every other unused session is deleted (docs/adr/0015-prune-unused-sessions.md). A change whose record arrives later than this after its session expired stays unattributed, its caller ARN still shown. 0 takes retention.session_grace from the config file (default 24h)"

func sessionGraceFlag(fs *flag.FlagSet, p *time.Duration) {
	fs.DurationVar(p, "session-grace", 0, sessionGraceUsage)
}

// pruneSessions deletes the org's sessions no stored change can reach
// (store.PlanSessionPrune), once, at the end of a run that finished. It is
// off the per-record path. The store returns at once when no session
// expired a grace before the newest event, and runs its full pass only
// after the org gained store.DefaultSessionPruneGrowth of the sessions the
// last full pass kept (docs/adr/0015-prune-unused-sessions.md). While it
// runs, pr (nil when progress is off) prints that cleanup is running
// instead of a rate.
func (e *env) pruneSessions(c *common, flagGrace time.Duration, st store.Store, org string, pr *ingest.Progress) error {
	if flagGrace < 0 {
		return usageError{"--session-grace must not be negative"}
	}
	p, ok := st.(store.SessionPruner)
	if !ok {
		return nil
	}
	cfg, err := loadConfig(c.config)
	if err != nil {
		return err
	}
	grace := flagGrace
	if grace == 0 {
		grace = cfg.Retention.Grace()
	}
	end := pr.Phase("cleaning up sessions")
	began := time.Now()
	res, err := p.PruneSessions(e.ctx, org, store.SessionPruneOptions{Grace: grace, Growth: store.DefaultSessionPruneGrowth,
		MinExpired: cfg.Retention.MinExpired()})
	took := time.Since(began)
	if err != nil {
		end("failed")
		return fmt.Errorf("pruning unused sessions: %w", err)
	}
	if c.telemetry != "off" {
		e.sessionPrune = map[string]any{
			"grace_seconds": uint64(grace.Seconds()), "before": res.Before, "pruned": res.Pruned, "kept": res.Kept(),
			"kept_recent": res.KeptRecent, "kept_referenced": res.KeptReferenced, "kept_sso": res.KeptSSO,
			"kept_chain": res.KeptChain, "kept_roles": res.KeptRoles, "duration_us": uint64(took.Microseconds()),
			"skipped_nothing_expired": b2u(res.Skipped == store.PruneSkippedNothingExpired),
			"skipped_too_soon":        b2u(res.Skipped == store.PruneSkippedTooSoon),
			"skipped_few_expired":     b2u(res.Skipped == store.PruneSkippedFewExpired),
			"expired_estimate":        res.ExpiredEstimate,
			"interrupted":             b2u(res.Interrupted),
			"consecutive_interrupted": res.ConsecutiveInterrupted,
			"read_us":                 uint64(res.Timing.Read.Microseconds()),
			"delete_us":               uint64(res.Timing.Delete.Microseconds()),
			"delete_batches":          res.Timing.Batches,
			"path":                    res.Timing.Path,
			"path_retained":           res.Timing.PathRetained,
			"read_changes_us":         uint64(res.Timing.ReadChanges.Microseconds()),
			"read_recent_us":          uint64(res.Timing.ReadRecent.Microseconds()),
			"read_candidates_us":      uint64(res.Timing.ReadCandidates.Microseconds()),
			"candidates":              res.Timing.Candidates,
		}
	}
	switch res.Skipped {
	case store.PruneSkippedNothingExpired:
		end("nothing expired")
	case store.PruneSkippedTooSoon:
		end("too few new sessions since the last cleanup")
	case store.PruneSkippedFewExpired:
		end("too few expired sessions to clean up yet")
	default:
		end(fmt.Sprintf("removed %d of %d", res.Pruned, res.Before))
	}
	if res.Before > 0 {
		_, _ = fmt.Fprintf(e.stderr, "simple-change: kept %d of %d STS sessions (%d expired less than %s before the newest event, %d used by stored changes, %d Identity Center sign-ins, %d up their role chains, %d role markers); removed %d that no stored change uses, in %s\n",
			res.Kept(), res.Before, res.KeptRecent, grace, res.KeptReferenced, res.KeptSSO, res.KeptChain, res.KeptRoles, res.Pruned, took.Round(time.Millisecond))
	}
	if res.Interrupted {
		_, _ = fmt.Fprintf(e.stderr, "simple-change: session cleanup stopped early: another writer changed the store; the next run finishes it (%d in a row)\n", res.ConsecutiveInterrupted)
	}
	return nil
}

func b2u(b bool) uint64 {
	if b {
		return 1
	}
	return 0
}
