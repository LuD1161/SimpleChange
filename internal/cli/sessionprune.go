package cli

import (
	"flag"
	"fmt"
	"time"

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
// off the per-record path: one pass over the org's references.
func (e *env) pruneSessions(c *common, flagGrace time.Duration, st store.Store, org string) error {
	if flagGrace < 0 {
		return usageError{"--session-grace must not be negative"}
	}
	p, ok := st.(store.SessionPruner)
	if !ok {
		return nil
	}
	grace := flagGrace
	if grace == 0 {
		cfg, err := loadConfig(c.config)
		if err != nil {
			return err
		}
		grace = cfg.Retention.Grace()
	}
	began := time.Now()
	res, err := p.PruneSessions(e.ctx, org, store.SessionPruneOptions{Grace: grace})
	if err != nil {
		return fmt.Errorf("pruning unused sessions: %w", err)
	}
	if c.telemetry != "off" {
		e.sessionPrune = map[string]any{
			"grace_seconds": uint64(grace.Seconds()), "before": res.Before, "pruned": res.Pruned, "kept": res.Kept(),
			"kept_recent": res.KeptRecent, "kept_referenced": res.KeptReferenced, "kept_sso": res.KeptSSO,
			"kept_chain": res.KeptChain, "kept_roles": res.KeptRoles, "duration_us": uint64(time.Since(began).Microseconds()),
		}
	}
	if res.Before > 0 {
		_, _ = fmt.Fprintf(e.stderr, "simple-change: kept %d of %d STS sessions (%d expired less than %s before the newest event, %d used by stored changes, %d Identity Center sign-ins, %d up their role chains, %d role markers); removed %d that no stored change uses\n",
			res.Kept(), res.Before, res.KeptRecent, grace, res.KeptReferenced, res.KeptSSO, res.KeptChain, res.KeptRoles, res.Pruned)
	}
	return nil
}
