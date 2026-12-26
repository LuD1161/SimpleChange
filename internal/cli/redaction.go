package cli

import (
	"flag"
	"fmt"
	"os"
	"path/filepath"

	"github.com/LuD1161/SimpleChange/internal/secret"
)

// noRedactUsage is the --no-redact help, shared by ingest and store-mode
// backfill.
const noRedactUsage = "store every value as the record logged it, secrets included, in rows and raw record copies: for a store meant to hold secrets, such as a search for leaked credentials or a full audit copy. Rows and copies written so are marked unredacted, and the pages and timeline raw say so. Config key redaction.disabled does the same for every run (docs/secret-hints.md)"

func noRedactFlag(fs *flag.FlagSet, p *bool) {
	fs.BoolVar(p, "no-redact", false, noRedactUsage)
}

// noRedactWarning is printed on stderr by every run that stores values
// unredacted, so it is never a surprise in a log.
const noRedactWarning = "simple-change: WARNING: redaction is off (--no-redact or redaction.disabled): secrets in the records read are stored as logged, in rows and raw record copies; anyone who can read the store can read them\n"

// hinter returns how this run stores values that may be secrets: hinted
// with the fingerprint key (the default), or, when --no-redact is given or
// the config file sets redaction.disabled, verbatim, with a warning on
// stderr. The key is loaded (or created) only when it is used: it lives
// beside the state, never in it (env SIMPLE_CHANGE_FP_KEY, else the state
// directory), so ingest and backfill on one store share it.
func (e *env) hinter(c *common, noRedact bool) (*secret.Hinter, error) {
	if !noRedact {
		cfg, err := loadConfig(c.config)
		if err != nil {
			return nil, err
		}
		noRedact = cfg.Redaction.Disabled
	}
	if !noRedact {
		key, err := secret.LoadKey(filepath.Dir(c.state), os.Getenv)
		if err != nil {
			return nil, err
		}
		return secret.NewHinter(key), nil
	}
	e.redactionOff = true
	_, _ = fmt.Fprint(e.stderr, noRedactWarning)
	return secret.NewVerbatim(nil), nil
}
