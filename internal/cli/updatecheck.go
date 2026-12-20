package cli

import (
	"os"
	"runtime"

	"github.com/LuD1161/SimpleChange/internal/config"
	"github.com/LuD1161/SimpleChange/internal/telemetry"
	updatecheck "github.com/LuD1161/SimpleChange/internal/update"
)

// updateCacheDir and updateGetenv are swapped by tests.
var (
	updateCacheDir = updatecheck.DefaultCacheDir
	updateGetenv   = os.Getenv
)

// startUpdateCheck starts the background update check (internal/update,
// ADR-0007) for a working command, unless the build has no endpoint, the
// environment turns it off, or the command's config file says
// "update_check": false. version and help return before this is reached.
// It returns nil when nothing was started.
//
// Exit behaviour: run calls Finish after the command returns. Finish waits
// only while the check is within its one-second timeout, counted from the
// start of the run, so a command longer than a second is not held at all.
func startUpdateCheck(e *env, c *common) *updatecheck.Pending {
	if updatecheck.Endpoint == "" || updatecheck.DisabledByEnv(updateGetenv) {
		return nil
	}
	if !config.UpdateCheckAllowed(c.config, c.config != config.Default) {
		return nil
	}
	return updatecheck.Run(e.ctx, updatecheck.Options{
		Endpoint: updatecheck.Endpoint,
		Version:  telemetry.BuildVersion(),
		GOOS:     runtime.GOOS,
		GOARCH:   runtime.GOARCH,
		CacheDir: updateCacheDir(),
		Getenv:   updateGetenv,
		Stderr:   e.stderr,
	})
}
