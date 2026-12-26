package cli

import (
	"context"
	"flag"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"time"

	"github.com/LuD1161/SimpleChange/internal/config"
	"github.com/LuD1161/SimpleChange/internal/normalize"
	"github.com/LuD1161/SimpleChange/internal/rawsource"
	"github.com/LuD1161/SimpleChange/internal/secret"
	"github.com/LuD1161/SimpleChange/internal/store"
)

// rawFlags say what ingest and store-mode backfill keep of each change's
// CloudTrail record (ADR-0017).
type rawFlags struct {
	raw    string
	logsAt string
	// noFile counts the records kept that came from no file.
	noFile atomic.Uint64
}

func (r *rawFlags) registerRaw(fs *flag.FlagSet) {
	fs.StringVar(&r.raw, "raw", "", "what to keep of each change's CloudTrail record. pointer: the source IP, user agent and main request fields, plus where the full record is, which is read back from the log file when someone opens it. copy: the full record as well, for piped input, offline use or logs that are deleted early. Secrets are replaced in both. Empty takes raw_records.mode from the config file (default pointer)")
	fs.StringVar(&r.logsAt, "logs-at", "", "DIR=s3://bucket/prefix: the files under DIR are copies of the objects under that S3 prefix, so point each record at S3 instead of the local copy (docs/adr/0017-record-summary-and-pointer.md)")
}

// apply sets what n keeps, from the flags and the config file at path.
func (r *rawFlags) apply(n *normalize.Normalizer, path string) error {
	mode := r.raw
	if mode == "" {
		cfg, err := loadConfig(path)
		if err != nil {
			return err
		}
		mode = cfg.RawRecords.Kept()
	}
	switch mode {
	case config.RawPointer:
		n.RawSummary = true
	case config.RawCopy:
	default:
		return usageError{fmt.Sprintf("--raw must be pointer or copy, not %q", mode)}
	}
	dir, base, err := parseLogsAt(r.logsAt)
	if err != nil {
		return err
	}
	cwd, err := os.Getwd()
	if err != nil {
		return err
	}
	n.RawPointer = func(ref string) string {
		if _, ok := store.RawPlace(ref); !ok {
			r.noFile.Add(1)
			return ref
		}
		return pointer(ref, cwd, dir, base)
	}
	return nil
}

// parseLogsAt splits --logs-at into the local folder (absolute) and the S3
// prefix it is a copy of.
func parseLogsAt(v string) (dir, base string, err error) {
	if v == "" {
		return "", "", nil
	}
	local, remote, ok := strings.Cut(v, "=s3://")
	u, uerr := url.Parse("s3://" + remote)
	if !ok || local == "" || uerr != nil || u.Host == "" || strings.ContainsAny(remote, "?#") {
		return "", "", usageError{fmt.Sprintf("--logs-at must be DIR=s3://bucket/prefix, not %q", v)}
	}
	if dir, err = filepath.Abs(local); err != nil {
		return "", "", err
	}
	return dir, "s3://" + strings.TrimSuffix(remote, "/"), nil
}

// pointer is the place a record can be read again from: ref with a local
// path made absolute, since ref may be relative to the folder ingest ran in,
// or moved to base when the file is under dir.
func pointer(ref, cwd, dir, base string) string {
	if strings.HasPrefix(ref, "s3://") {
		return ref
	}
	if !filepath.IsAbs(ref) {
		ref = filepath.Join(cwd, ref)
	}
	if base == "" {
		return ref
	}
	rel, err := filepath.Rel(dir, ref)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return ref
	}
	return base + "/" + filepath.ToSlash(rel)
}

// noteNoPointer says once, at the end of a run, that some records cannot be
// opened in full later, and how to keep them.
func (e *env) noteNoPointer(r *rawFlags, n *normalize.Normalizer) {
	if c := r.noFile.Load(); c > 0 && n.RawSummary {
		_, _ = fmt.Fprintf(e.stderr, "simple-change: %d changes came from piped input or LookupEvents, so there is no log file to open their full records from; their summaries are kept. Use --raw copy to keep the full records too\n", c)
	}
}

// rawReadTimeout bounds one full record read from a log file.
const rawReadTimeout = 20 * time.Second

// rawReader reads full records back for the raw view. A fingerprint key that
// cannot be read leaves secrets as a plain marker instead of a hint.
func (e *env) rawReader(c *common) *rawsource.Reader {
	rd := &rawsource.Reader{Rules: e.rules, Tel: e.rawReads, S3: e.rawS3}
	if key, err := secret.LoadKey(filepath.Dir(c.state), os.Getenv); err == nil {
		rd.Hinter = secret.NewHinter(key)
	} else {
		e.log.Warn("no fingerprint key: secrets in full records show as a marker", "err", err)
	}
	return rd
}

// fullRecord is r with its full record, or r unchanged and why it could not
// be read.
func (e *env) fullRecord(ctx context.Context, rd *rawsource.Reader, r store.RawRecord) (store.RawRecord, string) {
	if !r.Summary {
		return r, ""
	}
	ctx, cancel := context.WithTimeout(ctx, rawReadTimeout)
	defer cancel()
	full, err := rd.Full(ctx, r)
	if err != nil {
		e.log.Warn("full CloudTrail record not read", "raw_ref", r.RawRef, "err", err)
		return r, rawsource.Reason(err)
	}
	return full, ""
}
