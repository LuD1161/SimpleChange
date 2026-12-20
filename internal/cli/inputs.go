package cli

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// inputSuffixes are the file names read from an --in directory: the shapes
// ingest reads from a file (a .json document, or JSON lines), optionally
// gzipped as CloudTrail delivers them.
var inputSuffixes = []string{".json", ".json.gz", ".jsonl", ".jsonl.gz"}

// digestDir is the directory CloudTrail writes its log file integrity
// digests to, beside CloudTrail/. Digests are .json.gz but hold no events.
const digestDir = "CloudTrail-Digest"

// expandInputs replaces each --in directory with the files under it, read
// recursively, so a CloudTrail delivery tree
// (AWSLogs/<account>/CloudTrail/<region>/<yyyy>/<mm>/<dd>/*.json.gz) can be
// given as is. "-" and anything that is not a directory pass through
// unchanged, so a missing file still fails where it is read.
func expandInputs(paths []string) ([]string, error) {
	var out []string
	for _, p := range paths {
		if p == "-" {
			out = append(out, p)
			continue
		}
		// Stat follows a symlink: a directory named on the command line is
		// read even through a link. Links found inside it are not followed
		// into directories (see inputFiles).
		fi, err := os.Stat(p)
		if err != nil || !fi.IsDir() {
			out = append(out, p)
			continue
		}
		files, err := inputFiles(p)
		if err != nil {
			return nil, err
		}
		if len(files) == 0 {
			return nil, fmt.Errorf("ingest: %s: no .json, .json.gz, .jsonl or .jsonl.gz files in the directory (hidden and %s paths are skipped)", p, digestDir)
		}
		out = append(out, files...)
	}
	return out, nil
}

// inputFiles lists the files of dir that ingest reads, sorted by path.
// Hidden files and directories, CloudTrail-Digest directories, files with
// other names and symlinks to directories are skipped; a symlink to a file
// is read like the file.
func inputFiles(dir string) ([]string, error) {
	var files []string
	// WalkDir does not follow a root that is a symlink; a trailing
	// separator makes the system resolve it, and paths keep the name given.
	if fi, err := os.Lstat(dir); err == nil && fi.Mode()&fs.ModeSymlink != 0 {
		dir += string(filepath.Separator)
	}
	err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		name := d.Name()
		if d.IsDir() {
			// The directory given is read even if its name starts with a
			// dot (such as "."), but not if it is a digest directory.
			if name == digestDir || (path != dir && strings.HasPrefix(name, ".")) {
				return filepath.SkipDir
			}
			return nil
		}
		if strings.HasPrefix(name, ".") || !hasInputSuffix(name) {
			return nil
		}
		switch {
		case d.Type().IsRegular():
		case d.Type()&fs.ModeSymlink != 0:
			// WalkDir never follows links; read one only if it ends at a
			// regular file, so a link to a directory cannot loop.
			fi, err := os.Stat(path)
			if err != nil || !fi.Mode().IsRegular() {
				return nil
			}
		default:
			return nil
		}
		files = append(files, path)
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("ingest: reading directory: %w", err)
	}
	sort.Strings(files)
	return files, nil
}

func hasInputSuffix(name string) bool {
	for _, s := range inputSuffixes {
		if strings.HasSuffix(name, s) {
			return true
		}
	}
	return false
}
