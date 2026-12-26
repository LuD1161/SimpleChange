package source

import (
	"context"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// Names of the byte sources, as telemetry reports them.
const (
	NameFile  = "file"
	NameDir   = "dir"
	NameStdin = "stdin"
)

// fileInput is the input for one file: gunzipped when its name ends in .gz,
// one JSON document when the rest ends in .json, JSON lines otherwise.
func fileInput(path string) Input {
	in := Input{Ref: path, Format: JSONL, Open: func() (io.ReadCloser, error) { return os.Open(path) }}
	name := path
	if strings.HasSuffix(name, ".gz") {
		in.Compression = Gzip
		name = strings.TrimSuffix(name, ".gz")
	}
	if strings.HasSuffix(name, ".json") {
		in.Format = Document
	}
	return in
}

type fileSource struct{ path string }

// File reads one file (see fileInput). A file that cannot be opened fails
// when it is read, not here.
func File(path string) Source { return fileSource{path} }

func (fileSource) Name() string { return NameFile }

func (s fileSource) Read(ctx context.Context, c Consumer) error {
	return c.Input(ctx, fileInput(s.path))
}

type dirSource struct {
	dir   string
	files []string
}

// Dir reads the files under dir, recursively, sorted by path, so a
// CloudTrail delivery tree (AWSLogs/<account>/CloudTrail/<region>/<yyyy>/
// <mm>/<dd>/*.json.gz) can be given as is. The files are listed here, so a
// directory with none fails before anything is read.
func Dir(dir string) (Source, error) {
	files, err := inputFiles(dir)
	if err != nil {
		return nil, err
	}
	if len(files) == 0 {
		return nil, fmt.Errorf("ingest: %s: no .json, .json.gz, .jsonl or .jsonl.gz files in the directory (hidden and %s paths are skipped)", dir, digestDir)
	}
	return dirSource{dir: dir, files: files}, nil
}

func (dirSource) Name() string { return NameDir }

func (s dirSource) Read(ctx context.Context, c Consumer) error {
	for _, f := range s.files {
		if err := c.Input(ctx, fileInput(f)); err != nil {
			return err
		}
	}
	return nil
}

type stdinSource struct {
	r        io.Reader
	document bool
}

// Stdin reads r as one input named "stdin": JSON lines, or one JSON
// document when document is set. Gzip is told by its magic bytes, so a
// compressed pipe needs no flag. The input is Live: it may never end.
func Stdin(r io.Reader, document bool) Source { return stdinSource{r: r, document: document} }

func (stdinSource) Name() string { return NameStdin }

func (s stdinSource) Read(ctx context.Context, c Consumer) error {
	in := Input{Ref: "stdin", Format: JSONL, Compression: Sniff, Live: true,
		Open: func() (io.ReadCloser, error) { return io.NopCloser(s.r), nil }}
	if s.document {
		in.Format = Document
	}
	return c.Input(ctx, in)
}

// Multi reads its sources one after another, stopping at the first error.
type Multi []Source

// Name is "multi"; telemetry counts each part under its own name.
func (Multi) Name() string { return "multi" }

func (m Multi) Read(ctx context.Context, c Consumer) error {
	for _, s := range m {
		if err := s.Read(ctx, c); err != nil {
			return err
		}
	}
	return nil
}

// Paths is the source of ingest's --in list, read in the order given: "-"
// is stdin (document says whether it is one JSON document), a directory is
// Dir, and anything else is File, so a missing file fails where it is read.
// Directories are listed here, before anything is read.
func Paths(paths []string, stdin io.Reader, document bool) (Multi, error) {
	var out Multi
	for _, p := range paths {
		if p == "-" {
			out = append(out, Stdin(stdin, document))
			continue
		}
		// Stat follows a symlink: a directory named on the command line is
		// read even through a link. Links found inside it are not followed
		// into directories (see inputFiles).
		fi, err := os.Stat(p)
		if err != nil || !fi.IsDir() {
			out = append(out, File(p))
			continue
		}
		d, err := Dir(p)
		if err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, nil
}

// inputSuffixes are the file names read from a directory: the shapes read
// from a file (a .json document, or JSON lines), optionally gzipped as
// CloudTrail delivers them.
var inputSuffixes = []string{".json", ".json.gz", ".jsonl", ".jsonl.gz"}

// digestDir is the directory CloudTrail writes its log file integrity
// digests to, beside CloudTrail/. Digests are .json.gz but hold no events.
const digestDir = "CloudTrail-Digest"

// inputFiles lists the files of dir that are read, sorted by path. Hidden
// files and directories, CloudTrail-Digest directories, files with other
// names and symlinks to directories are skipped; a symlink to a file is
// read like the file.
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
