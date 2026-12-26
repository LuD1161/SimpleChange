// Package rawsource reads a CloudTrail record back from where SimpleChange
// first read it (ADR-0017): the store keeps a short summary of each change's
// record and this pointer, its raw_ref, instead of a full copy. The record is
// checked to be the right event and redacted by the caller's rules before
// anyone sees it.
package rawsource

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	smithyhttp "github.com/aws/smithy-go/transport/http"

	"github.com/LuD1161/SimpleChange/internal/cloudtrail"
	"github.com/LuD1161/SimpleChange/internal/rules"
	"github.com/LuD1161/SimpleChange/internal/secret"
	"github.com/LuD1161/SimpleChange/internal/source"
	"github.com/LuD1161/SimpleChange/internal/store"
	"github.com/LuD1161/SimpleChange/internal/telemetry"
)

// Why a full record could not be read. Each is an answer for the reader, not
// a failure of the page: the stored summary is still shown.
var (
	// ErrNoPointer: the record came from a place that cannot be read again
	// (a pipe, a LookupEvents page).
	ErrNoPointer = errors.New("this record was not read from a file, so there is no log file to open. Ingest with --raw copy to keep full records")
	// ErrGone: the log file is no longer there.
	ErrGone = errors.New("the log file this record was read from no longer exists there")
	// ErrDenied: the log file is there, or may be, but cannot be opened.
	ErrDenied = errors.New("no permission to open the log file this record was read from")
	// ErrNotInFile: the file no longer holds this event.
	ErrNotInFile = errors.New("the log file this record was read from no longer holds this event")
	// ErrUnavailable: reading failed some other way (network, a broken file).
	ErrUnavailable = errors.New("the log file this record was read from could not be read")
)

// Outcome names err for telemetry and the API: "ok", "no_pointer", "gone",
// "denied", "not_in_file" or "unavailable".
func Outcome(err error) string {
	switch {
	case err == nil:
		return "ok"
	case errors.Is(err, ErrNoPointer):
		return "no_pointer"
	case errors.Is(err, ErrGone):
		return "gone"
	case errors.Is(err, ErrDenied):
		return "denied"
	case errors.Is(err, ErrNotInFile):
		return "not_in_file"
	default:
		return "unavailable"
	}
}

// Reason is the sentence a reader sees for err: one of the package's errors,
// never the underlying one, which can name local paths or AWS request ids.
func Reason(err error) string {
	for _, e := range []error{ErrNoPointer, ErrGone, ErrDenied, ErrNotInFile} {
		if errors.Is(err, e) {
			return e.Error()
		}
	}
	return ErrUnavailable.Error()
}

// S3Getter is the one S3 call made here. *s3.Client implements it.
type S3Getter interface {
	GetObject(ctx context.Context, in *s3.GetObjectInput, opts ...func(*s3.Options)) (*s3.GetObjectOutput, error)
}

// Reader reads full records back. It is safe for concurrent use.
type Reader struct {
	Rules  *rules.Set
	Hinter *secret.Hinter
	Tel    *telemetry.RawReads // nil switches telemetry off
	// S3 returns the client for s3:// records; nil builds one from the AWS
	// SDK default credential chain the first time one is opened.
	S3 func(ctx context.Context) (S3Getter, error)

	mu     sync.Mutex
	client S3Getter
}

// Full returns r with its Record read back whole from r.RawRef and redacted
// (left as logged when r was stored unredacted).
// Only the record of r's own event and account is ever returned, so a pointer
// cannot be used to read anything else in the file.
func (rd *Reader) Full(ctx context.Context, r store.RawRecord) (store.RawRecord, error) {
	out, err := rd.full(ctx, r)
	if rd.Tel != nil {
		rd.Tel.Count(Outcome(err))
	}
	return out, err
}

func (rd *Reader) full(ctx context.Context, r store.RawRecord) (store.RawRecord, error) {
	in, err := rd.input(ctx, r.RawRef)
	if err != nil {
		return r, err
	}
	rec, err := find(ctx, in, r.Key.EventID, r.Key.Tenant)
	if err != nil {
		return r, err
	}
	// A record stored with redaction off (ingest --no-redact) reads back as
	// logged too, so the full record matches the summary it replaces.
	h := rd.Hinter
	if r.Unredacted {
		h = secret.NewVerbatim(nil)
	}
	c, err := rd.Rules.RawRecord(rec.Raw, rec.EventSource, rec.EventName, h)
	if err != nil {
		return r, fmt.Errorf("%w: %w", ErrUnavailable, err)
	}
	r.Record, r.Bytes, r.Truncated, r.Summary, r.Unredacted = c.Record, c.Bytes, c.Truncated, false, c.Unredacted
	return r, nil
}

func (rd *Reader) input(ctx context.Context, ref string) (source.Input, error) {
	place, ok := store.RawPlace(ref)
	if !ok {
		return source.Input{}, ErrNoPointer
	}
	in := source.FileInput(place)
	if bucket, key, isS3 := splitS3(place); isS3 {
		in.Open = func() (io.ReadCloser, error) { return rd.object(ctx, bucket, key) }
		return in, nil
	}
	// A relative path (rows of earlier versions) was relative to the folder
	// ingest ran in, which is not known here.
	if !filepath.IsAbs(place) {
		return source.Input{}, ErrGone
	}
	// Opening a named pipe would block until something writes to it.
	if fi, err := os.Stat(place); err != nil {
		return source.Input{}, openErr(err)
	} else if !fi.Mode().IsRegular() {
		return source.Input{}, ErrNoPointer
	}
	return in, nil
}

func splitS3(uri string) (bucket, key string, ok bool) {
	rest, found := strings.CutPrefix(uri, "s3://")
	if !found {
		return "", "", false
	}
	bucket, key, ok = strings.Cut(rest, "/")
	return bucket, key, ok && bucket != "" && key != ""
}

// errFound stops a read at the record looked for.
var errFound = errors.New("found")

// find reads in until the event. It matches by event id, not by the position
// the pointer gives, so a file that was rewritten or merged still answers.
func find(ctx context.Context, in source.Input, eventID, tenant string) (*cloudtrail.Record, error) {
	f, err := in.Open()
	if err != nil {
		return nil, openErr(err)
	}
	defer func() { _ = f.Close() }()
	rd, release, err := in.Decode(f)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrUnavailable, err)
	}
	defer release()
	var found *cloudtrail.Record
	step := func(it cloudtrail.Item) error {
		if it.Record != nil && it.Record.EventID == eventID && it.Record.RecipientAccountID == tenant {
			found = it.Record
			return errFound
		}
		return ctx.Err()
	}
	if in.Format == source.Document {
		err = cloudtrail.ReadDocument(rd, step)
	} else {
		err = cloudtrail.ReadJSONL(rd, step)
	}
	switch {
	case found != nil:
		return found, nil
	case err != nil:
		return nil, fmt.Errorf("%w: %w", ErrUnavailable, err)
	}
	return nil, ErrNotInFile
}

// openErr turns a failure to open a file or object into one a reader can act
// on. S3 answers 403 for a missing object when the caller may not list the
// bucket, so a denial can also mean gone.
func openErr(err error) error {
	var re *smithyhttp.ResponseError
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return fmt.Errorf("%w: %w", ErrGone, err)
	case errors.Is(err, fs.ErrPermission):
		return fmt.Errorf("%w: %w", ErrDenied, err)
	case errors.As(err, &re) && re.HTTPStatusCode() == http.StatusNotFound:
		return fmt.Errorf("%w: %w", ErrGone, err)
	case errors.As(err, &re) && (re.HTTPStatusCode() == http.StatusForbidden || re.HTTPStatusCode() == http.StatusUnauthorized):
		return fmt.Errorf("%w: %w", ErrDenied, err)
	}
	return fmt.Errorf("%w: %w", ErrUnavailable, err)
}

// object opens an S3 object. A bucket in another region answers with its
// region, which the second try uses.
func (rd *Reader) object(ctx context.Context, bucket, key string) (io.ReadCloser, error) {
	c, err := rd.s3(ctx)
	if err != nil {
		return nil, err
	}
	in := &s3.GetObjectInput{Bucket: aws.String(bucket), Key: aws.String(key)}
	out, err := c.GetObject(ctx, in)
	if region := bucketRegion(err); region != "" {
		out, err = c.GetObject(ctx, in, func(o *s3.Options) { o.Region = region })
	}
	if err != nil {
		return nil, err
	}
	return out.Body, nil
}

// bucketRegion is the region a redirect error names, or "".
func bucketRegion(err error) string {
	var re *smithyhttp.ResponseError
	if !errors.As(err, &re) || re.Response == nil {
		return ""
	}
	if c := re.HTTPStatusCode(); c != http.StatusMovedPermanently && c != http.StatusBadRequest {
		return ""
	}
	return re.Response.Header.Get("X-Amz-Bucket-Region")
}

func (rd *Reader) s3(ctx context.Context) (S3Getter, error) {
	rd.mu.Lock()
	defer rd.mu.Unlock()
	if rd.client != nil {
		return rd.client, nil
	}
	newClient := rd.S3
	if newClient == nil {
		newClient = defaultS3
	}
	c, err := newClient(ctx)
	if err == nil {
		rd.client = c
	}
	return c, err
}

// defaultS3 uses the AWS SDK default credential chain, as Terraform states
// in S3 do. Only GetObject is ever called.
func defaultS3(ctx context.Context) (S3Getter, error) {
	cfg, err := config.LoadDefaultConfig(ctx, config.WithDefaultRegion("us-east-1"))
	if err != nil {
		return nil, fmt.Errorf("AWS SDK config: %w", err)
	}
	return s3.NewFromConfig(cfg), nil
}
