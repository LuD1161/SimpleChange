package tfstate

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/s3"
)

// Source is one state to read, as the config file gives it.
type Source struct {
	// Source is a local path, or s3://bucket/key for a state in an S3
	// backend.
	Source string `json:"source"`
	// Region is the S3 bucket's region; empty uses the SDK default
	// (AWS_REGION, then the profile's region).
	Region string `json:"region,omitempty"`
	// Accounts are the AWS account ids the state covers. Empty derives
	// them from the account field of the ARNs in the state.
	Accounts []string `json:"accounts,omitempty"`
}

// S3Getter is the one S3 call the index makes. *s3.Client implements it.
type S3Getter interface {
	GetObject(ctx context.Context, in *s3.GetObjectInput, opts ...func(*s3.Options)) (*s3.GetObjectOutput, error)
}

// Options configures Load.
type Options struct {
	Tel *Telemetry // nil switches telemetry off
	// S3 returns the client for a region. Nil builds one from the AWS SDK
	// default credential chain, and only when an s3:// source is listed.
	S3 func(ctx context.Context, region string) (S3Getter, error)
}

// ParseS3 splits s3://bucket/key.
func ParseS3(uri string) (bucket, key string, ok bool) {
	rest, found := strings.CutPrefix(uri, "s3://")
	if !found {
		return "", "", false
	}
	bucket, key, _ = strings.Cut(rest, "/")
	return bucket, key, bucket != "" && key != ""
}

// Validate checks a source without reading it.
func (s *Source) Validate() error {
	if s.Source == "" {
		return errors.New("a terraform state source needs a source path or s3:// URI")
	}
	if strings.HasPrefix(s.Source, "s3://") {
		if _, _, ok := ParseS3(s.Source); !ok {
			return fmt.Errorf("terraform state source %q: want s3://bucket/key", s.Source)
		}
	} else if s.Region != "" {
		return fmt.Errorf("terraform state source %q: region applies only to s3:// sources", s.Source)
	}
	for _, a := range s.Accounts {
		if len(a) != 12 || strings.Trim(a, "0123456789") != "" {
			return fmt.Errorf("terraform state source %q: account %q must be 12 digits", s.Source, a)
		}
	}
	return nil
}

// Load reads every source into one index, in order. Any source that
// cannot be read fails the load: a configured state that is silently
// skipped would turn its resources into false "not in code" answers.
func Load(ctx context.Context, sources []Source, o Options) (*Index, error) {
	x := New(o.Tel)
	clients := map[string]S3Getter{}
	for i := range sources {
		s := &sources[i]
		if err := s.Validate(); err != nil {
			return nil, err
		}
		if err := x.load(ctx, s, &o, clients); err != nil {
			if !errors.Is(err, ErrFormat) { // Add counted a parse failure already
				x.tel.add(cStatesFailed, 1)
			}
			return nil, err
		}
	}
	return x, nil
}

func (x *Index) load(ctx context.Context, s *Source, o *Options, clients map[string]S3Getter) error {
	start := x.tel.now()
	var body io.ReadCloser
	if bucket, key, ok := ParseS3(s.Source); ok {
		c, found := clients[s.Region]
		if !found {
			newClient := o.S3
			if newClient == nil {
				newClient = DefaultS3
			}
			var err error
			if c, err = newClient(ctx, s.Region); err != nil {
				return fmt.Errorf("terraform state %s: %w", s.Source, err)
			}
			clients[s.Region] = c
		}
		out, err := c.GetObject(ctx, &s3.GetObjectInput{Bucket: aws.String(bucket), Key: aws.String(key)})
		if err != nil {
			return fmt.Errorf("terraform state %s: %w", s.Source, err)
		}
		body = out.Body
	} else {
		f, err := os.Open(s.Source)
		if err != nil {
			return fmt.Errorf("terraform state: %w", err)
		}
		body = f
	}
	defer func() { _ = body.Close() }()
	// Read the whole object before parsing, so fetch and parse are timed
	// apart. States are small (kilobytes to a few megabytes).
	b, err := io.ReadAll(body)
	x.tel.since(cFetchNS, start)
	if err != nil {
		return fmt.Errorf("terraform state %s: %w", s.Source, err)
	}
	x.tel.add(cBytes, uint64(len(b)))
	err = x.Add(s.Source, bytes.NewReader(b), s.Accounts)
	clear(b)
	return err
}

// DefaultS3 builds an S3 client from the AWS SDK default credential chain
// (environment, shared config and credentials files, SSO, web identity,
// container and instance roles). The index only ever calls GetObject.
func DefaultS3(ctx context.Context, region string) (S3Getter, error) {
	var opts []func(*config.LoadOptions) error
	if region != "" {
		opts = append(opts, config.WithRegion(region))
	}
	cfg, err := config.LoadDefaultConfig(ctx, opts...)
	if err != nil {
		return nil, fmt.Errorf("AWS SDK config: %w", err)
	}
	return s3.NewFromConfig(cfg), nil
}
