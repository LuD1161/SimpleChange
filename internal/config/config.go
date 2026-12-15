// Package config reads the SimpleChange config file: settings that
// describe the deployment (which Terraform states to read) rather than one
// run. Every key is optional, and with no file the behaviour is the same
// as with an empty one. docs/config.md is generated from Fields.
package config

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/LuD1161/SimpleChange/internal/tfstate"
)

// Default is the config file read when --config is not given, relative to
// the working directory. A missing default file is not an error.
const Default = ".simple-change/config.json"

// Config is the whole file.
type Config struct {
	Terraform Terraform `json:"terraform"`
}

// Terraform configures the Terraform state index.
type Terraform struct {
	// States are read once per run, in order, and indexed together.
	States []tfstate.Source `json:"states"`
}

// Fields documents every key, for docs/config.md: key, type, meaning.
func Fields() [][3]string {
	return [][3]string{
		{"terraform.states", "list", "Terraform states to index, read once at the start of every command that attributes (`timeline show`, `timeline attribute`, `serve`). Without any, managed in code and planned in code stay `unknown`."},
		{"terraform.states[].source", "string", "A local path (relative paths are relative to the config file's folder) or `s3://bucket/key` for a state in an S3 backend. S3 is read with GetObject only, with the AWS SDK default credential chain (environment, shared config and credentials files, SSO, web identity, container and instance roles)."},
		{"terraform.states[].region", "string", "The S3 bucket's region, for `s3://` sources. Empty uses the SDK default (`AWS_REGION`, then the profile's region)."},
		{"terraform.states[].accounts", "list of strings", "The 12-digit AWS account ids the state covers. A change in a covered account whose resource is not in any state is `managed_in_code: no`; a change in an account no state covers stays `unknown`. Omitted, the accounts are taken from the account field of the ARNs in the state, which misses an account whose resources in state all lack one (S3 buckets): list it then. List every state that manages a covered account: a state left out makes its resources read `managed_in_code: no`."},
	}
}

// Load reads a config file. A missing file is an empty config when path is
// the default; a path given explicitly must exist. Unknown keys are
// errors, so a misspelt key is not silently ignored.
func Load(path string, explicit bool) (Config, error) {
	var c Config
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) && !explicit {
		return c, nil
	}
	if err != nil {
		return c, fmt.Errorf("config: %w", err)
	}
	if err := Parse(bytes.NewReader(b), &c); err != nil {
		return c, fmt.Errorf("config %s: %w", path, err)
	}
	dir := filepath.Dir(path)
	for i := range c.Terraform.States {
		s := &c.Terraform.States[i]
		if s.Source != "" && !strings.HasPrefix(s.Source, "s3://") && !filepath.IsAbs(s.Source) {
			s.Source = filepath.Join(dir, s.Source)
		}
	}
	return c, nil
}

// Parse decodes and validates a config document.
func Parse(r io.Reader, c *Config) error {
	dec := json.NewDecoder(r)
	dec.DisallowUnknownFields()
	if err := dec.Decode(c); err != nil {
		return err
	}
	if dec.More() {
		return errors.New("more than one JSON document")
	}
	for i := range c.Terraform.States {
		if err := c.Terraform.States[i].Validate(); err != nil {
			return err
		}
	}
	return nil
}

// Example is a complete config file, for the docs.
const Example = `{
  "terraform": {
    "states": [
      {"source": "states/network.tfstate"},
      {"source": "s3://example-tfstate/prod/terraform.tfstate", "region": "us-east-1", "accounts": ["111111111111"]}
    ]
  }
}
`
