// Package envelope is SimpleChange's own copy of the Simplified Security
// backbone envelope (the contract in design-v1 §2 and SimpleCore's
// schema/envelope.v1.json). Per ADR-0003 each module owns its inputs and
// never imports another module, so the canonical JSON Schema is vendored here
// (schema/envelope.v1.json) and the Go type is kept in step with it; the
// package validates every envelope it builds against that schema in tests and
// at the edges, so the two cannot drift silently.
//
// A module that later joins on these fields must read the same schema. When a
// second module needs the type, lift this package and the schema into a small
// shared format package rather than copying them again.
package envelope

import (
	"bytes"
	"embed"
	"encoding/json"
	"fmt"
	"sync"

	"github.com/santhosh-tekuri/jsonschema/v6"
)

//go:embed schema/envelope.v1.json
var schemaFS embed.FS

// SchemaID is the $id the vendored schema declares.
const SchemaID = "https://github.com/SimplifiedSecurity/SimpleCore/schema/envelope.v1.json"

// SourceContext says where an event came from. A cloud source fills AccountID
// and Region; an identity provider fills TenantDomain. The schema's anyOf
// accepts either, and omitempty keeps the unused side out of the JSON.
type SourceContext struct {
	AccountID    string `json:"account_id,omitempty"`
	Region       string `json:"region,omitempty"`
	TenantDomain string `json:"tenant_domain,omitempty"`
}

// Envelope is the message every module and connector puts on the backbone.
// The fields and their json tags mirror schema/envelope.v1.json exactly;
// additive changes only within v1 (consumers ignore unknown fields).
type Envelope struct {
	ID              string          `json:"id"`
	OrgID           string          `json:"org_id"`
	SourceContext   SourceContext   `json:"source_context"`
	Source          string          `json:"source"`
	SourceEventID   string          `json:"source_event_id"`
	Type            string          `json:"type"`
	SchemaVersion   string          `json:"schema_version"`
	EntityKey       string          `json:"entity_key"`
	OccurredAt      string          `json:"occurred_at"`
	ObservedAt      string          `json:"observed_at"`
	CausationID     string          `json:"causation_id,omitempty"`
	CorrelationID   string          `json:"correlation_id"`
	Hops            int             `json:"hops"`
	ActorIsPlatform bool            `json:"actor_is_platform"`
	TraceParent     string          `json:"traceparent,omitempty"`
	Payload         json.RawMessage `json:"payload"`
}

var (
	compileOnce sync.Once
	compiled    *jsonschema.Schema
	compileErr  error
)

func schema() (*jsonschema.Schema, error) {
	compileOnce.Do(func() {
		b, err := schemaFS.ReadFile("schema/envelope.v1.json")
		if err != nil {
			compileErr = fmt.Errorf("envelope: read schema: %w", err)
			return
		}
		doc, err := jsonschema.UnmarshalJSON(bytes.NewReader(b))
		if err != nil {
			compileErr = fmt.Errorf("envelope: parse schema: %w", err)
			return
		}
		c := jsonschema.NewCompiler()
		if err := c.AddResource(SchemaID, doc); err != nil {
			compileErr = fmt.Errorf("envelope: add schema: %w", err)
			return
		}
		compiled, compileErr = c.Compile(SchemaID)
	})
	return compiled, compileErr
}

// Validate checks the envelope against the vendored JSON Schema. It marshals
// the value and validates the result, so the Go type and the schema are held
// together: a field the schema requires but the type cannot produce, or a
// value the schema rejects, fails here.
func (e *Envelope) Validate() error {
	sch, err := schema()
	if err != nil {
		return err
	}
	b, err := json.Marshal(e)
	if err != nil {
		return fmt.Errorf("envelope: marshal: %w", err)
	}
	inst, err := jsonschema.UnmarshalJSON(bytes.NewReader(b))
	if err != nil {
		return fmt.Errorf("envelope: unmarshal for validation: %w", err)
	}
	if err := sch.Validate(inst); err != nil {
		return fmt.Errorf("envelope: schema: %w", err)
	}
	return nil
}
