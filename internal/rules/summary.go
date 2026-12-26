package rules

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"unicode/utf8"

	"github.com/LuD1161/SimpleChange/internal/secret"
)

// SummaryMaxBytes caps the summary kept in place of a record's full copy
// (ADR-0017): room for the source IP, the user agent and the request's main
// fields, a fraction of a typical 2 KB record.
const SummaryMaxBytes = 1 << 10

// summaryAgentMax caps a caller-chosen user agent, so it cannot take the room
// of the request details.
const summaryAgentMax = 256

// RawSummary returns the short form of a record kept when its full copy is
// not: sourceIPAddress, userAgent and requestParameters, under CloudTrail's
// own names, redacted by the same rules as a full copy (RawRecord). Request
// fields that do not fit in SummaryMaxBytes are left out and named in
// simplechange_left_out; Truncated is set then.
func (s *Set) RawSummary(raw []byte, eventSource, eventName string, h *secret.Hinter) (RawCopy, error) {
	var in struct {
		SourceIP  json.RawMessage `json:"sourceIPAddress,omitempty"`
		UserAgent json.RawMessage `json:"userAgent,omitempty"`
		Request   json.RawMessage `json:"requestParameters,omitempty"`
	}
	if err := json.Unmarshal(raw, &in); err != nil {
		return RawCopy{}, fmt.Errorf("rules: raw summary: %w", err)
	}
	if isNull(in.Request) {
		in.Request = nil
	}
	// Redacted before anything is cut: a secret cut in half would no longer
	// look like one.
	agent, err := s.redactAgent(in.UserAgent, eventSource, eventName, h)
	if err != nil {
		return RawCopy{}, err
	}
	in.UserAgent = agent.Record
	var pick bytes.Buffer
	enc := json.NewEncoder(&pick)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(in); err != nil {
		return RawCopy{}, fmt.Errorf("rules: raw summary: %w", err)
	}
	c, err := s.RawRecord(pick.Bytes(), eventSource, eventName, h)
	c.Scrubbed += agent.Scrubbed
	if err != nil || len(c.Record) <= SummaryMaxBytes {
		return c, err
	}
	c.Record, err = shortenRequest(c.Record)
	c.Truncated = true
	return c, err
}

// redactAgent redacts a user agent, then cuts it to summaryAgentMax.
func (s *Set) redactAgent(raw json.RawMessage, eventSource, eventName string, h *secret.Hinter) (RawCopy, error) {
	var ua string
	if len(raw) <= summaryAgentMax || json.Unmarshal(raw, &ua) != nil {
		return RawCopy{Record: raw}, nil // redacted with the rest of the summary
	}
	c, err := s.RawRecord(raw, eventSource, eventName, h)
	if err != nil || json.Unmarshal(c.Record, &ua) != nil {
		return c, err
	}
	c.Record, err = json.Marshal(cutString(ua, summaryAgentMax))
	return c, err
}

// shortenRequest drops the request fields of a redacted summary that do not
// fit. Fields are taken in the record's order, each when it still fits, so
// one long field (a policy document) does not cost the short ones after it.
func shortenRequest(rec json.RawMessage) (json.RawMessage, error) {
	top, err := objectFields(rec)
	if err != nil {
		return nil, err
	}
	const leftOutRoom = 160
	var out bytes.Buffer
	var request json.RawMessage
	out.WriteByte('{')
	for _, f := range top {
		if f.key == "requestParameters" {
			request = f.value
			continue
		}
		if out.Len()+len(f.value) > SummaryMaxBytes/2 {
			continue
		}
		writeField(&out, f.key, f.value)
	}
	fields, err := objectFields(request)
	left := []string{}
	if err != nil {
		// A request that is not an object has no fields to choose from.
		left = append(left, "*")
	}
	var kept bytes.Buffer
	kept.WriteByte('{')
	for _, f := range fields {
		if out.Len()+kept.Len()+len(f.key)+len(f.value) > SummaryMaxBytes-leftOutRoom {
			left = append(left, f.key)
			continue
		}
		writeField(&kept, f.key, f.value)
	}
	kept.WriteByte('}')
	if kept.Len() > 2 {
		writeField(&out, "requestParameters", kept.Bytes())
	}
	writeField(&out, "simplechange_left_out", leftOut(left, leftOutRoom-32))
	out.WriteByte('}')
	return out.Bytes(), nil
}

// leftOut lists names as a JSON array of at most room bytes; the last entry
// counts the names that did not fit.
func leftOut(names []string, room int) json.RawMessage {
	var out bytes.Buffer
	out.WriteByte('[')
	for i, n := range names {
		if out.Len() > 1 {
			out.WriteByte(',')
		}
		if out.Len()+len(n) > room-32 {
			fmt.Fprintf(&out, `"+%d more"`, len(names)-i)
			break
		}
		writeString(&out, n)
	}
	out.WriteByte(']')
	return out.Bytes()
}

type objectField struct {
	key   string
	value json.RawMessage
}

// objectFields is a JSON object's fields in their order.
func objectFields(obj json.RawMessage) ([]objectField, error) {
	dec := json.NewDecoder(bytes.NewReader(obj))
	if t, err := dec.Token(); err != nil || t != json.Delim('{') {
		return nil, errors.New("rules: not a JSON object")
	}
	var out []objectField
	for dec.More() {
		k, err := dec.Token()
		if err != nil {
			return nil, fmt.Errorf("rules: %w", err)
		}
		var v json.RawMessage
		if err := dec.Decode(&v); err != nil {
			return nil, fmt.Errorf("rules: %w", err)
		}
		out = append(out, objectField{key: k.(string), value: v})
	}
	return out, nil
}

// writeField adds a field to an object being written.
func writeField(out *bytes.Buffer, key string, value json.RawMessage) {
	if out.Len() > 1 {
		out.WriteByte(',')
	}
	writeString(out, key)
	out.WriteByte(':')
	out.Write(value)
}

func isNull(v json.RawMessage) bool { return bytes.Equal(bytes.TrimSpace(v), []byte("null")) }

// cutString is s, or at most n bytes of it and a mark, cut between
// characters.
func cutString(s string, n int) string {
	if len(s) <= n {
		return s
	}
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n] + "…"
}

// Request is what a stored record, full or summary, says about its call: who
// sent it, from where, and what was asked for.
type Request struct {
	SourceIP  string `json:"source_ip,omitempty"`
	UserAgent string `json:"user_agent,omitempty"`
	// Parameters are the request's fields, secrets replaced.
	Parameters json.RawMessage `json:"parameters,omitempty"`
	// LeftOut names the request fields too long to be shown here; the full
	// record holds them.
	LeftOut []string `json:"left_out,omitempty"`
}

// RequestOf reads a stored record's request, shortened as a summary is. ok is
// false when the record holds none of it (a truncated copy).
func RequestOf(rec json.RawMessage) (req Request, ok bool) {
	var in struct {
		SourceIP  string          `json:"sourceIPAddress"`
		UserAgent string          `json:"userAgent"`
		Request   json.RawMessage `json:"requestParameters"`
		LeftOut   []string        `json:"simplechange_left_out"`
	}
	if json.Unmarshal(rec, &in) != nil {
		return req, false
	}
	if len(in.Request) > SummaryMaxBytes {
		short, err := shortenRequest(rec)
		in.Request, in.LeftOut = nil, nil
		if err != nil || json.Unmarshal(short, &in) != nil {
			return req, false
		}
	}
	if isNull(in.Request) {
		in.Request = nil
	}
	req = Request{SourceIP: in.SourceIP, UserAgent: in.UserAgent, Parameters: in.Request, LeftOut: in.LeftOut}
	return req, req.SourceIP != "" || req.UserAgent != "" || req.Parameters != nil || len(req.LeftOut) > 0
}
