package policy

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
)

// Policy is one route's inspection specification, the content of a policy
// version (specs/policy.schema.json, docs/05 section 2).
type Policy struct {
	SchemaVersion  int               `json:"schema_version"`
	SiteID         string            `json:"site_id"`
	RouteID        string            `json:"route_id"`
	Mode           string            `json:"mode"`
	FailureMode    string            `json:"failure_mode"`
	CRS            CRS               `json:"crs"`
	Limits         Limits            `json:"limits"`
	AllowedMethods []string          `json:"allowed_methods"`
	ContentTypes   []string          `json:"content_types"`
	Exceptions     []json.RawMessage `json:"exceptions"`
}

// CRS selects the rule set sensitivity.
type CRS struct {
	ParanoiaLevel    int `json:"paranoia_level"`
	InboundThreshold int `json:"inbound_threshold"`
}

// Limits bound the inspected input. All are hard caps below the proxy limits.
type Limits struct {
	BodyBytes            int `json:"body_bytes"`
	JSONDepth            int `json:"json_depth"`
	JSONKeys             int `json:"json_keys"`
	FieldCount           int `json:"field_count"`
	FieldNameBytes       int `json:"field_name_bytes"`
	FieldValueBytes      int `json:"field_value_bytes"`
	MultipartParts       int `json:"multipart_parts"`
	MultipartHeaderBytes int `json:"multipart_header_bytes"`
}

var uuidPattern = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

// Parse decodes and validates one policy document. Unknown fields, keys that
// differ from the schema names only in case, duplicate keys, trailing data,
// and values outside the schema are errors, so the enforced policy is exactly
// the one a reviewer reads. Features the engine cannot provide yet (multipart,
// exceptions) are rejected rather than ignored (docs/02 section 5). The
// structural limits json_depth, json_keys, and field_* are range-checked and
// enforced from S2-01 and S2-02. Full schema and semantic validation of stored
// versions is S3-01.
func Parse(b []byte) (Policy, error) {
	if err := checkKeys(b); err != nil {
		return Policy{}, fmt.Errorf("policy: %w", err)
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	var p Policy
	if err := dec.Decode(&p); err != nil {
		return Policy{}, fmt.Errorf("policy: decode: %w", err)
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return Policy{}, errors.New("policy: trailing data after the policy object")
	}
	if err := p.validate(); err != nil {
		return Policy{}, fmt.Errorf("policy %s: %w", p.RouteID, err)
	}
	return p, nil
}

// Hash returns the SHA-256 of the policy bytes as loaded. Canonical policy
// bytes and their hash are fixed by the control plane in S3-02; until then
// the hash identifies the exact file content.
func Hash(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func (p Policy) validate() error {
	switch {
	case p.SchemaVersion != 1:
		return fmt.Errorf("schema_version %d, want 1", p.SchemaVersion)
	case !uuidPattern.MatchString(p.SiteID):
		return errors.New("site_id is not a lowercase UUID")
	case !uuidPattern.MatchString(p.RouteID):
		return errors.New("route_id is not a lowercase UUID")
	case p.Mode != "detect_only" && p.Mode != "block":
		return fmt.Errorf("mode %q", p.Mode)
	case p.FailureMode != "fail_closed":
		// fail-open is not supported in v0.1 (docs/02 section 5).
		return fmt.Errorf("failure_mode %q, only fail_closed is supported", p.FailureMode)
	case p.CRS.ParanoiaLevel < 1 || p.CRS.ParanoiaLevel > 2:
		return fmt.Errorf("crs.paranoia_level %d, want 1 or 2", p.CRS.ParanoiaLevel)
	case p.CRS.InboundThreshold != 5:
		return fmt.Errorf("crs.inbound_threshold %d, want 5", p.CRS.InboundThreshold)
	}
	if err := p.Limits.validate(); err != nil {
		return err
	}
	if err := uniqueIn("allowed_methods", p.AllowedMethods, 7, "GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"); err != nil {
		return err
	}
	if err := uniqueIn("content_types", p.ContentTypes, 3, "application/json", "application/x-www-form-urlencoded", "multipart/form-data"); err != nil {
		return err
	}
	for _, ct := range p.ContentTypes {
		if ct == "multipart/form-data" {
			// The engine refuses multipart until strict validation lands.
			return errors.New("content_types multipart/form-data is not supported yet (S2-03)")
		}
	}
	if len(p.Exceptions) != 0 {
		return errors.New("exceptions are not supported yet (S3-04)")
	}
	return nil
}

func (l Limits) validate() error {
	checks := []struct {
		name       string
		value, max int
	}{
		{"body_bytes", l.BodyBytes, 1 << 20},
		{"json_depth", l.JSONDepth, 32},
		{"json_keys", l.JSONKeys, 1000},
		{"field_count", l.FieldCount, 1000},
		{"field_name_bytes", l.FieldNameBytes, 256},
		{"field_value_bytes", l.FieldValueBytes, 65536},
		{"multipart_parts", l.MultipartParts, 32},
		{"multipart_header_bytes", l.MultipartHeaderBytes, 8192},
	}
	for _, c := range checks {
		if c.value < 1 || c.value > c.max {
			return fmt.Errorf("limits.%s %d, want 1..%d", c.name, c.value, c.max)
		}
	}
	return nil
}

func uniqueIn(field string, values []string, max int, allowed ...string) error {
	if len(values) < 1 || len(values) > max {
		return fmt.Errorf("%s has %d entries, want 1..%d", field, len(values), max)
	}
	ok := map[string]bool{}
	for _, a := range allowed {
		ok[a] = true
	}
	seen := map[string]bool{}
	for _, v := range values {
		if !ok[v] {
			return fmt.Errorf("%s contains unsupported %q", field, v)
		}
		if seen[v] {
			return fmt.Errorf("%s repeats %q", field, v)
		}
		seen[v] = true
	}
	return nil
}

// schemaKeys lists the exact field names allowed in each object of a policy.
// encoding/json matches names case-insensitively and keeps the last of
// duplicate keys, so names are checked here before decoding.
var schemaKeys = map[string]map[string]bool{
	"": set("schema_version", "site_id", "route_id", "mode", "failure_mode", "crs", "limits",
		"allowed_methods", "content_types", "exceptions"),
	"crs": set("paranoia_level", "inbound_threshold"),
	"limits": set("body_bytes", "json_depth", "json_keys", "field_count", "field_name_bytes",
		"field_value_bytes", "multipart_parts", "multipart_header_bytes"),
}

func set(names ...string) map[string]bool {
	m := make(map[string]bool, len(names))
	for _, n := range names {
		m[n] = true
	}
	return m
}

// checkKeys walks the document and rejects duplicate keys in any object and
// keys that are not exact schema names in the top-level, crs, and limits
// objects. Exceptions are rejected as a whole by validate for now.
func checkKeys(b []byte) error {
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.UseNumber()
	type frame struct {
		object  bool
		path    string
		seen    map[string]bool
		wantKey bool
	}
	var stack []*frame
	pending := "" // key of the value about to start, for path tracking
	for {
		tok, err := dec.Token()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return fmt.Errorf("decode: %w", err)
		}
		var top *frame
		if len(stack) > 0 {
			top = stack[len(stack)-1]
		}
		if top != nil && top.object && top.wantKey {
			key, ok := tok.(string)
			if !ok {
				if d, ok := tok.(json.Delim); ok && d == '}' {
					stack = stack[:len(stack)-1]
					continue
				}
				return errors.New("malformed object")
			}
			if top.seen[key] {
				return fmt.Errorf("duplicate key %q", key)
			}
			top.seen[key] = true
			if allowed, checked := schemaKeys[top.path]; checked && len(stack) <= 2 && !allowed[key] {
				return fmt.Errorf("unknown key %q", key)
			}
			top.wantKey = false
			pending = key
			continue
		}
		if top != nil && top.object {
			top.wantKey = true
		}
		switch d, _ := tok.(json.Delim); d {
		case '{':
			path := "?"
			if len(stack) == 0 {
				path = ""
			} else if len(stack) == 1 && top.object {
				path = pending
			}
			stack = append(stack, &frame{object: true, path: path, seen: map[string]bool{}, wantKey: true})
		case '[':
			stack = append(stack, &frame{})
		case '}', ']':
			stack = stack[:len(stack)-1]
		}
	}
}
