package policy

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/polynomeer/gatewhale/internal/inspection/jsoncheck"
)

// Policy is one route's inspection specification, the content of a policy
// version (specs/policy.schema.json, docs/05 section 2).
type Policy struct {
	SchemaVersion  int         `json:"schema_version"`
	SiteID         string      `json:"site_id"`
	RouteID        string      `json:"route_id"`
	Mode           string      `json:"mode"`
	FailureMode    string      `json:"failure_mode"`
	CRS            CRS         `json:"crs"`
	Limits         Limits      `json:"limits"`
	AllowedMethods []string    `json:"allowed_methods"`
	ContentTypes   []string    `json:"content_types"`
	Exceptions     []Exception `json:"exceptions"`
	// EventFieldNames are the client field names security events may
	// record verbatim (S3-04); every other name is recorded as *.
	EventFieldNames []string `json:"event_field_names,omitempty"`
	// NormalRequests are known-good requests the operator approved for the
	// route; the policy must let each through (docs/05 section 7).
	NormalRequests []NormalRequest `json:"normal_requests,omitempty"`
}

// NormalRequest is one approved known-good request. Path includes the
// query; Body goes with ContentType.
type NormalRequest struct {
	Name        string `json:"name"`
	Method      string `json:"method"`
	Path        string `json:"path"`
	ContentType string `json:"content_type,omitempty"`
	Body        string `json:"body,omitempty"`
}

// Exception removes one CRS detection rule for one field on one exact path
// and method until it expires (docs/05 section 4).
type Exception struct {
	ID        string `json:"id"`
	ExactPath string `json:"exact_path"`
	Method    string `json:"method"`
	RuleID    int    `json:"rule_id"`
	Target    Target `json:"target"`
	Reason    string `json:"reason"`
	Owner     string `json:"owner"`
	ExpiresAt string `json:"expires_at"`
}

// Target names a Coraza collection and one field in it.
type Target struct {
	Collection string `json:"collection"`
	Name       string `json:"name"`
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

// Validate decodes one policy document and checks it completely, as the
// management API, gatewhalectl, and the engine all must (docs/05 section 2):
//
//  1. duplicate keys anywhere, and keys that differ from schema names, are
//     refused before decoding, because encoding/json keeps the last
//     duplicate and matches names case-insensitively;
//  2. the document must satisfy specs/policy.schema.json (ADR013), which
//     closes every object, so no SecLang, include, URL, or other field can
//     be added, and failure_mode can only be fail_closed;
//  3. semantic rules the schema cannot express: lowercase UUIDs, exception
//     rule IDs that are pinned CRS detection rules, field names that cannot
//     break the generated rule configuration, exact normalized paths,
//     methods the policy allows, unique exceptions, and expiry after now in
//     UTC.
//
// Errors name the field and rule only; the document is the caller's own.
func Validate(b []byte, now time.Time) (Policy, error) {
	return validate(b, now, true)
}

func validate(b []byte, now time.Time, requireFuture bool) (Policy, error) {
	// encoding/json would replace invalid UTF-8 and lone surrogates with
	// U+FFFD; refuse them as Canonical does, so a document Validate accepts
	// always has exactly one canonical form.
	if err := jsoncheck.Validate(b, canonicalLimits); err != nil {
		return Policy{}, fmt.Errorf("policy: %w", err)
	}
	if err := checkKeys(b); err != nil {
		return Policy{}, fmt.Errorf("policy: %w", err)
	}
	if err := validateSchema(b); err != nil {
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
	if err := p.validate(now, requireFuture); err != nil {
		return Policy{}, fmt.Errorf("policy: %w", err)
	}
	return p, nil
}

// Parse validates a stored policy version for the engine. It applies every
// rule Validate does except that exceptions may already have expired: a
// node restarting after an exception's expiry must still load the policy,
// and each request applies only the exceptions unexpired at its start
// (docs/05 section 4, T22).
func Parse(b []byte) (Policy, error) {
	return validate(b, time.Time{}, false)
}

func (p Policy) validate(now time.Time, requireFuture bool) error {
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
	seen := map[string]bool{}
	for _, n := range p.EventFieldNames {
		// Coraza and the event masking compare names case-insensitively.
		if seen[strings.ToLower(n)] {
			return errors.New("event_field_names repeats a name (case-insensitively)")
		}
		seen[strings.ToLower(n)] = true
	}
	if err := p.validateNormalRequests(); err != nil {
		return err
	}
	return p.validateExceptions(now, requireFuture)
}

// validateNormalRequests checks that each approved request is one the
// policy's own settings accept as input: an allowed method, a body only
// with an allowed media type, and within the body limit. Whether CRS lets
// it through is judged by compiling the policy (JudgeNormal).
func (p Policy) validateNormalRequests() error {
	names := map[string]bool{}
	for i, r := range p.NormalRequests {
		at := fmt.Sprintf("normal_requests[%d]", i)
		if names[r.Name] {
			return fmt.Errorf("%s.name repeats an earlier request", at)
		}
		names[r.Name] = true
		if !slices.Contains(p.AllowedMethods, r.Method) {
			return fmt.Errorf("%s.method %s is not in allowed_methods", at, r.Method)
		}
		if strings.ContainsRune(r.Path, '#') {
			return fmt.Errorf("%s.path has a fragment", at)
		}
		if (r.Body != "") != (r.ContentType != "") {
			return fmt.Errorf("%s: body and content_type go together", at)
		}
		if r.ContentType != "" {
			media, _, _ := strings.Cut(r.ContentType, ";")
			if !slices.Contains(p.ContentTypes, strings.ToLower(strings.TrimSpace(media))) {
				return fmt.Errorf("%s.content_type is not in content_types", at)
			}
		}
		if len(r.Body) > p.Limits.BodyBytes {
			return fmt.Errorf("%s.body is larger than limits.body_bytes", at)
		}
	}
	return nil
}

// Field names in exception targets become part of the generated rule
// configuration, so they may only use characters with no meaning in SecLang
// target syntax (no ':', '|', ',', ';', '!', '/', quotes, or spaces).
var targetNames = map[string]*regexp.Regexp{
	"ARGS":            regexp.MustCompile(`^[A-Za-z0-9_.\-\[\]]{1,128}$`),
	"ARGS_GET":        regexp.MustCompile(`^[A-Za-z0-9_.\-\[\]]{1,128}$`),
	"ARGS_POST":       regexp.MustCompile(`^[A-Za-z0-9_.\-\[\]]{1,128}$`),
	"REQUEST_HEADERS": regexp.MustCompile(`^[a-z0-9-]{1,128}$`),
	"REQUEST_COOKIES": regexp.MustCompile(`^[A-Za-z0-9_.\-]{1,128}$`),
}

func (p Policy) validateExceptions(now time.Time, requireFuture bool) error {
	allowed := map[string]bool{}
	for _, m := range p.AllowedMethods {
		allowed[m] = true
	}
	ids := map[string]bool{}
	scopes := map[string]bool{}
	for i, e := range p.Exceptions {
		at := fmt.Sprintf("exceptions[%d]", i)
		if !uuidPattern.MatchString(e.ID) {
			return fmt.Errorf("%s.id is not a lowercase UUID", at)
		}
		if ids[e.ID] {
			return fmt.Errorf("%s.id repeats an earlier exception", at)
		}
		ids[e.ID] = true
		if err := exactPath(e.ExactPath); err != nil {
			return fmt.Errorf("%s.exact_path: %w", at, err)
		}
		if !allowed[e.Method] {
			return fmt.Errorf("%s.method %s is not in allowed_methods", at, e.Method)
		}
		inspected, ok := detectionRuleIDs()[e.RuleID]
		if !ok {
			return fmt.Errorf("%s.rule_id %d is not a detection rule of the pinned CRS", at, e.RuleID)
		}
		pattern, ok := targetNames[e.Target.Collection]
		if !ok {
			return fmt.Errorf("%s.target.collection %q is not supported", at, e.Target.Collection)
		}
		if !inspected[e.Target.Collection] {
			return fmt.Errorf("%s: rule %d does not inspect %s, so the exception would have no effect", at, e.RuleID, e.Target.Collection)
		}
		if !pattern.MatchString(e.Target.Name) {
			return fmt.Errorf("%s.target.name has characters not allowed for %s", at, e.Target.Collection)
		}
		// Coraza compares target names case-insensitively, so names that
		// differ only in case are the same exception.
		scope := strings.Join([]string{e.ExactPath, e.Method, fmt.Sprint(e.RuleID), e.Target.Collection, strings.ToLower(e.Target.Name)}, "\x00")
		if scopes[scope] {
			return fmt.Errorf("%s repeats the path, method, rule, and target of an earlier exception", at)
		}
		scopes[scope] = true
		for field, v := range map[string]string{"reason": e.Reason, "owner": e.Owner} {
			if strings.ContainsFunc(v, isControl) {
				return fmt.Errorf("%s.%s contains control characters", at, field)
			}
		}
		if !strings.HasSuffix(e.ExpiresAt, "Z") {
			return fmt.Errorf("%s.expires_at must be UTC (Z)", at)
		}
		exp, err := time.Parse(time.RFC3339, e.ExpiresAt)
		if err != nil {
			return fmt.Errorf("%s.expires_at is not an RFC 3339 time", at)
		}
		if requireFuture && !exp.After(now) {
			return fmt.Errorf("%s.expires_at is not in the future", at)
		}
	}
	return nil
}

func isControl(r rune) bool { return r < 0x20 || r == 0x7f || (r >= 0x80 && r < 0xa0) }

// pathChars is RFC 3986 pchar without percent-encoding and without the
// quote, comma, and semicolon characters that delimit SecLang operators and
// action lists. specs/policy.schema.json carries the same pattern.
var pathChars = regexp.MustCompile(`^/([A-Za-z0-9._~!$&()*+=:@-]+(/[A-Za-z0-9._~!$&()*+=:@-]+)*/?)?$`)

// exactPath accepts only paths the proxy forwards unchanged after its path
// normalization (docs/04 section 5): unreserved and a few sub-delimiter
// characters, no percent-encoding, and no empty, dot, or dot-dot segments,
// so an exception names a path that reaches the engine in that spelling
// and its value cannot change the syntax of generated rule configuration.
func exactPath(p string) error {
	if !pathChars.MatchString(p) {
		return errors.New("must be / followed by segments of letters, digits, and -._~!$&()*+=:@")
	}
	// A trailing slash is a distinct, valid path; an empty segment
	// elsewhere is "//", which the proxy does not merge (merge_slashes off).
	segs := strings.Split(p[1:], "/")
	for i, seg := range segs {
		if seg == "" && i < len(segs)-1 {
			return errors.New("must not contain empty segments")
		}
		if seg == "." || seg == ".." {
			return errors.New("must not contain . or .. segments")
		}
	}
	return nil
}

func (l Limits) validate() error {
	checks := []struct {
		name       string
		value, max int
	}{
		{"body_bytes", l.BodyBytes, 256 << 10},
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
		"allowed_methods", "content_types", "exceptions", "event_field_names", "normal_requests"),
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
// objects; the schema closes the exception objects.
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
