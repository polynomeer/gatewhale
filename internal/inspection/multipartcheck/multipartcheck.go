// Package multipartcheck validates multipart/form-data bodies strictly
// (RFC 7578, docs/04 section 4). Multipart parsers disagree on preambles,
// epilogues, bare LF line breaks, header quoting, and boundary handling, so
// anything outside the plain form shape is rejected. File parts are not
// supported in v0.1 and are refused.
package multipartcheck

import (
	"bytes"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"unicode/utf8"
)

// Limits bound the parts. All must be positive.
type Limits struct {
	MaxParts       int // number of parts
	MaxHeaderBytes int // part header bytes summed over all parts
	MaxNameBytes   int // bytes of one field name
	MaxValueBytes  int // bytes of one part body
}

// Field is one form-data part.
type Field struct {
	Name  string
	Value string
}

// Error describes why a body was rejected. Messages carry the part index and
// a reason only, never content (INV08).
type Error struct {
	Part   int
	Reason string
}

func (e *Error) Error() string { return fmt.Sprintf("multipartcheck: %s in part %d", e.Reason, e.Part) }

// ErrInvalidLimits is returned for non-positive limits.
var ErrInvalidLimits = errors.New("multipartcheck: limits must be positive")

// ValidBoundary reports whether b is a boundary RFC 2046 allows: 1 to 70
// characters from bchars, not ending in a space.
func ValidBoundary(b string) bool {
	if len(b) < 1 || len(b) > 70 || strings.HasSuffix(b, " ") {
		return false
	}
	for i := 0; i < len(b); i++ {
		c := b[i]
		switch {
		case c >= '0' && c <= '9', c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z':
		case strings.IndexByte("'()+_,-./:=? ", c) >= 0:
		default:
			return false
		}
	}
	return true
}

// strictContentType is the only multipart Content-Type shape accepted: the
// type, one boundary parameter, and an unquoted boundary of characters that
// are both RFC 2046 bchars and RFC 9110 token characters.
var strictContentType = regexp.MustCompile(`^(?i:multipart/form-data);[ \t]*(?i:boundary)=([0-9A-Za-z'+_.\-]{1,70})[ \t]*$`)

// BoundaryFromContentType extracts the boundary from a raw Content-Type
// value. Parsers disagree on extra or repeated parameters: Go's mime package
// lets "boundary*" (RFC 2231) override "boundary" and accepts other
// parameters, while PHP finds the first "boundary" substring and Python takes
// the first boundary parameter. Any value whose boundary is not obvious to
// all of them is refused, so the body is checked with the same boundary a
// backend will use.
func BoundaryFromContentType(raw string) (string, error) {
	// The anchored pattern allows exactly one parameter, and token characters
	// exclude ';' and '=', so no second or RFC 2231 boundary can follow. The
	// boundary value itself may contain the word, as browsers' do.
	m := strictContentType.FindStringSubmatch(raw)
	if m == nil {
		return "", errors.New("multipartcheck: content type must be multipart/form-data with only an unquoted boundary")
	}
	return m[1], nil
}

var crlf = []byte("\r\n")

// Parse validates body against boundary and returns the fields in order.
// The body must start with the first delimiter (no preamble) and end with
// the close delimiter optionally followed by CRLF (no epilogue).
func Parse(body []byte, boundary string, l Limits) ([]Field, error) {
	if l.MaxParts <= 0 || l.MaxHeaderBytes <= 0 || l.MaxNameBytes <= 0 || l.MaxValueBytes <= 0 {
		return nil, ErrInvalidLimits
	}
	if !ValidBoundary(boundary) {
		return nil, &Error{Part: 0, Reason: "invalid boundary"}
	}
	first := []byte("--" + boundary + "\r\n")
	delim := []byte("\r\n--" + boundary)
	if !bytes.HasPrefix(body, first) {
		return nil, &Error{Part: 0, Reason: "body does not start with the boundary"}
	}
	rest := body[len(first):]
	var fields []Field
	headerBytes := 0
	for part := 0; ; part++ {
		if part == l.MaxParts {
			return nil, &Error{Part: part, Reason: "too many parts"}
		}
		end := bytes.Index(rest, []byte("\r\n\r\n"))
		if end < 0 {
			return nil, &Error{Part: part, Reason: "unterminated part headers"}
		}
		headerBytes += end + 4
		if headerBytes > l.MaxHeaderBytes {
			return nil, &Error{Part: part, Reason: "part headers too large"}
		}
		name, err := partHeaders(rest[:end], l)
		if err != nil {
			return nil, &Error{Part: part, Reason: err.Error()}
		}
		rest = rest[end+4:]

		next := bytes.Index(rest, delim)
		if next < 0 {
			return nil, &Error{Part: part, Reason: "missing closing boundary"}
		}
		value := rest[:next]
		if bytes.Contains(value, []byte("--"+boundary)) {
			// A dash-boundary inside a value, for example right after the
			// header block, is read as a delimiter by other parsers.
			return nil, &Error{Part: part, Reason: "boundary inside value"}
		}
		if len(value) > l.MaxValueBytes {
			return nil, &Error{Part: part, Reason: "value too long"}
		}
		if !utf8.Valid(value) {
			return nil, &Error{Part: part, Reason: "value is not UTF-8"}
		}
		if bytes.IndexByte(value, '\n') >= 0 && !onlyCRLF(value) {
			return nil, &Error{Part: part, Reason: "bare line break in value"}
		}
		fields = append(fields, Field{Name: name, Value: string(value)})
		rest = rest[next+len(delim):]

		switch {
		case bytes.HasPrefix(rest, crlf):
			rest = rest[2:]
		case bytes.HasPrefix(rest, []byte("--")):
			rest = rest[2:]
			if len(rest) != 0 && !bytes.Equal(rest, crlf) {
				return nil, &Error{Part: part, Reason: "data after the closing boundary"}
			}
			return fields, nil
		default:
			// Transport padding after a delimiter is legal in RFC 2046 but
			// parsers disagree on it.
			return nil, &Error{Part: part, Reason: "unexpected bytes after boundary"}
		}
	}
}

// partHeaders checks one part's header block and returns the field name.
// Only Content-Disposition (required, form-data with a name and no
// filename) and an optional Content-Type are allowed, once each.
func partHeaders(block []byte, l Limits) (string, error) {
	var name string
	seen := map[string]bool{}
	for _, line := range bytes.Split(block, crlf) {
		if bytes.IndexByte(line, '\n') >= 0 || bytes.IndexByte(line, '\r') >= 0 {
			return "", errors.New("bare line break in part headers")
		}
		for _, c := range line {
			if (c < 0x20 && c != '\t') || c == 0x7f {
				return "", errors.New("control character in part header")
			}
		}
		k, v, ok := bytes.Cut(line, []byte(":"))
		if !ok || len(k) == 0 || !isToken(k) {
			return "", errors.New("malformed part header")
		}
		key := strings.ToLower(string(k))
		if seen[key] {
			return "", errors.New("duplicate part header")
		}
		seen[key] = true
		value := strings.TrimSpace(string(v))
		switch key {
		case "content-disposition":
			n, err := disposition(value)
			if err != nil {
				return "", err
			}
			name = n
		case "content-type":
			// Only plain text fields: files are not supported, and other
			// types would need their own parser.
			if !strings.EqualFold(value, "text/plain") && !strings.EqualFold(value, "text/plain; charset=utf-8") {
				return "", errors.New("unsupported part content type")
			}
		default:
			return "", errors.New("unsupported part header")
		}
	}
	if name == "" {
		return "", errors.New("missing form-data name")
	}
	if len(name) > l.MaxNameBytes {
		return "", errors.New("name too long")
	}
	return name, nil
}

// disposition parses `form-data; name="x"` strictly: exactly one name
// parameter in plain double quotes without backslashes, and no filename.
func disposition(v string) (string, error) {
	typ, params, ok := strings.Cut(v, ";")
	if !ok || !strings.EqualFold(strings.TrimSpace(typ), "form-data") {
		return "", errors.New("content disposition is not form-data")
	}
	var name string
	haveName := false
	for _, p := range strings.Split(params, ";") {
		k, val, ok := strings.Cut(strings.TrimSpace(p), "=")
		if !ok {
			return "", errors.New("malformed disposition parameter")
		}
		switch strings.ToLower(k) {
		case "name":
			if haveName {
				return "", errors.New("duplicate name parameter")
			}
			if len(val) < 2 || val[0] != '"' || val[len(val)-1] != '"' {
				return "", errors.New("unquoted name")
			}
			inner := val[1 : len(val)-1]
			if strings.ContainsAny(inner, "\"\\\r\n") || !utf8.ValidString(inner) {
				return "", errors.New("ambiguous name quoting")
			}
			name, haveName = inner, true
		case "filename", "filename*":
			return "", errors.New("file parts are not supported")
		default:
			return "", errors.New("unsupported disposition parameter")
		}
	}
	return name, nil
}

// onlyCRLF reports whether every '\n' in b is preceded by '\r'.
func onlyCRLF(b []byte) bool {
	for i := 0; i < len(b); i++ {
		if b[i] == '\n' && (i == 0 || b[i-1] != '\r') {
			return false
		}
	}
	return true
}

// isToken reports whether b is an RFC 9110 token (a header field name).
func isToken(b []byte) bool {
	for _, c := range b {
		switch {
		case c >= '0' && c <= '9', c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z':
		case strings.IndexByte("!#$%&'*+-.^_`|~", c) >= 0:
		default:
			return false
		}
	}
	return true
}
