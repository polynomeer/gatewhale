// Package jsoncheck validates JSON request bodies strictly before inspection
// (docs/04 section 4). It reads tokens directly instead of using
// encoding/json because the standard decoder replaces invalid UTF-8 and lone
// surrogate escapes with U+FFFD and keeps the last of duplicate keys; a WAF
// and a backend that resolve such input differently disagree about what was
// inspected. Anything ambiguous is rejected.
package jsoncheck

import (
	"errors"
	"fmt"
	"strings"
	"unicode/utf16"
	"unicode/utf8"
)

// Limits bound the document structure. All must be positive.
type Limits struct {
	MaxDepth       int // nesting of objects and arrays
	MaxKeys        int // object keys across the whole document
	MaxKeyBytes    int // decoded bytes of one key
	MaxStringBytes int // decoded bytes of one string value
}

// Error describes why a body was rejected. Messages name the problem and a
// byte offset only, never body content (INV08).
type Error struct {
	Offset int
	Reason string
}

func (e *Error) Error() string { return fmt.Sprintf("jsoncheck: %s at byte %d", e.Reason, e.Offset) }

// ErrInvalidLimits is returned for non-positive limits.
var ErrInvalidLimits = errors.New("jsoncheck: limits must be positive")

// Validate reports whether body is exactly one JSON value (RFC 8259) within
// the limits, with valid UTF-8, no lone surrogate escapes, no byte order
// mark, no duplicate keys in any object (compared after unescaping), and
// nothing but whitespace after the value.
func Validate(body []byte, l Limits) error {
	if l.MaxDepth <= 0 || l.MaxKeys <= 0 || l.MaxKeyBytes <= 0 || l.MaxStringBytes <= 0 {
		return ErrInvalidLimits
	}
	if !utf8.Valid(body) {
		return &Error{Offset: firstInvalidUTF8(body), Reason: "invalid UTF-8"}
	}
	p := &parser{b: body, l: l}
	p.skipSpace()
	if p.i == len(p.b) {
		return p.fail("empty body")
	}
	if err := p.value(0); err != nil {
		return err
	}
	p.skipSpace()
	if p.i != len(p.b) {
		return p.fail("data after the top-level value")
	}
	return nil
}

type parser struct {
	b    []byte
	i    int
	l    Limits
	keys int
}

func (p *parser) fail(reason string) error { return &Error{Offset: p.i, Reason: reason} }

func (p *parser) skipSpace() {
	for p.i < len(p.b) {
		switch p.b[p.i] {
		case ' ', '\t', '\n', '\r':
			p.i++
		default:
			return
		}
	}
}

func (p *parser) value(depth int) error {
	if p.i >= len(p.b) {
		return p.fail("unexpected end")
	}
	switch c := p.b[p.i]; {
	case c == '{':
		return p.object(depth + 1)
	case c == '[':
		return p.array(depth + 1)
	case c == '"':
		s, err := p.str(p.l.MaxStringBytes, "string value too long")
		_ = s
		return err
	case c == '-' || (c >= '0' && c <= '9'):
		return p.number()
	case c == 't':
		return p.literal("true")
	case c == 'f':
		return p.literal("false")
	case c == 'n':
		return p.literal("null")
	default:
		return p.fail("unexpected character")
	}
}

func (p *parser) object(depth int) error {
	if depth > p.l.MaxDepth {
		return p.fail("nesting too deep")
	}
	p.i++ // {
	seen := map[string]struct{}{}
	p.skipSpace()
	if p.i < len(p.b) && p.b[p.i] == '}' {
		p.i++
		return nil
	}
	for {
		p.skipSpace()
		if p.i >= len(p.b) || p.b[p.i] != '"' {
			return p.fail("expected object key")
		}
		keyAt := p.i
		key, err := p.str(p.l.MaxKeyBytes, "object key too long")
		if err != nil {
			return err
		}
		if _, dup := seen[key]; dup {
			return &Error{Offset: keyAt, Reason: "duplicate object key"}
		}
		seen[key] = struct{}{}
		p.keys++
		if p.keys > p.l.MaxKeys {
			return &Error{Offset: keyAt, Reason: "too many object keys"}
		}
		p.skipSpace()
		if p.i >= len(p.b) || p.b[p.i] != ':' {
			return p.fail("expected ':'")
		}
		p.i++
		p.skipSpace()
		if err := p.value(depth); err != nil {
			return err
		}
		p.skipSpace()
		if p.i >= len(p.b) {
			return p.fail("unexpected end in object")
		}
		switch p.b[p.i] {
		case ',':
			p.i++
		case '}':
			p.i++
			return nil
		default:
			return p.fail("expected ',' or '}'")
		}
	}
}

func (p *parser) array(depth int) error {
	if depth > p.l.MaxDepth {
		return p.fail("nesting too deep")
	}
	p.i++ // [
	p.skipSpace()
	if p.i < len(p.b) && p.b[p.i] == ']' {
		p.i++
		return nil
	}
	for {
		p.skipSpace()
		if err := p.value(depth); err != nil {
			return err
		}
		p.skipSpace()
		if p.i >= len(p.b) {
			return p.fail("unexpected end in array")
		}
		switch p.b[p.i] {
		case ',':
			p.i++
		case ']':
			p.i++
			return nil
		default:
			return p.fail("expected ',' or ']'")
		}
	}
}

// str reads a string starting at the opening quote and returns its decoded
// value. Control characters, invalid escapes, and lone surrogates are
// errors; max bounds the decoded length in bytes.
func (p *parser) str(max int, tooLong string) (string, error) {
	p.i++ // opening quote
	var sb strings.Builder
	for {
		if p.i >= len(p.b) {
			return "", p.fail("unterminated string")
		}
		c := p.b[p.i]
		switch {
		case c == '"':
			p.i++
			return sb.String(), nil
		case c < 0x20:
			return "", p.fail("control character in string")
		case c == '\\':
			r, err := p.escape()
			if err != nil {
				return "", err
			}
			sb.WriteRune(r)
		default:
			_, size := utf8.DecodeRune(p.b[p.i:])
			sb.Write(p.b[p.i : p.i+size])
			p.i += size
		}
		if sb.Len() > max {
			return "", p.fail(tooLong)
		}
	}
}

// escape decodes one escape sequence starting at the backslash.
func (p *parser) escape() (rune, error) {
	if p.i+1 >= len(p.b) {
		return 0, p.fail("unterminated escape")
	}
	c := p.b[p.i+1]
	p.i += 2
	switch c {
	case '"', '\\', '/':
		return rune(c), nil
	case 'b':
		return '\b', nil
	case 'f':
		return '\f', nil
	case 'n':
		return '\n', nil
	case 'r':
		return '\r', nil
	case 't':
		return '\t', nil
	case 'u':
		r, err := p.hex4()
		if err != nil {
			return 0, err
		}
		switch {
		case utf16.IsSurrogate(r) && r < 0xdc00:
			// A high surrogate must be followed by an escaped low one.
			if p.i+1 >= len(p.b) || p.b[p.i] != '\\' || p.b[p.i+1] != 'u' {
				return 0, p.fail("lone surrogate escape")
			}
			p.i += 2
			lo, err := p.hex4()
			if err != nil {
				return 0, err
			}
			if lo < 0xdc00 || lo > 0xdfff {
				return 0, p.fail("lone surrogate escape")
			}
			return utf16.DecodeRune(r, lo), nil
		case utf16.IsSurrogate(r):
			return 0, p.fail("lone surrogate escape")
		}
		return r, nil
	default:
		return 0, p.fail("invalid escape")
	}
}

func (p *parser) hex4() (rune, error) {
	if p.i+4 > len(p.b) {
		return 0, p.fail("short unicode escape")
	}
	var r rune
	for _, c := range p.b[p.i : p.i+4] {
		r <<= 4
		switch {
		case c >= '0' && c <= '9':
			r |= rune(c - '0')
		case c >= 'a' && c <= 'f':
			r |= rune(c-'a') + 10
		case c >= 'A' && c <= 'F':
			r |= rune(c-'A') + 10
		default:
			return 0, p.fail("invalid unicode escape")
		}
	}
	p.i += 4
	return r, nil
}

// number follows the RFC 8259 grammar: -? int frac? exp?
func (p *parser) number() error {
	if p.b[p.i] == '-' {
		p.i++
	}
	if p.i >= len(p.b) {
		return p.fail("invalid number")
	}
	switch c := p.b[p.i]; {
	case c == '0':
		p.i++
	case c >= '1' && c <= '9':
		p.digits()
	default:
		return p.fail("invalid number")
	}
	if p.i < len(p.b) && p.b[p.i] == '.' {
		p.i++
		if !p.digits() {
			return p.fail("invalid number")
		}
	}
	if p.i < len(p.b) && (p.b[p.i] == 'e' || p.b[p.i] == 'E') {
		p.i++
		if p.i < len(p.b) && (p.b[p.i] == '+' || p.b[p.i] == '-') {
			p.i++
		}
		if !p.digits() {
			return p.fail("invalid number")
		}
	}
	return nil
}

func (p *parser) digits() bool {
	start := p.i
	for p.i < len(p.b) && p.b[p.i] >= '0' && p.b[p.i] <= '9' {
		p.i++
	}
	return p.i > start
}

func (p *parser) literal(word string) error {
	if !strings.HasPrefix(string(p.b[p.i:min(len(p.b), p.i+len(word))]), word) {
		return p.fail("invalid literal")
	}
	p.i += len(word)
	return nil
}

func firstInvalidUTF8(b []byte) int {
	for i := 0; i < len(b); {
		r, size := utf8.DecodeRune(b[i:])
		if r == utf8.RuneError && size <= 1 {
			return i
		}
		i += size
	}
	return len(b)
}
