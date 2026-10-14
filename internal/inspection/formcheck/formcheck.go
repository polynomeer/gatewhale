// Package formcheck parses application/x-www-form-urlencoded data and query
// strings strictly (docs/04 section 4). Every field is kept in order,
// including repeated names, and any representation that parsers resolve
// differently is rejected: malformed percent escapes, unescaped ';' (some
// servers treat it as a separator), empty names or empty pairs, and bytes
// that are not UTF-8 after decoding.
package formcheck

import (
	"bytes"
	"errors"
	"fmt"
	"strings"
	"unicode/utf8"
)

// Limits bound the parsed fields. All must be positive.
type Limits struct {
	MaxFields     int // number of name=value pairs
	MaxNameBytes  int // decoded bytes of one name
	MaxValueBytes int // decoded bytes of one value
}

// Field is one decoded name=value pair. A pair without '=' has an empty
// value.
type Field struct {
	Name  string
	Value string
}

// Error describes why input was rejected. Messages carry the pair index and
// a reason only, never content (INV08).
type Error struct {
	Pair   int
	Reason string
}

func (e *Error) Error() string { return fmt.Sprintf("formcheck: %s in pair %d", e.Reason, e.Pair) }

// ErrInvalidLimits is returned for non-positive limits.
var ErrInvalidLimits = errors.New("formcheck: limits must be positive")

// Parse decodes form data or a query string (without the leading '?').
// Empty input is valid and has no fields.
func Parse(data []byte, l Limits) ([]Field, error) {
	if l.MaxFields <= 0 || l.MaxNameBytes <= 0 || l.MaxValueBytes <= 0 {
		return nil, ErrInvalidLimits
	}
	if len(data) == 0 {
		return nil, nil
	}
	// Walk the input in place and stop at the first problem, so rejected
	// input costs at most MaxFields pairs of work and no up-front copy.
	var fields []Field
	for i, rest := 0, data; ; i++ {
		var pair []byte
		end := bytes.IndexByte(rest, '&')
		if end < 0 {
			pair = rest
		} else {
			pair = rest[:end]
		}
		if len(pair) == 0 {
			return nil, &Error{Pair: i, Reason: "empty pair"}
		}
		if len(fields) == l.MaxFields {
			return nil, &Error{Pair: i, Reason: "too many fields"}
		}
		rawName, rawValue, _ := bytes.Cut(pair, []byte("="))
		if len(rawName) > 3*l.MaxNameBytes || len(rawValue) > 3*l.MaxValueBytes {
			// An escape decodes three bytes to one, so longer raw input
			// cannot fit; refuse before decoding it.
			return nil, &Error{Pair: i, Reason: "field too long"}
		}
		name, err := decode(string(rawName))
		if err != nil {
			return nil, &Error{Pair: i, Reason: "name: " + err.Error()}
		}
		if name == "" {
			return nil, &Error{Pair: i, Reason: "empty name"}
		}
		if len(name) > l.MaxNameBytes {
			return nil, &Error{Pair: i, Reason: "name too long"}
		}
		value, err := decode(string(rawValue))
		if err != nil {
			return nil, &Error{Pair: i, Reason: "value: " + err.Error()}
		}
		if len(value) > l.MaxValueBytes {
			return nil, &Error{Pair: i, Reason: "value too long"}
		}
		fields = append(fields, Field{Name: name, Value: value})
		if end < 0 {
			return fields, nil
		}
		rest = rest[end+1:]
		if len(rest) == 0 {
			return nil, &Error{Pair: i + 1, Reason: "empty pair"}
		}
	}
}

// decode applies form decoding: '+' is a space and %XX is a byte. The result
// must be valid UTF-8.
func decode(s string) (string, error) {
	if strings.ContainsRune(s, ';') {
		return "", errors.New("unescaped ';'")
	}
	if !strings.ContainsAny(s, "%+") {
		if !utf8.ValidString(s) {
			return "", errors.New("invalid UTF-8")
		}
		return s, nil
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		switch c := s[i]; c {
		case '+':
			b.WriteByte(' ')
		case '%':
			if i+2 >= len(s) || !isHex(s[i+1]) || !isHex(s[i+2]) {
				return "", errors.New("malformed percent escape")
			}
			b.WriteByte(unhex(s[i+1])<<4 | unhex(s[i+2]))
			i += 2
		default:
			b.WriteByte(c)
		}
	}
	out := b.String()
	if !utf8.ValidString(out) {
		return "", errors.New("invalid UTF-8 after decoding")
	}
	return out, nil
}

func isHex(c byte) bool {
	return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')
}

func unhex(c byte) byte {
	switch {
	case c >= '0' && c <= '9':
		return c - '0'
	case c >= 'a' && c <= 'f':
		return c - 'a' + 10
	default:
		return c - 'A' + 10
	}
}
