package policy

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sort"
	"strconv"
	"unicode/utf16"

	"github.com/polynomeer/gatewhale/internal/inspection/jsoncheck"
)

// canonicalLimits bound documents before canonicalization. Policies are far
// smaller; the bounds only keep the strict parser's work finite.
var canonicalLimits = jsoncheck.Limits{MaxDepth: 32, MaxKeys: 10000, MaxKeyBytes: 1024, MaxStringBytes: 1 << 20}

// Canonical returns the canonical bytes of a JSON document and their SHA-256
// in hex: the single implementation that fixes a policy version's stored
// bytes and hash (docs/05 section 5). The rules follow RFC 8785 (JCS) for the
// values a policy can hold:
//   - no whitespace; object members sorted by the UTF-16 code units of their
//     names; array order preserved;
//   - strings are UTF-8 with only '"', '\\', and U+0000 to U+001F escaped,
//     the latter as \b, \t, \n, \f, \r or as \u00xx in lowercase hex;
//   - numbers must be integers and are written in plain decimal (so 7, not
//     7.0 or 7e0); other numbers are refused, as no policy field holds one.
//     Integers are kept exactly as int64; RFC 8785 would round those
//     beyond 2^53 to a double, which no policy value reaches (the largest
//     is a rule_id below 10^6). Reuse outside policies must cap them.
//
// The input must be strict JSON: duplicate names, invalid UTF-8, and lone
// surrogates are refused rather than repaired, so two different documents
// never canonicalize to the same bytes by accident.
func Canonical(b []byte) ([]byte, string, error) {
	if err := jsoncheck.Validate(b, canonicalLimits); err != nil {
		return nil, "", fmt.Errorf("canonical: %w", err)
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return nil, "", fmt.Errorf("canonical: %w", err)
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, "", errors.New("canonical: trailing data")
	}
	var out bytes.Buffer
	if err := writeCanonical(&out, v); err != nil {
		return nil, "", err
	}
	sum := sha256.Sum256(out.Bytes())
	return out.Bytes(), hex.EncodeToString(sum[:]), nil
}

func writeCanonical(w *bytes.Buffer, v any) error {
	switch x := v.(type) {
	case nil:
		w.WriteString("null")
	case bool:
		w.WriteString(strconv.FormatBool(x))
	case json.Number:
		n, err := strconv.ParseInt(string(x), 10, 64)
		if err != nil {
			return fmt.Errorf("canonical: number %s is not a plain integer", x)
		}
		w.WriteString(strconv.FormatInt(n, 10))
	case string:
		writeString(w, x)
	case []any:
		w.WriteByte('[')
		for i, e := range x {
			if i > 0 {
				w.WriteByte(',')
			}
			if err := writeCanonical(w, e); err != nil {
				return err
			}
		}
		w.WriteByte(']')
	case map[string]any:
		keys := make([]string, 0, len(x))
		for k := range x {
			keys = append(keys, k)
		}
		sort.Slice(keys, func(i, j int) bool { return utf16Less(keys[i], keys[j]) })
		w.WriteByte('{')
		for i, k := range keys {
			if i > 0 {
				w.WriteByte(',')
			}
			writeString(w, k)
			w.WriteByte(':')
			if err := writeCanonical(w, x[k]); err != nil {
				return err
			}
		}
		w.WriteByte('}')
	default:
		return fmt.Errorf("canonical: unexpected value %T", v)
	}
	return nil
}

func writeString(w *bytes.Buffer, s string) {
	w.WriteByte('"')
	for _, r := range s {
		switch r {
		case '"':
			w.WriteString(`\"`)
		case '\\':
			w.WriteString(`\\`)
		case '\b':
			w.WriteString(`\b`)
		case '\t':
			w.WriteString(`\t`)
		case '\n':
			w.WriteString(`\n`)
		case '\f':
			w.WriteString(`\f`)
		case '\r':
			w.WriteString(`\r`)
		default:
			if r < 0x20 {
				fmt.Fprintf(w, `\u%04x`, r)
			} else {
				w.WriteRune(r)
			}
		}
	}
	w.WriteByte('"')
}

// utf16Less orders names by UTF-16 code units, as RFC 8785 requires; it
// differs from byte order only for characters above U+FFFF.
func utf16Less(a, b string) bool {
	ua, ub := utf16.Encode([]rune(a)), utf16.Encode([]rune(b))
	for i := 0; i < len(ua) && i < len(ub); i++ {
		if ua[i] != ub[i] {
			return ua[i] < ub[i]
		}
	}
	return len(ua) < len(ub)
}
