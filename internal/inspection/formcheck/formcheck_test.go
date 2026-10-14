package formcheck

import (
	"bytes"
	"net/url"
	"reflect"
	"strings"
	"testing"
)

var defaults = Limits{MaxFields: 1000, MaxNameBytes: 256, MaxValueBytes: 65536}

func TestParseKeepsOrderAndDuplicates(t *testing.T) {
	got, err := Parse([]byte("b=2&a=1&b=3&flag&q=hello+world&e=%E2%9C%93&empty="), defaults)
	if err != nil {
		t.Fatal(err)
	}
	want := []Field{{"b", "2"}, {"a", "1"}, {"b", "3"}, {"flag", ""}, {"q", "hello world"}, {"e", "✓"}, {"empty", ""}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v\nwant %v", got, want)
	}
	if f, err := Parse(nil, defaults); err != nil || f != nil {
		t.Fatalf("empty input = %v, %v", f, err)
	}
}

func TestParseRejects(t *testing.T) {
	cases := map[string]string{
		"bad escape":          "a=%zz",
		"truncated escape":    "a=%4",
		"escape at end":       "a=%",
		"semicolon":           "a=1;b=2",
		"semicolon in name":   "a;b=1",
		"empty pair middle":   "a=1&&b=2",
		"empty pair trailing": "a=1&",
		"empty pair leading":  "&a=1",
		"empty name":          "=1",
		"empty encoded name":  "%20=1&=2",
		"invalid UTF-8 raw":   "a=\xff",
		"invalid UTF-8 esc":   "a=%ff",
		"overlong esc":        "a=%c0%af",
	}
	for name, in := range cases {
		if _, err := Parse([]byte(in), defaults); err == nil {
			t.Errorf("%s: accepted %q", name, in)
		}
	}
}

func TestLimits(t *testing.T) {
	var many []string
	for i := 0; i < 1000; i++ {
		many = append(many, "f=1")
	}
	if _, err := Parse([]byte(strings.Join(many, "&")), defaults); err != nil {
		t.Errorf("1000 fields rejected: %v", err)
	}
	if _, err := Parse([]byte(strings.Join(append(many, "f=1"), "&")), defaults); err == nil {
		t.Error("1001 fields accepted")
	}
	if _, err := Parse([]byte(strings.Repeat("n", 256)+"=1"), defaults); err != nil {
		t.Errorf("256-byte name rejected: %v", err)
	}
	if _, err := Parse([]byte(strings.Repeat("n", 257)+"=1"), defaults); err == nil {
		t.Error("257-byte name accepted")
	}
	// Lengths count decoded bytes: %41 decodes to one byte.
	if _, err := Parse([]byte("v="+strings.Repeat("%41", 65536)), defaults); err != nil {
		t.Errorf("65536 decoded value bytes rejected: %v", err)
	}
	if _, err := Parse([]byte("v="+strings.Repeat("%41", 65537)), defaults); err == nil {
		t.Error("65537 decoded value bytes accepted")
	}
	if _, err := Parse([]byte("a=1"), Limits{}); err != ErrInvalidLimits {
		t.Error("zero limits accepted")
	}
}

func TestErrorsCarryNoContent(t *testing.T) {
	_, err := Parse([]byte("password=hunter2;x"), defaults)
	if err == nil || strings.Contains(err.Error(), "hunter2") || strings.Contains(err.Error(), "password") {
		t.Fatalf("err = %v", err)
	}
}

// FuzzParse checks that the parser never panics, never accepts what
// net/url rejects, and agrees with net/url on every name's values and their
// order when it accepts.
func FuzzParse(f *testing.F) {
	for _, seed := range []string{"a=1&b=2&a=3", "q=hello+world", "x=%E2%9C%93", "a=%zz", "a;b", "", "=", "&&"} {
		f.Add([]byte(seed))
	}
	small := Limits{MaxFields: 64, MaxNameBytes: 64, MaxValueBytes: 256}
	f.Fuzz(func(t *testing.T, b []byte) {
		fields, err := Parse(b, small)
		if err != nil {
			return
		}
		std, stdErr := url.ParseQuery(string(b))
		if stdErr != nil {
			t.Fatalf("accepted %q that net/url rejects: %v", b, stdErr)
		}
		mine := url.Values{}
		for _, fl := range fields {
			mine[fl.Name] = append(mine[fl.Name], fl.Value)
		}
		if !reflect.DeepEqual(mine, std) {
			t.Fatalf("disagree on %q:\n mine %v\n std  %v", b, mine, std)
		}
	})
}

// Rejected input must not cost work proportional to its size: a 1 MiB body
// of empty pairs or of more pairs than the limit fails early.
func TestRejectedInputIsCheap(t *testing.T) {
	for name, body := range map[string][]byte{
		"empty pairs": bytes.Repeat([]byte("&"), 1<<20),
		"many pairs":  bytes.Repeat([]byte("a&"), 1<<19),
		"long name":   bytes.Repeat([]byte("n"), 1<<20),
	} {
		allocs := testing.AllocsPerRun(5, func() {
			if _, err := Parse(body, defaults); err == nil {
				t.Fatalf("%s accepted", name)
			}
		})
		if allocs > 3*float64(defaults.MaxFields)+50 {
			t.Errorf("%s: %.0f allocations for a rejected 1 MiB input", name, allocs)
		}
	}
}
