package jsoncheck

import (
	"encoding/json"
	"strings"
	"testing"
)

var defaults = Limits{MaxDepth: 32, MaxKeys: 1000, MaxKeyBytes: 256, MaxStringBytes: 65536}

func TestAccepts(t *testing.T) {
	for _, doc := range []string{
		`{}`, `[]`, `0`, `-0.5e+10`, `"x"`, `true`, `false`, `null`,
		` {"a":1, "b":[1,2,{"c":null}], "d":"é😀\n"} `,
		`{"a":{"a":{"a":1}}}`, // same key in different objects is fine
		`{"한글":"값","emoji":"😀"}`,
		`[1.0, -1, 1e5, 1E-5, 0.0]`,
	} {
		if err := Validate([]byte(doc), defaults); err != nil {
			t.Errorf("%s: %v", doc, err)
		}
	}
}

func TestRejects(t *testing.T) {
	deep := strings.Repeat("[", 33) + strings.Repeat("]", 33)
	var many strings.Builder
	many.WriteString("{")
	for i := 0; i < 1001; i++ {
		if i > 0 {
			many.WriteString(",")
		}
		many.WriteString(`"k` + strings.Repeat("x", i%7) + string(rune('a'+i%26)) + itoa(i) + `":1`)
	}
	many.WriteString("}")
	cases := map[string]string{
		"duplicate key":              `{"a":1,"a":2}`,
		"duplicate after escape":     `{"a":1,"\u0061":2}`,
		"duplicate escaped slash":    `{"a/b":1,"a\/b":2}`,
		"duplicate nested":           `{"x":{"k":1,"k":2}}`,
		"too deep":                   deep,
		"too many keys":              many.String(),
		"long key":                   `{"` + strings.Repeat("k", 257) + `":1}`,
		"long string":                `"` + strings.Repeat("s", 65537) + `"`,
		"invalid UTF-8":              "\"\xff\"",
		"overlong UTF-8":             "\"\xc0\xaf\"",
		"lone high surrogate":        `"\ud83d"`,
		"lone low surrogate":         `"\ude00"`,
		"high then non-surrogate":    `"\ud83dA"`,
		"BOM":                        "\xef\xbb\xbf{}",
		"two values":                 `{} {}`,
		"trailing comma object":      `{"a":1,}`,
		"trailing comma array":       `[1,]`,
		"single quotes":              `{'a':1}`,
		"unquoted key":               `{a:1}`,
		"leading zero":               `01`,
		"plus number":                `+1`,
		"bare fraction":              `.5`,
		"NaN":                        `NaN`,
		"control char":               "\"a\tb\"",
		"invalid escape":             `"\x41"`,
		"short unicode escape":       `"\u12"`,
		"truncated":                  `{"q":`,
		"empty":                      ``,
		"whitespace only":            "  \n",
		"comment":                    `{"a":1 /* c */}`,
		"literal prefix":             `tru`,
		"literal with trailing junk": `trueX`,
	}
	for name, doc := range cases {
		if err := Validate([]byte(doc), defaults); err == nil {
			t.Errorf("%s: accepted %.60q", name, doc)
		}
	}
}

func TestBoundaries(t *testing.T) {
	if err := Validate([]byte(strings.Repeat("[", 32)+strings.Repeat("]", 32)), defaults); err != nil {
		t.Errorf("depth 32 rejected: %v", err)
	}
	if err := Validate([]byte(`"`+strings.Repeat("s", 65536)+`"`), defaults); err != nil {
		t.Errorf("65536-byte string rejected: %v", err)
	}
	if err := Validate([]byte(`{"`+strings.Repeat("k", 256)+`":1}`), defaults); err != nil {
		t.Errorf("256-byte key rejected: %v", err)
	}
	// Lengths count decoded bytes: each six-byte escape decodes to one byte.
	esc := `\u0041`
	if err := Validate([]byte(`"`+strings.Repeat(esc, 65536)+`"`), defaults); err != nil {
		t.Errorf("65536 escaped characters rejected: %v", err)
	}
	if err := Validate([]byte(`"`+strings.Repeat(esc, 65537)+`"`), defaults); err == nil {
		t.Error("65537 escaped characters accepted")
	}
	if err := Validate([]byte(`{"`+strings.Repeat(esc, 256)+`":1}`), defaults); err != nil {
		t.Errorf("256 escaped key characters rejected: %v", err)
	}
	if err := Validate([]byte(`{"`+strings.Repeat(esc, 257)+`":1}`), defaults); err == nil {
		t.Error("257 escaped key characters accepted")
	}
	if Validate([]byte(`{}`), Limits{}) != ErrInvalidLimits {
		t.Error("zero limits accepted")
	}
}

func TestErrorsCarryNoContent(t *testing.T) {
	err := Validate([]byte(`{"password":"hunter2","password":"x"}`), defaults)
	if err == nil || strings.Contains(err.Error(), "password") || strings.Contains(err.Error(), "hunter2") {
		t.Fatalf("err = %v", err)
	}
}

func itoa(i int) string {
	b, _ := json.Marshal(i)
	return string(b)
}

// FuzzValidate checks that the validator never panics, is deterministic, and
// never accepts what the standard library rejects as JSON.
func FuzzValidate(f *testing.F) {
	for _, seed := range []string{`{}`, `{"a":[1,2,{"b":"é"}]}`, `{"a":1,"a":2}`, `"😀"`, `[`, "\xff", `-0.0e-0`} {
		f.Add([]byte(seed))
	}
	small := Limits{MaxDepth: 8, MaxKeys: 64, MaxKeyBytes: 64, MaxStringBytes: 256}
	f.Fuzz(func(t *testing.T, b []byte) {
		err1 := Validate(b, small)
		err2 := Validate(b, small)
		if (err1 == nil) != (err2 == nil) {
			t.Fatal("non-deterministic result")
		}
		if err1 == nil && !json.Valid(b) {
			t.Fatalf("accepted input encoding/json rejects: %q", b)
		}
	})
}
