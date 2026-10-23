package policy

import (
	"os"
	"path/filepath"
	"testing"
)

func TestCanonicalIgnoresFormatting(t *testing.T) {
	a := `{"b":[1,"x/y"],"a":"caf` + "\u00e9" + `","c":{"z":true,"y":null}}`
	variants := []string{
		a,
		" {\n  \"c\" : { \"y\" : null , \"z\" : true } ,\n  \"a\" : \"caf" + `\u00e9` + "\" ,\n  \"b\" : [ 1 , \"x" + `\/` + "y\" ]\n}\n",
		`{"` + `\u0061` + `":"caf` + `\u00e9` + `","b":[1,"x/y"],"c":{"y":null,"z":true}}`,
	}
	want, wantHash, err := Canonical([]byte(a))
	if err != nil {
		t.Fatal(err)
	}
	if string(want) != `{"a":"caf`+"\u00e9"+`","b":[1,"x/y"],"c":{"y":null,"z":true}}` {
		t.Fatalf("canonical = %s", want)
	}
	for _, v := range variants {
		got, h, err := Canonical([]byte(v))
		if err != nil || string(got) != string(want) || h != wantHash {
			t.Errorf("%q -> %s %s %v; want %s", v, got, h, err, want)
		}
	}
	// Array order is content.
	if _, h, _ := Canonical([]byte(`{"b":["x/y",1],"a":"caf` + "\u00e9" + `","c":{"z":true,"y":null}}`)); h == wantHash {
		t.Error("reordered array has the same hash")
	}
}

func TestCanonicalStringsAndNumbers(t *testing.T) {
	got, _, err := Canonical([]byte(`{"s":"` + `\u001f\b\t\n\f\r\"\\\u2028` + `\ud83d\ude00` + `","n":-0,"m":262144}`))
	if err != nil {
		t.Fatal(err)
	}
	want := `{"m":262144,"n":0,"s":"` + `\u001f\b\t\n\f\r\"\\` + "\u2028\U0001F600" + `"}`
	if string(got) != want {
		t.Fatalf("got  %s\nwant %s", got, want)
	}
	// RFC 8785 orders names by UTF-16 code units: U+1F600 (D83D DE00)
	// sorts before U+FFFD, unlike UTF-8 byte order.
	got, _, err = Canonical([]byte(`{"` + `\ufffd` + `":1,"` + `\ud83d\ude00` + `":2}`))
	if err != nil || string(got) != "{\"\U0001F600\":2,\"\ufffd\":1}" {
		t.Fatalf("UTF-16 order: %s, %v", got, err)
	}
}

func TestCanonicalRefusesAmbiguousInput(t *testing.T) {
	for name, doc := range map[string]string{
		"decimal integer":   `{"a":1.0}`,
		"exponent":          `{"a":1e0}`,
		"fraction":          `{"a":0.5}`,
		"beyond int64":      `{"a":9223372036854775808}`,
		"duplicate":         `{"a":1,"a":2}`,
		"escaped duplicate": `{"a":1,"` + `\u0061` + `":2}`,
		"invalid UTF-8":     "{\"a\":\"\xff\"}",
		"lone surrogate":    `{"a":"` + `\ud800` + `"}`,
		"trailing data":     `{"a":1} {}`,
		"not JSON":          `{a:1}`,
	} {
		if _, _, err := Canonical([]byte(doc)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestCanonicalIsIdempotentAndValid(t *testing.T) {
	for _, name := range []string{"policy.detect-only.json", "policy.block-with-exception.json"} {
		b, err := os.ReadFile(filepath.Join("..", "..", "examples", name))
		if err != nil {
			t.Fatal(err)
		}
		c1, h1, err := Canonical(b)
		if err != nil {
			t.Fatal(err)
		}
		c2, h2, err := Canonical(c1)
		if err != nil || string(c1) != string(c2) || h1 != h2 {
			t.Fatalf("%s: canonical form is not stable", name)
		}
		if _, err := Validate(c1, now); err != nil {
			t.Fatalf("%s: canonical bytes fail validation: %v", name, err)
		}
	}
}

// The canonical hash of the published example is pinned: a change to the
// canonicalization rules changes every stored version's hash and must be a
// deliberate, reviewed change.
func TestCanonicalHashIsPinned(t *testing.T) {
	b, err := os.ReadFile(filepath.Join("..", "..", "examples", "policy.detect-only.json"))
	if err != nil {
		t.Fatal(err)
	}
	_, h, err := Canonical(b)
	if err != nil {
		t.Fatal(err)
	}
	const want = "af019ffbbae741e2ffa76264d8000458b661691b3d5c6f270ac5a68e9b0a0487"
	if h != want {
		t.Fatalf("canonical hash = %s, want %s", h, want)
	}
}
