package multipartcheck

import (
	"bytes"
	"io"
	"mime/multipart"
	"reflect"
	"strings"
	"testing"
)

var defaults = Limits{MaxParts: 32, MaxHeaderBytes: 8192, MaxNameBytes: 256, MaxValueBytes: 65536}

const b = "xYzZY"

func part(name, value string) string {
	return "--" + b + "\r\nContent-Disposition: form-data; name=\"" + name + "\"\r\n\r\n" + value + "\r\n"
}

func closeB() string { return "--" + b + "--\r\n" }

func TestParseValid(t *testing.T) {
	body := part("a", "1") + part("a", "2") + "--" + b + "\r\nContent-Disposition: form-data; name=\"t\"\r\nContent-Type: text/plain\r\n\r\nline1\r\nline2\r\n" + closeB()
	got, err := Parse([]byte(body), b, defaults)
	if err != nil {
		t.Fatal(err)
	}
	want := []Field{{"a", "1"}, {"a", "2"}, {"t", "line1\r\nline2"}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v want %v", got, want)
	}
	// No CRLF after the close delimiter is fine too.
	if _, err := Parse([]byte(part("a", "1")+"--"+b+"--"), b, defaults); err != nil {
		t.Fatal(err)
	}
}

// What the Go standard library writes must be accepted.
func TestAcceptsStandardWriter(t *testing.T) {
	var buf bytes.Buffer
	w := multipart.NewWriter(&buf)
	w.WriteField("q", "whale")
	w.WriteField("note", "한글 ✓")
	w.Close()
	got, err := Parse(buf.Bytes(), w.Boundary(), defaults)
	if err != nil || len(got) != 2 || got[1].Value != "한글 ✓" {
		t.Fatalf("got %v, %v", got, err)
	}
}

func TestRejects(t *testing.T) {
	cd := func(params string) string {
		return "--" + b + "\r\nContent-Disposition: " + params + "\r\n\r\nv\r\n" + closeB()
	}
	cases := map[string]string{
		"preamble":                     "hello\r\n" + part("a", "1") + closeB(),
		"epilogue":                     part("a", "1") + closeB() + "trailing",
		"no close":                     part("a", "1"),
		"bare LF delimiter":            "--" + b + "\nContent-Disposition: form-data; name=\"a\"\n\n1\n--" + b + "--",
		"bare LF in value":             part("a", "x\ny") + closeB(),
		"file part":                    cd(`form-data; name="f"; filename="a.txt"`),
		"file part star":               cd(`form-data; name="f"; filename*=UTF-8''a.txt`),
		"no name":                      cd(`form-data`),
		"empty name":                   cd(`form-data; name=""`),
		"unquoted name":                cd(`form-data; name=a`),
		"escaped quote in name":        cd(`form-data; name="a\"b"`),
		"duplicate name param":         cd(`form-data; name="a"; name="b"`),
		"unknown param":                cd(`form-data; name="a"; size=3`),
		"not form-data":                cd(`attachment; name="a"`),
		"duplicate disposition":        "--" + b + "\r\nContent-Disposition: form-data; name=\"a\"\r\nContent-Disposition: form-data; name=\"b\"\r\n\r\nv\r\n" + closeB(),
		"transfer encoding":            "--" + b + "\r\nContent-Disposition: form-data; name=\"a\"\r\nContent-Transfer-Encoding: base64\r\n\r\ndg==\r\n" + closeB(),
		"binary part type":             "--" + b + "\r\nContent-Disposition: form-data; name=\"a\"\r\nContent-Type: application/octet-stream\r\n\r\nv\r\n" + closeB(),
		"padding after boundary":       "--" + b + "  \r\nContent-Disposition: form-data; name=\"a\"\r\n\r\nv\r\n" + closeB(),
		"invalid UTF-8 value":          part("a", "\xff") + closeB(),
		"header without colon":         "--" + b + "\r\nContent-Disposition form-data\r\n\r\nv\r\n" + closeB(),
		"wrong boundary":               strings.ReplaceAll(part("a", "1")+closeB(), b, "other"),
		"boundary right after headers": "--" + b + "\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\n--" + b + "\r\n--" + b + "--",
		"boundary inside value":        part("a", "x--"+b+"y") + closeB(),
		"control char in header":       "--" + b + "\r\nContent-Disposition: form-data; name=\"a\x7f\"\r\n\r\nv\r\n" + closeB(),
		"unterminated headers":         "--" + b + "\r\nContent-Disposition: form-data; name=\"a\"\r\n",
	}
	for name, body := range cases {
		if _, err := Parse([]byte(body), b, defaults); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	for _, bad := range []string{"", strings.Repeat("x", 71), "ends with space ", "semi;colon", "quote\""} {
		if _, err := Parse([]byte(part("a", "1")+closeB()), bad, defaults); err == nil {
			t.Errorf("boundary %q accepted", bad)
		}
	}
}

func TestLimits(t *testing.T) {
	var many strings.Builder
	for i := 0; i < 32; i++ {
		many.WriteString(part("f", "1"))
	}
	if _, err := Parse([]byte(many.String()+closeB()), b, defaults); err != nil {
		t.Errorf("32 parts rejected: %v", err)
	}
	if _, err := Parse([]byte(many.String()+part("f", "1")+closeB()), b, defaults); err == nil {
		t.Error("33 parts accepted")
	}
	if _, err := Parse([]byte(part(strings.Repeat("n", 257), "1")+closeB()), b, defaults); err == nil {
		t.Error("257-byte name accepted")
	}
	if _, err := Parse([]byte(part("v", strings.Repeat("x", 65537))+closeB()), b, defaults); err == nil {
		t.Error("65537-byte value accepted")
	}
	small := defaults
	small.MaxHeaderBytes = 80 // each part header block here is 44 bytes
	if _, err := Parse([]byte(part("a", "1")+part("b", "2")+closeB()), b, small); err == nil {
		t.Error("headers over the summed limit accepted")
	}
	if _, err := Parse(nil, b, Limits{}); err != ErrInvalidLimits {
		t.Error("zero limits accepted")
	}
}

func TestErrorsCarryNoContent(t *testing.T) {
	body := "--" + b + "\r\nContent-Disposition: form-data; name=\"password\"; filename=\"hunter2.txt\"\r\n\r\nv\r\n" + closeB()
	_, err := Parse([]byte(body), b, defaults)
	if err == nil || strings.Contains(err.Error(), "hunter2") || strings.Contains(err.Error(), "password") {
		t.Fatalf("err = %v", err)
	}
}

// FuzzParse checks no panic, determinism, and that every accepted body is
// read by mime/multipart as the same fields.
func FuzzParse(f *testing.F) {
	f.Add([]byte(part("a", "1") + closeB()))
	f.Add([]byte(part("a", "x\r\ny") + part("b", "") + "--" + b + "--"))
	f.Add([]byte("--" + b + "\r\nContent-Disposition: form-data; name=\"f\"; filename=\"x\"\r\n\r\nv\r\n" + closeB()))
	small := Limits{MaxParts: 8, MaxHeaderBytes: 1024, MaxNameBytes: 64, MaxValueBytes: 1024}
	f.Fuzz(func(t *testing.T, body []byte) {
		fields, err := Parse(body, b, small)
		if _, err2 := Parse(body, b, small); (err == nil) != (err2 == nil) {
			t.Fatal("non-deterministic result")
		}
		if err != nil {
			return
		}
		r := multipart.NewReader(bytes.NewReader(body), b)
		var std []Field
		for {
			p, err := r.NextRawPart()
			if err == io.EOF {
				break
			}
			if err != nil {
				t.Fatalf("accepted body mime/multipart rejects: %v\n%q", err, body)
			}
			v, err := io.ReadAll(p)
			if err != nil {
				t.Fatalf("mime/multipart cannot read an accepted part: %v", err)
			}
			std = append(std, Field{Name: p.FormName(), Value: string(v)})
		}
		if !reflect.DeepEqual(fields, std) {
			t.Fatalf("disagree on %q:\n mine %v\n std  %v", body, fields, std)
		}
	})
}

func TestBoundaryFromContentType(t *testing.T) {
	for raw, want := range map[string]string{
		"multipart/form-data; boundary=xx":                     "xx",
		"Multipart/Form-Data;Boundary=----WebKitFormBoundaryA": "----WebKitFormBoundaryA",
		"multipart/form-data; boundary=a'b+c_d.e-f":            "a'b+c_d.e-f",
	} {
		got, err := BoundaryFromContentType(raw)
		if err != nil || got != want {
			t.Errorf("%q = %q, %v; want %q", raw, got, err, want)
		}
	}
	for _, raw := range []string{
		"multipart/form-data",
		"multipart/form-data; boundary=ab; boundary*=utf-8''zz", // Go reads zz, Python ab
		"multipart/form-data; boundary*0=z; boundary*1=z",
		"multipart/form-data; xboundary=ab; boundary=zz", // PHP reads ab
		`multipart/form-data; charset="boundary=ab"; boundary=zz`,
		"multipart/form-data; charset=utf-8; boundary=zz",
		`multipart/form-data; boundary="zz"`,
		"multipart/form-data; boundary=a,b",
		"multipart/form-data; boundary=" + strings.Repeat("x", 71),
		"multipart/mixed; boundary=zz",
	} {
		if b, err := BoundaryFromContentType(raw); err == nil {
			t.Errorf("%q accepted with boundary %q", raw, b)
		}
	}
}
