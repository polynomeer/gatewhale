//go:build differential

// Package differential compares how backend languages parse the request
// bodies GateWhale's strict parsers accept (S2-09, docs/04 section 4). The
// security property: for every accepted form or JSON body, each backend
// sees exactly the names and values the WAF inspected, so no backend reads a
// field the WAF did not. Bodies the WAF rejects are out of scope; refusing
// them is always safe.
//
// Backends are the interpreters on the host: python3, node, and ruby. The
// WAF side is formcheck for forms and encoding/json for JSON; the
// corazaadapter fuzz targets FuzzFormMapping and FuzzJSONMapping pin both to
// what Coraza exposes to CRS, and formcheck's own fuzz target compares it
// with Go's net/url. A missing interpreter is reported as not run. PHP, whose name
// mangling ('.' and ' ' become '_', '[' starts an array) is the main known
// difference, is not installed here and is not run.
package differential

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os/exec"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"testing"

	"github.com/polynomeer/gatewhale/internal/inspection/formcheck"
	"github.com/polynomeer/gatewhale/internal/inspection/jsoncheck"
)

var formLimits = formcheck.Limits{MaxFields: 1000, MaxNameBytes: 256, MaxValueBytes: 65536}

var jsonLimits = jsoncheck.Limits{MaxDepth: 32, MaxKeys: 1000, MaxKeyBytes: 256, MaxStringBytes: 65536}

var formCorpus = []string{
	"a=1&b=2", "a=1&a=2", "q=hello+world", "e=%E2%9C%93", "flag", "empty=", "a=%00b", "%00=x", "a.b=1", "a+b=1", "a%20b=1",
	"a[]=1&a[]=2", "a[x]=1", "A=1&a=2", "a=%2B", "a=%25", "a=x%3Db", "a=1%26b%3D2", "%61=1", "a=%C3%A9", "a=caf%C3%A9&a=cafe%CC%81",
	"a=1;b=2", "a=%zz", "a=%ff", "&a=1", "a=1&", "=1", "a=\xff", "a=%c0%af", "a=1&&b=2",
}

var jsonCorpus = []string{
	`{"a":1,"A":2}`, `{"k\u0000x":"nul"}`, `{"a":"\u0000"}`, `{"a.b":"x","a":{"b":"y"}}`, `{"q":"\u0027 OR 1=1"}`,
	`{"s":"\ud83d\udc0b"}`, `["top"]`, `"scalar"`, `{"big":12345678901234567890123}`, `{"e":{},"ea":[]}`,
	`{"caf\u00e9":1,"cafe\u0301":2}`, `{"a":"x","a":"y"}`, `{"a":1,"\u0061":2}`, `{"a":"\ud800"}`, `{"a":NaN}`,
	`{"a":1}{"b":2}`, "\xef\xbb\xbf{\"a\":1}", `{"a":1,}`, `{'a':1}`, `{"a":"x"} `, ` {"a":"x"}`, `{"a":"line\nbreak"}`,
}

// run feeds inputs to a backend script and decodes its JSON answer.
func run(t *testing.T, interp, script string, inputs []string, out any) bool {
	t.Helper()
	path, err := exec.LookPath(interp)
	if err != nil {
		t.Logf("%s not installed: not run", interp)
		return false
	}
	enc := make([]string, len(inputs))
	for i, s := range inputs {
		enc[i] = base64.StdEncoding.EncodeToString([]byte(s))
	}
	in, _ := json.Marshal(enc)
	args := []string{filepath.Join("backends", script)}
	if interp == "python3" {
		args = append([]string{"-I"}, args...)
	}
	cmd := exec.Command(path, args...)
	cmd.Stdin = bytes.NewReader(in)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	b, err := cmd.Output()
	if err != nil {
		t.Fatalf("%s %s: %v\n%s", interp, script, err, stderr.String())
	}
	if err := json.Unmarshal(b, out); err != nil {
		t.Fatalf("%s %s output: %v", interp, script, err)
	}
	return true
}

func TestFormBackendsAgreeOnAcceptedBodies(t *testing.T) {
	var accepted []string
	var want [][][2]string
	for _, s := range formCorpus {
		fields, err := formcheck.Parse([]byte(s), formLimits)
		if err != nil {
			continue
		}
		accepted = append(accepted, s)
		pairs := [][2]string{}
		for _, f := range fields {
			pairs = append(pairs, [2]string{f.Name, f.Value})
		}
		want = append(want, pairs)
	}
	t.Logf("%d of %d form bodies accepted", len(accepted), len(formCorpus))
	for _, b := range []struct{ interp, script string }{{"python3", "form.py"}, {"node", "form.js"}, {"ruby", "form.rb"}} {
		var got [][][2]string
		if !run(t, b.interp, b.script, accepted, &got) {
			continue
		}
		for i := range accepted {
			if got[i] == nil {
				t.Logf("%s rejects %q, which the WAF accepts (safe: the request fails at the backend)", b.interp, accepted[i])
				continue
			}
			if !reflect.DeepEqual(got[i], want[i]) {
				t.Errorf("%s reads %q as %q; the WAF inspected %q", b.interp, accepted[i], got[i], want[i])
			}
		}
	}
}

func TestJSONBackendsAgreeOnAcceptedBodies(t *testing.T) {
	var accepted []string
	var want [][]string
	for _, s := range jsonCorpus {
		if jsoncheck.Validate([]byte(s), jsonLimits) != nil {
			continue
		}
		accepted = append(accepted, s)
		want = append(want, sorted(goStrings(t, s)))
	}
	t.Logf("%d of %d JSON bodies accepted", len(accepted), len(jsonCorpus))
	for _, b := range []struct{ interp, script string }{{"python3", "json.py"}, {"node", "json.js"}, {"ruby", "json.rb"}} {
		var got [][]string
		if !run(t, b.interp, b.script, accepted, &got) {
			continue
		}
		for i := range accepted {
			if got[i] == nil {
				t.Logf("%s rejects %q, which the WAF accepts (safe: the request fails at the backend)", b.interp, accepted[i])
				continue
			}
			if g := sorted(got[i]); !reflect.DeepEqual(g, want[i]) {
				t.Errorf("%s reads keys and strings %q from %q; the WAF inspected %q", b.interp, g, accepted[i], want[i])
			}
		}
	}
}

// goStrings returns every object key and string value of an accepted body as
// encoding/json reads it; S2-06 pinned that Coraza exposes exactly these.
func goStrings(t *testing.T, s string) []string {
	t.Helper()
	dec := json.NewDecoder(strings.NewReader(s))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		t.Fatalf("encoding/json rejects %q accepted by jsoncheck: %v", s, err)
	}
	var acc []string
	var walk func(any)
	walk = func(v any) {
		switch x := v.(type) {
		case map[string]any:
			for k, c := range x {
				acc = append(acc, k)
				walk(c)
			}
		case []any:
			for _, c := range x {
				walk(c)
			}
		case string:
			acc = append(acc, x)
		}
	}
	walk(v)
	return acc
}

func sorted(s []string) []string {
	out := append([]string{}, s...)
	sort.Strings(out)
	if out == nil {
		out = []string{}
	}
	return out
}

// The corpus must keep exercising both outcomes.
func TestCorpusHasRejections(t *testing.T) {
	var formRejects, jsonRejects int
	for _, s := range formCorpus {
		if _, err := formcheck.Parse([]byte(s), formLimits); err != nil {
			formRejects++
		}
	}
	for _, s := range jsonCorpus {
		if jsoncheck.Validate([]byte(s), jsonLimits) != nil {
			jsonRejects++
		}
	}
	if formRejects == 0 || jsonRejects == 0 {
		t.Fatal(fmt.Sprintf("corpus lost its rejected cases: form %d, json %d", formRejects, jsonRejects))
	}
}
