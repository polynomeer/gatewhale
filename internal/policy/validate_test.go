package policy

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// now is the validation time for these tests; the example policy's
// exception expires on 2026-10-17.
var now = time.Date(2026, 10, 15, 0, 0, 0, 0, time.UTC)

func exception(mutate func(map[string]any)) map[string]any {
	e := map[string]any{
		"id":         "00000009-0000-4000-8000-000000000001",
		"exact_path": "/api/articles",
		"method":     "POST",
		"rule_id":    941100,
		"target":     map[string]any{"collection": "ARGS", "name": "json.content"},
		"reason":     "reviewed false positive on article HTML",
		"owner":      "example-operator",
		"expires_at": "2026-11-01T00:00:00Z",
	}
	if mutate != nil {
		mutate(e)
	}
	return e
}

func withExceptions(es ...map[string]any) []byte {
	return validDoc(func(d map[string]any) {
		list := make([]any, len(es))
		for i, e := range es {
			list[i] = e
		}
		d["exceptions"] = list
	})
}

// The schema compiled into the binary is the published contract.
func TestEmbeddedSchemaMatchesSpec(t *testing.T) {
	spec, err := os.ReadFile(filepath.Join("..", "..", "specs", "policy.schema.json"))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(spec, schemaJSON) {
		t.Fatal("internal/policy/policy.schema.json differs from specs/policy.schema.json; copy the spec")
	}
}

func TestExamplesValidate(t *testing.T) {
	for _, name := range []string{"policy.detect-only.json", "policy.block-with-exception.json"} {
		b, err := os.ReadFile(filepath.Join("..", "..", "examples", name))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := Validate(b, now); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// T32: rule text, includes, URLs, and fail-open cannot enter a policy by any
// field; the closed schema and the field rules refuse them at input.
func TestT32RejectsRuleInjection(t *testing.T) {
	cases := map[string][]byte{
		"fail_open":             validDoc(func(d map[string]any) { d["failure_mode"] = "fail_open" }),
		"top-level SecLang":     validDoc(func(d map[string]any) { d["rules"] = "SecRuleEngine Off" }),
		"top-level include":     validDoc(func(d map[string]any) { d["include"] = "/etc/coraza/extra.conf" }),
		"external URL":          validDoc(func(d map[string]any) { d["rules_url"] = "https://rules.example/extra.conf" }),
		"crs setup directive":   validDoc(func(d map[string]any) { d["crs"].(map[string]any)["setup"] = "Include crs-setup.conf" }),
		"limits extra field":    validDoc(func(d map[string]any) { d["limits"].(map[string]any)["SecRequestBodyLimit"] = 1 }),
		"case-variant key":      validDoc(func(d map[string]any) { d["Failure_Mode"] = "fail_open" }),
		"exception extra field": withExceptions(exception(func(e map[string]any) { e["action"] = "ctl:ruleEngine=Off" })),
		"target name with SecLang": withExceptions(exception(func(e map[string]any) {
			e["target"] = map[string]any{"collection": "ARGS", "name": "x;SecRuleEngine Off"}
		})),
		"target name with quote":   withExceptions(exception(func(e map[string]any) { e["target"] = map[string]any{"collection": "ARGS", "name": `x" "id:1`} })),
		"target name regex":        withExceptions(exception(func(e map[string]any) { e["target"] = map[string]any{"collection": "ARGS", "name": "/.*/"} })),
		"target name pipe":         withExceptions(exception(func(e map[string]any) { e["target"] = map[string]any{"collection": "ARGS", "name": "a|ARGS"} })),
		"unsupported collection":   withExceptions(exception(func(e map[string]any) { e["target"] = map[string]any{"collection": "TX", "name": "anomaly_score"} })),
		"blocking evaluation rule": withExceptions(exception(func(e map[string]any) { e["rule_id"] = 949110 })),
		"setup rule":               withExceptions(exception(func(e map[string]any) { e["rule_id"] = 901100 })),
		"unknown rule":             withExceptions(exception(func(e map[string]any) { e["rule_id"] = 941999 })),
		"newline in path":          withExceptions(exception(func(e map[string]any) { e["exact_path"] = "/a\nSecRuleEngine Off" })),
		"newline in reason":        withExceptions(exception(func(e map[string]any) { e["reason"] = "looks fine\nSecRuleEngine Off" })),
		"URL as path":              withExceptions(exception(func(e map[string]any) { e["exact_path"] = "http://rules.example/x" })),
		"double quote in path":     withExceptions(exception(func(e map[string]any) { e["exact_path"] = `/a"b` })),
		"single quote in path":     withExceptions(exception(func(e map[string]any) { e["exact_path"] = "/a'b" })),
		"comma in path":            withExceptions(exception(func(e map[string]any) { e["exact_path"] = "/a,ctl:ruleEngine=Off" })),
		"semicolon in path":        withExceptions(exception(func(e map[string]any) { e["exact_path"] = "/a;b" })),
		"pipe and braces in path":  withExceptions(exception(func(e map[string]any) { e["exact_path"] = "/a|{b}" })),
	}
	for name, doc := range cases {
		if _, err := Validate(doc, now); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestExceptionSemantics(t *testing.T) {
	ok := map[string]map[string]any{
		"json field": exception(nil),
		"header": exception(func(e map[string]any) {
			e["target"] = map[string]any{"collection": "REQUEST_HEADERS", "name": "x-client-note"}
		}),
		"cookie": exception(func(e map[string]any) {
			e["target"] = map[string]any{"collection": "REQUEST_COOKIES", "name": "pref_theme"}
		}),
		"query field":    exception(func(e map[string]any) { e["target"] = map[string]any{"collection": "ARGS", "name": "q"} }),
		"bracketed form": exception(func(e map[string]any) { e["target"] = map[string]any{"collection": "ARGS", "name": "tags[]"} }),
		"trailing slash": exception(func(e map[string]any) { e["exact_path"] = "/api/articles/" }),
		"sqli rule":      exception(func(e map[string]any) { e["rule_id"] = 942100 }),
		"root path":      exception(func(e map[string]any) { e["exact_path"] = "/" }),
	}
	for name, e := range ok {
		if _, err := Validate(withExceptions(e), now); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	second := exception(func(e map[string]any) { e["id"] = "00000009-0000-4000-8000-000000000002" })
	bad := map[string][]byte{
		"duplicate id":    withExceptions(exception(nil), exception(func(e map[string]any) { e["rule_id"] = 942100 })),
		"duplicate scope": withExceptions(exception(nil), second),
		"duplicate by case": withExceptions(exception(nil), exception(func(e map[string]any) {
			e["id"] = "00000009-0000-4000-8000-000000000002"
			e["target"] = map[string]any{"collection": "ARGS", "name": "JSON.Content"}
		})),
		"expired":            withExceptions(exception(func(e map[string]any) { e["expires_at"] = "2026-10-14T23:59:59Z" })),
		"expires now":        withExceptions(exception(func(e map[string]any) { e["expires_at"] = "2026-10-15T00:00:00Z" })),
		"not UTC":            withExceptions(exception(func(e map[string]any) { e["expires_at"] = "2026-11-01T09:00:00+09:00" })),
		"method not allowed": withExceptions(exception(func(e map[string]any) { e["method"] = "DELETE" })),
		"uppercase id":       withExceptions(exception(func(e map[string]any) { e["id"] = "00000009-0000-4000-8000-00000000000A" })),
		"percent in path":    withExceptions(exception(func(e map[string]any) { e["exact_path"] = "/api/%61rticles" })),
		"dot segment":        withExceptions(exception(func(e map[string]any) { e["exact_path"] = "/api/../admin" })),
		"double slash":       withExceptions(exception(func(e map[string]any) { e["exact_path"] = "/api//articles" })),
		"space in path":      withExceptions(exception(func(e map[string]any) { e["exact_path"] = "/api/a b" })),
		"non-ASCII path":     withExceptions(exception(func(e map[string]any) { e["exact_path"] = "/api/caf" + "é" })),
		"uppercase header": withExceptions(exception(func(e map[string]any) {
			e["target"] = map[string]any{"collection": "REQUEST_HEADERS", "name": "X-Note"}
		})),
		"colon in field":                       withExceptions(exception(func(e map[string]any) { e["target"] = map[string]any{"collection": "ARGS", "name": "a:b"} })),
		"control in owner":                     withExceptions(exception(func(e map[string]any) { e["owner"] = "ops\x00" })),
		"collection the rule does not inspect": withExceptions(exception(func(e map[string]any) { e["target"] = map[string]any{"collection": "ARGS_POST", "name": "content"} })),
		"short reason":                         withExceptions(exception(func(e map[string]any) { e["reason"] = "ok" })),
		"too many exceptions":                  withExceptions(manyExceptions(101)...),
	}
	for name, doc := range bad {
		if _, err := Validate(doc, now); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// The engine loads stored versions whose exceptions have expired since;
	// creating a version with one is refused.
	expired := withExceptions(exception(func(e map[string]any) { e["expires_at"] = "2020-01-01T00:00:00Z" }))
	if p, err := Parse(expired); err != nil || len(p.Exceptions) != 1 {
		t.Fatalf("Parse with an expired exception: %v", err)
	}
	if _, err := Validate(expired, now); err == nil {
		t.Fatal("Validate accepted an expired exception")
	}
}

func manyExceptions(n int) []map[string]any {
	out := make([]map[string]any, n)
	for i := range out {
		out[i] = exception(func(e map[string]any) {
			e["id"] = "00000009-0000-4000-8000-" + strings.Repeat("0", 9) + string(rune('0'+i/100)) + string(rune('0'+i/10%10)) + string(rune('0'+i%10))
			e["exact_path"] = "/p" + string(rune('a'+i%26)) + string(rune('a'+i/26))
		})
	}
	return out
}

func TestDetectionRuleIndex(t *testing.T) {
	ids := detectionRuleIDs()
	for _, id := range []int{920170, 930100, 932230, 941100, 942100, 944100} {
		if ids[id] == nil {
			t.Errorf("detection rule %d missing", id)
		}
	}
	// 921170 and 922150 are tagged attack-* but only count (pass).
	for _, id := range []int{901100, 905100, 911011, 921170, 922150, 949110, 949111, 959100, 980170} {
		if ids[id] != nil {
			t.Errorf("non-detection rule %d indexed", id)
		}
	}
	if c := ids[941100]; !c["ARGS"] || !c["REQUEST_COOKIES"] || !c["REQUEST_HEADERS"] || c["ARGS_POST"] || c["TX"] {
		t.Errorf("941100 collections = %v", c)
	}
	// Pinned for CRS v4.25.2; a CRS update must review this number.
	if len(ids) != 281 {
		t.Fatalf("%d detection rules indexed, want 281 for the pinned CRS", len(ids))
	}
}

// Validation errors reach API responses and audit records, so they name the
// field and rule but never repeat the submitted value (INV08).
func TestErrorsDoNotRepeatValues(t *testing.T) {
	const secret = "gwsecretvalue42"
	for name, doc := range map[string][]byte{
		"schema pattern": withExceptions(exception(func(e map[string]any) { e["exact_path"] = "/login?token=" + secret })),
		"schema enum":    validDoc(func(d map[string]any) { d["mode"] = secret }),
		"schema format":  withExceptions(exception(func(e map[string]any) { e["id"] = secret })),
		"expiry parse":   withExceptions(exception(func(e map[string]any) { e["expires_at"] = "2026-13-01T00:00:00Z" + secret })),
		"semantic path":  withExceptions(exception(func(e map[string]any) { e["exact_path"] = "/" + secret + "/../x" })),
	} {
		_, err := Validate(doc, now)
		if err == nil {
			t.Errorf("%s: accepted", name)
			continue
		}
		if strings.Contains(err.Error(), secret) {
			t.Errorf("%s: error repeats the value: %v", name, err)
		}
	}
}

// Validate refuses what Canonical refuses: invalid UTF-8 and lone
// surrogates would otherwise decode to U+FFFD and collide.
func TestValidateRefusesWhatCanonicalRefuses(t *testing.T) {
	base := string(withExceptions(exception(nil)))
	for name, doc := range map[string]string{
		"invalid UTF-8":  strings.Replace(base, "reviewed false positive", "reviewed false positive \xff", 1),
		"lone surrogate": strings.Replace(base, "reviewed false positive", "reviewed false positive \\ud800", 1),
	} {
		if _, err := Validate([]byte(doc), now); err == nil {
			t.Errorf("%s: Validate accepted", name)
		}
		if _, _, err := Canonical([]byte(doc)); err == nil {
			t.Errorf("%s: Canonical accepted", name)
		}
	}
}
