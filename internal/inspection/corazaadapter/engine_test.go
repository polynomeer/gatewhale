package corazaadapter

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"os"
	"strings"
	"testing"

	"github.com/corazawaf/coraza/v3/types"

	"github.com/polynomeer/gatewhale/internal/inspection"
	"github.com/polynomeer/gatewhale/internal/inspection/formcheck"
	"github.com/polynomeer/gatewhale/internal/inspection/jsoncheck"
	"github.com/polynomeer/gatewhale/internal/inspection/multipartcheck"
)

var bg = context.Background()

func newEngine(t *testing.T, maxBody int) *Engine {
	t.Helper()
	e, err := NewEngine(Config{MaxBodyBytes: maxBody, ParanoiaLevel: 1, InboundThreshold: 5})
	if err != nil {
		t.Fatal(err)
	}
	return e
}

func httpReq(method, path string, headers ...string) *inspection.Request {
	req := &inspection.Request{Protocol: "HTTP/1.1", Headers: []inspection.Header{
		{Name: ":method", Value: []byte(method)},
		{Name: ":path", Value: []byte(path)},
		{Name: ":authority", Value: []byte("app.gatewhale.test")},
	}}
	for i := 0; i+1 < len(headers); i += 2 {
		req.Headers = append(req.Headers, inspection.Header{Name: headers[i], Value: []byte(headers[i+1])})
	}
	return req
}

// inspect runs both phases on one per-request inspector and closes it.
func inspect(t *testing.T, e *Engine, req *inspection.Request, body []byte) (inspection.PhaseResult, error) {
	t.Helper()
	insp := e.NewRequest()
	defer func() {
		if err := insp.Close(); err != nil {
			t.Fatalf("Close: %v", err)
		}
	}()
	res, err := insp.InspectHeaders(bg, req)
	if err != nil || res.Outcome != inspection.OutcomePass {
		return res, err
	}
	return insp.InspectBody(bg, req, body)
}

func TestCleanRequestsPass(t *testing.T) {
	e := newEngine(t, 1<<20)
	cases := map[string]struct {
		req  *inspection.Request
		body []byte
	}{
		"GET":  {httpReq("GET", "/search?q=whale"), nil},
		"JSON": {httpReq("POST", "/api", "content-type", "application/json"), []byte(`{"q":"whale","n":[1,2]}`)},
		"form": {httpReq("POST", "/api", "content-type", "application/x-www-form-urlencoded"), []byte("q=whale&n=1")},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			res, err := inspect(t, e, c.req, c.body)
			if err != nil || res.Outcome != inspection.OutcomePass {
				t.Fatalf("result = %+v, %v; want pass", res, err)
			}
		})
	}
}

func TestSignaturesWithSanitizedMatches(t *testing.T) {
	e := newEngine(t, 1<<20)
	cases := map[string]struct {
		req        *inspection.Request
		body       []byte
		wantTarget string
	}{
		"query":      {httpReq("GET", "/search?q=1%27%20OR%20%271%27%3D%271"), nil, "ARGS:q"},
		"json field": {httpReq("POST", "/api", "content-type", "application/json"), []byte(`{"q":"1' OR '1'='1"}`), "ARGS:json.q"},
		"unsafe key": {httpReq("POST", "/api", "content-type", "application/x-www-form-urlencoded"), []byte("a%20b%3Cc=1%27%20OR%20%271%27%3D%271"), "ARGS:*"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			res, err := inspect(t, e, c.req, c.body)
			if err != nil || res.Outcome != inspection.OutcomeSignature {
				t.Fatalf("result = %+v, %v; want signature", res, err)
			}
			found := false
			for _, m := range res.Matches {
				if m.RuleID < minDetectionRuleID || m.RuleID > maxDetectionRuleID || m.Category == "" {
					t.Fatalf("unexpected match %+v", m)
				}
				if strings.Contains(m.TargetName, "'") || strings.Contains(m.TargetName, " ") || strings.Contains(m.TargetName, "<") {
					t.Fatalf("match target leaks request content: %+v", m)
				}
				if m.Category == "sqli" && m.TargetName == c.wantTarget {
					found = true
				}
			}
			if !found {
				t.Fatalf("no sqli match on %s in %+v", c.wantTarget, res.Matches)
			}
		})
	}
}

func TestInputRejections(t *testing.T) {
	e := newEngine(t, 64)
	cases := map[string]struct {
		req  *inspection.Request
		body []byte
		want inspection.ReasonCode
	}{
		"malformed JSON":      {httpReq("POST", "/api", "content-type", "application/json"), []byte(`{"q":`), inspection.ReasonInvalidInput},
		"JSON with params":    {httpReq("POST", "/api", "content-type", "application/json; charset=utf-8"), []byte(`{"q":`), inspection.ReasonInvalidInput},
		"unsupported media":   {httpReq("POST", "/api", "content-type", "text/plain"), []byte("hello"), inspection.ReasonUnsupportedMedia},
		"missing media type":  {httpReq("POST", "/api"), []byte("hello"), inspection.ReasonUnsupportedMedia},
		"body over WAF limit": {httpReq("POST", "/api", "content-type", "application/x-www-form-urlencoded"), []byte("q=" + strings.Repeat("a", 100)), inspection.ReasonBodyTooLarge},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			res, err := inspect(t, e, c.req, c.body)
			if err != nil || res.Outcome != inspection.OutcomeReject || res.Reason != c.want {
				t.Fatalf("result = %+v, %v; want reject %s", res, err, c.want)
			}
		})
	}
}

func TestMisuseIsAnError(t *testing.T) {
	e := newEngine(t, 1<<20)
	insp := e.NewRequest()
	if _, err := insp.InspectBody(bg, httpReq("GET", "/"), nil); err == nil {
		t.Fatal("body phase without headers phase did not fail")
	}
	if _, err := insp.InspectHeaders(bg, &inspection.Request{}); err == nil {
		t.Fatal("missing pseudo headers did not fail")
	}
	insp = e.NewRequest()
	insp.InspectHeaders(bg, httpReq("GET", "/"))
	if _, err := insp.InspectHeaders(bg, httpReq("GET", "/")); err == nil {
		t.Fatal("repeated headers phase did not fail")
	}
	if err := insp.Close(); err != nil {
		t.Fatal(err)
	}
	if err := insp.Close(); err != nil {
		t.Fatalf("second Close: %v", err)
	}
	if _, err := insp.InspectBody(bg, httpReq("GET", "/"), nil); err == nil {
		t.Fatal("body phase after Close did not fail")
	}
	if _, err := NewEngine(Config{}); err == nil {
		t.Fatal("zero body limit accepted")
	}
	if _, err := NewEngine(Config{MaxBodyBytes: 1, ParanoiaLevel: 3, InboundThreshold: 5}); err == nil {
		t.Fatal("PL3 accepted")
	}
}

// End to end through the domain transaction: CRS findings become verdicts
// that satisfy the event contract, and the inspector is released once.
func TestThroughTransaction(t *testing.T) {
	e := newEngine(t, 1<<20)
	cases := map[string]struct {
		req      *inspection.Request
		body     []byte
		decision inspection.Decision
		reason   inspection.ReasonCode
	}{
		"clean":     {httpReq("GET", "/search?q=whale"), nil, inspection.DecisionAllow, inspection.ReasonPassed},
		"sqli":      {httpReq("GET", "/search?q=1%27%20OR%20%271%27%3D%271"), nil, inspection.DecisionBlock, inspection.ReasonSignatureMatch},
		"bad json":  {httpReq("POST", "/api", "content-type", "application/json"), []byte(`{"q":`), inspection.DecisionBlock, inspection.ReasonInvalidInput},
		"bad media": {httpReq("POST", "/api", "content-type", "text/xml"), []byte("<a/>"), inspection.DecisionBlock, inspection.ReasonUnsupportedMedia},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			var closed []inspection.Verdict
			tx := inspection.NewTransaction(e, settings(inspection.ModeBlock), func(v inspection.Verdict) { closed = append(closed, v) })
			step, err := tx.Headers(bg, *c.req, c.body == nil)
			if err != nil {
				t.Fatal(err)
			}
			if !step.Final {
				if step, err = tx.Body(bg, c.body, true); err != nil {
					t.Fatal(err)
				}
			}
			v := tx.Close()
			if v.Decision != c.decision || v.Reason != c.reason || len(closed) != 1 || tx.CloseErr() != nil {
				t.Fatalf("verdict = %+v closed=%d closeErr=%v", v, len(closed), tx.CloseErr())
			}
			if err := v.Validate(); err != nil {
				t.Fatal(err)
			}
		})
	}
}

const sqli = "1%27%20OR%20%271%27%3D%271"

func padding(n int) string { return strings.Repeat("a=1&", n) }

// Coraza drops arguments past the limit without error; the adapter must
// refuse, or a payload after the padding is never inspected (review S1-03).
func TestArgumentLimitRefusesInsteadOfDropping(t *testing.T) {
	e := newEngine(t, 1<<20)
	jsonPad := "[" + strings.TrimSuffix(strings.Repeat("1,", maxArguments), ",") + "]"
	cases := map[string]struct {
		req  *inspection.Request
		body []byte
	}{
		"query":      {httpReq("GET", "/s?"+padding(maxArguments)+"q="+sqli), nil},
		"form body":  {httpReq("POST", "/s", "content-type", "application/x-www-form-urlencoded"), []byte(padding(maxArguments) + "q=" + sqli)},
		"json array": {httpReq("POST", "/s", "content-type", "application/json"), []byte(`{"pad":` + jsonPad + `,"q":"1' OR '1'='1"}`)},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			res, err := inspect(t, e, c.req, c.body)
			if err != nil || res.Outcome != inspection.OutcomeReject || res.Reason != inspection.ReasonInvalidInput {
				t.Fatalf("result = %+v, %v; want reject invalid_input", res, err)
			}
		})
	}
	t.Run("at the limit passes", func(t *testing.T) {
		res, err := inspect(t, e, httpReq("GET", "/s?"+strings.TrimSuffix(padding(maxArguments), "&")), nil)
		if err != nil || res.Outcome != inspection.OutcomePass {
			t.Fatalf("result = %+v, %v; want pass with exactly %d arguments", res, err, maxArguments)
		}
	})
}

// Multipart bodies reach Coraza's MULTIPART processor; malformed ones are
// refused from Coraza's MULTIPART_* flags even without the domain validator
// (defense in depth for S2-03).
func TestMultipart(t *testing.T) {
	e := newEngine(t, 1<<20)
	ct := "multipart/form-data; boundary=xx"
	ok := "--xx\r\nContent-Disposition: form-data; name=\"q\"\r\n\r\nwhale\r\n--xx--\r\n"
	if res, err := inspect(t, e, httpReq("POST", "/u", "content-type", ct, "content-length", fmt.Sprint(len(ok))), []byte(ok)); err != nil || res.Outcome != inspection.OutcomePass {
		t.Fatalf("well-formed multipart = %+v, %v", res, err)
	}
	attack := "--xx\r\nContent-Disposition: form-data; name=\"q\"\r\n\r\n1' OR '1'='1\r\n--xx--\r\n"
	if res, err := inspect(t, e, httpReq("POST", "/u", "content-type", ct, "content-length", fmt.Sprint(len(attack))), []byte(attack)); err != nil || res.Outcome != inspection.OutcomeSignature {
		t.Fatalf("multipart SQLi = %+v, %v", res, err)
	}
	for name, body := range map[string]string{
		"no closing":     "--xx\r\nContent-Disposition: form-data; name=\"q\"\r\n\r\nwhale\r\n",
		"wrong boundary": "--xx\r\nContent-Disposition: form-data; name=\"q\"\r\n\r\nwhale\r\n--yy--\r\n",
	} {
		t.Run(name, func(t *testing.T) {
			res, err := inspect(t, e, httpReq("POST", "/u", "content-type", ct), []byte(body))
			if err != nil || res.Outcome != inspection.OutcomeReject || res.Reason != inspection.ReasonInvalidInput {
				t.Fatalf("result = %+v, %v; want reject invalid_input", res, err)
			}
		})
	}
}

// Two Content-Type headers make the parsed body ambiguous; the request is
// refused before Coraza in every mode (review S1-03, INV07).
func TestDuplicateContentTypeRefusedInEveryMode(t *testing.T) {
	e := newEngine(t, 1<<20)
	req := httpReq("POST", "/api", "content-type", "application/json", "content-type", "application/x-www-form-urlencoded")
	for _, mode := range []inspection.Mode{inspection.ModeBlock, inspection.ModeDetectOnly} {
		t.Run(string(mode), func(t *testing.T) {
			tx := inspection.NewTransaction(e, settings(mode), nil)
			step, _ := tx.Headers(bg, *req, false)
			if !step.Final {
				step, _ = tx.Body(bg, []byte(`{"q":`), true)
			}
			v := tx.Close()
			if v.Forwarded() || v.Reason != inspection.ReasonInvalidInput {
				t.Fatalf("verdict = %+v, want block invalid_input", v)
			}
		})
	}
}

func TestLeadingWhitespaceContentTypeStillParsesJSON(t *testing.T) {
	e := newEngine(t, 1<<20)
	res, err := inspect(t, e, httpReq("POST", "/api", "content-type", " application/json"), []byte(`{"q":`))
	if err != nil || res.Outcome != inspection.OutcomeReject || res.Reason != inspection.ReasonInvalidInput {
		t.Fatalf("result = %+v, %v; want reject invalid_input from the JSON parser", res, err)
	}
}

// Bookkeeping rules (paranoia-level skips, TX setup) are not reported.
func TestCleanRequestReportsNoMatches(t *testing.T) {
	e := newEngine(t, 1<<20)
	for name, c := range map[string]struct {
		req  *inspection.Request
		body []byte
	}{
		"GET":  {httpReq("GET", "/search?q=whale"), nil},
		"JSON": {httpReq("POST", "/api", "content-type", "application/json", "content-length", "13"), []byte(`{"q":"whale"}`)},
	} {
		t.Run(name, func(t *testing.T) {
			res, err := inspect(t, e, c.req, c.body)
			if err != nil || res.Outcome != inspection.OutcomePass || len(res.Matches) != 0 {
				t.Fatalf("result = %+v, %v; want pass without matches", res, err)
			}
		})
	}
}

// settings allows the methods and media types the adapter tests use.
func settings(mode inspection.Mode) inspection.Settings {
	return inspection.Settings{Mode: mode, AllowedMethods: []string{"GET", "POST"},
		ContentTypes: []string{"application/json", "application/x-www-form-urlencoded", "multipart/form-data"},
		Limits: inspection.Limits{
			JSON:      jsoncheck.Limits{MaxDepth: 32, MaxKeys: 1000, MaxKeyBytes: 256, MaxStringBytes: 65536},
			Form:      formcheck.Limits{MaxFields: 1000, MaxNameBytes: 256, MaxValueBytes: 65536},
			Multipart: multipartcheck.Limits{MaxParts: 32, MaxHeaderBytes: 8192, MaxNameBytes: 256, MaxValueBytes: 65536},
		}}
}

// Paranoia level 2 enables rules PL1 leaves off; the policy setting must
// reach CRS.
func TestParanoiaLevelReachesCRS(t *testing.T) {
	// 942430 (restricted SQL character anomaly, PL2) fires on many special
	// characters in one argument; it is off at PL1.
	req := httpReq("GET", "/s?q=a%27%27%27%27%27%27%27%27%27%27%27%27%27b")
	pl1, err := NewEngine(Config{MaxBodyBytes: 1 << 10, ParanoiaLevel: 1, InboundThreshold: 5})
	if err != nil {
		t.Fatal(err)
	}
	pl2, err := NewEngine(Config{MaxBodyBytes: 1 << 10, ParanoiaLevel: 2, InboundThreshold: 5})
	if err != nil {
		t.Fatal(err)
	}
	has := func(e *Engine, id int) bool {
		res, _ := inspect(t, e, req, nil)
		for _, m := range res.Matches {
			if m.RuleID == id {
				return true
			}
		}
		return false
	}
	if has(pl1, 942430) || !has(pl2, 942430) {
		t.Fatalf("rule 942430 at PL1=%v PL2=%v, want only at PL2", has(pl1, 942430), has(pl2, 942430))
	}
}

// The same attack under both policy modes: identical findings, and only the
// forwarding decision differs (docs/05 section 3; the unit precondition for
// T31). Input rejections stay rejections in both modes.
func TestModesShareFindingsAndDifferOnlyInForwarding(t *testing.T) {
	e := newEngine(t, 1<<20)
	run := func(mode inspection.Mode, req *inspection.Request, body []byte) inspection.Verdict {
		tx := inspection.NewTransaction(e, settings(mode), nil)
		step, err := tx.Headers(bg, *req, body == nil)
		if err != nil {
			t.Fatal(err)
		}
		if !step.Final {
			tx.Body(bg, body, true)
		}
		v := tx.Close()
		if err := v.Validate(); err != nil {
			t.Fatalf("%s: %v", mode, err)
		}
		return v
	}

	attack := httpReq("POST", "/api", "content-type", "application/json", "content-length", "20")
	body := []byte(`{"q":"1' OR '1'='1"}`)
	blocked := run(inspection.ModeBlock, attack, body)
	detected := run(inspection.ModeDetectOnly, attack, body)
	if blocked.Decision != inspection.DecisionBlock || blocked.HTTPStatus != 403 || !blocked.WouldBlock {
		t.Fatalf("block mode = %+v", blocked)
	}
	if !detected.Forwarded() || !detected.WouldBlock || detected.Reason != inspection.ReasonSignatureMatch {
		t.Fatalf("detect-only = %+v", detected)
	}
	if blocked.Inspection != inspection.CoverageComplete || detected.Inspection != inspection.CoverageComplete {
		t.Fatalf("coverage block=%s detect=%s, want complete for both", blocked.Inspection, detected.Inspection)
	}
	if fmt.Sprint(blocked.Matches) != fmt.Sprint(detected.Matches) || len(blocked.Matches) == 0 {
		t.Fatalf("matches differ:\n block  %+v\n detect %+v", blocked.Matches, detected.Matches)
	}

	clean := run(inspection.ModeDetectOnly, httpReq("GET", "/search?q=whale"), nil)
	if !clean.Forwarded() || clean.WouldBlock || clean.Reason != inspection.ReasonPassed {
		t.Fatalf("clean detect-only = %+v", clean)
	}
	malformed := run(inspection.ModeDetectOnly, httpReq("POST", "/api", "content-type", "application/json"), []byte(`{"q":`))
	if malformed.Forwarded() || malformed.Reason != inspection.ReasonInvalidInput {
		t.Fatalf("malformed JSON in detect-only = %+v", malformed)
	}
}

// A signature needs the blocking evaluation interruption and a score at the
// threshold together; any disagreement fails closed.
func TestScoreAndInterruptionMustAgree(t *testing.T) {
	e := newEngine(t, 1<<20)
	phase2 := func(path string) *request {
		r := e.NewRequest().(*request)
		t.Cleanup(func() { r.Close() })
		req := httpReq("GET", path)
		if _, err := r.InspectHeaders(bg, req); err != nil {
			t.Fatal(err)
		}
		if _, err := r.tx.ProcessRequestBody(); err != nil {
			t.Fatal(err)
		}
		return r
	}
	clean := phase2("/search?q=whale")
	if _, err := clean.verdictFromScore(&types.Interruption{RuleID: 949110, Action: "deny", Status: 403}, nil, nil); err == nil {
		t.Error("interruption without a score at the threshold was accepted")
	}
	if _, err := clean.verdictFromScore(&types.Interruption{RuleID: 920100, Action: "deny", Status: 403}, nil, nil); err == nil {
		t.Error("interruption by a non-evaluation rule was accepted")
	}
	attack := phase2("/search?q=" + sqli)
	if _, err := attack.verdictFromScore(nil, nil, nil); err == nil {
		t.Error("score at the threshold without an interruption was accepted")
	}
	if res, err := attack.verdictFromScore(attack.tx.Interruption(), nil, nil); err != nil || res.Outcome != inspection.OutcomeSignature {
		t.Errorf("agreeing score and interruption = %+v, %v", res, err)
	}
}

// Client-chosen keys that look like tokens or identifiers never reach match
// targets, with real CRS findings (INV08).
func TestTokenLikeKeysWithheld(t *testing.T) {
	e := newEngine(t, 1<<20)
	keys := []string{
		"tk_fake_51Habcdefghijklmnopqrstuvwxyz0123", // long
		"user_12345678", // digit-heavy
		"a1b2c3d4e5",    // digit-heavy
	}
	for _, key := range keys {
		body := []byte(`{"` + key + `":"1' OR '1'='1"}`)
		res, err := inspect(t, e, httpReq("POST", "/api", "content-type", "application/json", "content-length", "40"), body)
		if err != nil || res.Outcome != inspection.OutcomeSignature {
			t.Fatalf("%s: result = %+v, %v", key, res, err)
		}
		for _, m := range res.Matches {
			if strings.Contains(m.TargetName, key) {
				t.Fatalf("token-like key %q kept in %+v", key, m)
			}
		}
	}
	if got := targetName("ARGS", "json.order.item_2"); got != "ARGS:json.order.item_2" {
		t.Fatalf("ordinary field name withheld: %s", got)
	}
}

// The engine only runs in builds where Coraza cannot spill bodies to disk.
func TestBuiltWithoutFilesystemAccess(t *testing.T) {
	if builtWithFSAccess {
		t.Fatal("tests must run with -tags no_fs_access, as the engine does")
	}
}

// The reported downstream protocol reaches CRS: an HTTP/2 body without
// Content-Length does not trip rule 920180, while HTTP/1.1 does (S1-07).
func TestDownstreamProtocolReachesCRS(t *testing.T) {
	e := newEngine(t, 1<<20)
	has920180 := func(protocol string) bool {
		req := httpReq("POST", "/api", "content-type", "application/json")
		req.Protocol = protocol
		res, err := inspect(t, e, req, []byte(`{"q":"whale"}`))
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range res.Matches {
			if m.RuleID == 920180 {
				return true
			}
		}
		return false
	}
	if has920180("HTTP/2") || !has920180("HTTP/1.1") {
		t.Fatalf("920180 for HTTP/2=%v HTTP/1.1=%v, want only HTTP/1.1", has920180("HTTP/2"), has920180("HTTP/1.1"))
	}
	insp := e.NewRequest()
	defer insp.Close()
	req := httpReq("GET", "/")
	req.Protocol = ""
	if _, err := insp.InspectHeaders(bg, req); err == nil {
		t.Fatal("missing protocol accepted")
	}
}

// T27 (engine part): Coraza writes nothing of its own while inspecting
// requests that carry secrets, whether they pass, match, or fail to parse.
// Its audit log, debug log, and error callback would all copy request data.
func TestCorazaWritesNoOutput(t *testing.T) {
	const secret = "gw-t27-Zq8v-secret"
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	stdout, stderr := os.Stdout, os.Stderr
	os.Stdout, os.Stderr = w, w
	done := make(chan []byte)
	go func() {
		b, _ := io.ReadAll(r)
		done <- b
	}()
	func() {
		defer func() { os.Stdout, os.Stderr = stdout, stderr }()
		e := newEngine(t, 1<<20)
		for _, c := range []struct{ ct, body string }{
			{"application/json", `{"password":"` + secret + `","q":"1' OR '1'='1"}`},
			{"application/json", `{"password":"` + secret + `"`},
			{"application/x-www-form-urlencoded", "token=" + secret + "&q=<script>alert(1)</script>"},
			{"application/x-www-form-urlencoded", "token=" + secret},
		} {
			req := httpReq("POST", "/api?key="+secret, "content-type", c.ct, "authorization", "Bearer "+secret, "cookie", "s="+secret)
			inspect(t, e, req, []byte(c.body))
		}
	}()
	w.Close()
	if out := <-done; len(out) != 0 {
		t.Fatalf("Coraza wrote %d bytes while inspecting (secret present: %v)", len(out), bytes.Contains(out, []byte(secret)))
	}
}

// The policy body limit is inclusive (T05): a body of exactly MaxBodyBytes
// is inspected, one more byte is refused (T06).
func TestBodyLimitIsInclusive(t *testing.T) {
	e := newEngine(t, 64)
	req := httpReq("POST", "/api", "content-type", "application/x-www-form-urlencoded")
	if res, err := inspect(t, e, req, []byte("q="+strings.Repeat("a", 62))); err != nil || res.Outcome != inspection.OutcomePass {
		t.Fatalf("64-byte body: %+v, %v; want pass", res, err)
	}
	if res, err := inspect(t, e, req, []byte("q="+strings.Repeat("a", 63))); err != nil || res.Reason != inspection.ReasonBodyTooLarge {
		t.Fatalf("65-byte body: %+v, %v; want body_too_large", res, err)
	}
}

// T21 (engine part): an exception stops exactly one rule from inspecting
// exactly one field. <isindex> in a JSON value matches only rule 941100 at
// PL1, so with the exception the request passes, and the same payload in
// another field, or an exception for another rule, still matches.
func TestExceptionRemovesOneRuleForOneField(t *testing.T) {
	e := newEngine(t, 1<<20)
	req := func(exc ...inspection.RuleException) *inspection.Request {
		r := httpReq("POST", "/api/articles", "content-type", "application/json", "content-length", "24")
		r.Exceptions = exc
		return r
	}
	exc := inspection.RuleException{Path: "/api/articles", Method: "POST", RuleID: 941100, Collection: "ARGS", Name: "json.content"}
	body := []byte(`{"content":"<isindex>"}`)
	if res, err := inspect(t, e, req(), body); err != nil || res.Outcome != inspection.OutcomeSignature {
		t.Fatalf("without exception: %+v, %v", res, err)
	}
	if res, err := inspect(t, e, req(exc), body); err != nil || res.Outcome != inspection.OutcomePass {
		t.Fatalf("with exception: %+v, %v", res, err)
	}
	upper := exc
	upper.Name = "JSON.Content"
	if res, err := inspect(t, e, req(upper), body); err != nil || res.Outcome != inspection.OutcomePass {
		t.Fatalf("names compare case-insensitively: %+v, %v", res, err)
	}
	other := []byte(`{"title":"<isindex>"}`)
	if res, err := inspect(t, e, req(exc), other); err != nil || res.Outcome != inspection.OutcomeSignature {
		t.Fatalf("other field: %+v, %v", res, err)
	}
	otherRule := exc
	otherRule.RuleID = 941110
	if res, err := inspect(t, e, req(otherRule), body); err != nil || res.Outcome != inspection.OutcomeSignature {
		t.Fatalf("exception for another rule: %+v, %v", res, err)
	}
	bad := exc
	bad.Name = ""
	if _, err := inspect(t, e, req(bad), body); err == nil {
		t.Fatal("an empty exception name would remove the whole collection; it must fail")
	}
}

// The development trace reports every matched rule ID and the marker
// header, and nothing when it is not configured (S5-04a).
func TestTraceReportsRuleIDsAndMarker(t *testing.T) {
	var got []struct {
		marker string
		ids    []int
	}
	e, err := NewEngine(Config{MaxBodyBytes: 1 << 16, ParanoiaLevel: 1, InboundThreshold: 5, MarkerHeader: "X-CRS-Test",
		Trace: func(m string, ids []int) {
			got = append(got, struct {
				marker string
				ids    []int
			}{m, ids})
		}})
	if err != nil {
		t.Fatal(err)
	}
	inspect(t, e, httpReq("GET", "/search?q=1%27%20OR%20%271%27%3D%271"), nil)
	inspect(t, e, httpReq("GET", "/", "x-crs-test", "stage-1-start"), nil)
	if len(got) != 2 {
		t.Fatalf("%d traces, want 2", len(got))
	}
	has := func(ids []int, id int) bool {
		for _, x := range ids {
			if x == id {
				return true
			}
		}
		return false
	}
	if got[0].marker != "" || !has(got[0].ids, 942100) || !has(got[0].ids, 949110) {
		t.Fatalf("attack trace %+v", got[0])
	}
	if got[1].marker != "stage-1-start" {
		t.Fatalf("marker trace %+v", got[1])
	}
	// Without a trace function nothing is collected (the production path).
	if res, err := inspect(t, newEngine(t, 1<<16), httpReq("GET", "/search?q=whale"), nil); err != nil || res.Outcome != inspection.OutcomePass {
		t.Fatalf("untraced: %+v %v", res, err)
	}
}

// Experiment C compiles Coraza without CRS: requests pass, attacks are not
// detected, and the input checks still apply.
func TestWithoutCRSOnlyParses(t *testing.T) {
	e, err := NewEngine(Config{MaxBodyBytes: 1 << 16, ParanoiaLevel: 1, InboundThreshold: 5, WithoutCRS: true})
	if err != nil {
		t.Fatal(err)
	}
	res, err := inspect(t, e, httpReq("GET", "/search?q=1%27%20OR%20%271%27%3D%271"), nil)
	if err != nil || res.Outcome != inspection.OutcomePass {
		t.Fatalf("result %+v %v", res, err)
	}
	res, err = inspect(t, e, httpReq("POST", "/api", "content-type", "application/json"), []byte(`{"q":`))
	if err != nil || res.Outcome != inspection.OutcomeReject {
		t.Fatalf("malformed JSON without CRS: %+v %v", res, err)
	}
}
