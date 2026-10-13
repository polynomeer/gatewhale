package corazaadapter

import (
	"context"
	"strings"
	"testing"

	"github.com/polynomeer/gatewhale/internal/inspection"
)

var bg = context.Background()

func newEngine(t *testing.T, maxBody int) *Engine {
	t.Helper()
	e, err := NewEngine(Config{MaxBodyBytes: maxBody})
	if err != nil {
		t.Fatal(err)
	}
	return e
}

func httpReq(method, path string, headers ...string) *inspection.Request {
	req := &inspection.Request{Headers: []inspection.Header{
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
			tx := inspection.NewTransaction(e, inspection.Settings{Mode: inspection.ModeBlock}, func(v inspection.Verdict) { closed = append(closed, v) })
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

// Multipart is refused until strict multipart validation exists (S2-03):
// Coraza reports malformed multipart only in MULTIPART_* flags.
func TestMultipartRefused(t *testing.T) {
	e := newEngine(t, 1<<20)
	for name, body := range map[string]string{
		"well formed":    "--xx\r\nContent-Disposition: form-data; name=\"q\"\r\n\r\nwhale\r\n--xx--\r\n",
		"no closing":     "--xx\r\nContent-Disposition: form-data; name=\"q\"\r\n\r\nwhale\r\n",
		"wrong boundary": "--xx\r\nContent-Disposition: form-data; name=\"q\"\r\n\r\nwhale\r\n--yy--\r\n",
	} {
		t.Run(name, func(t *testing.T) {
			res, err := inspect(t, e, httpReq("POST", "/u", "content-type", "multipart/form-data; boundary=xx"), []byte(body))
			if err != nil || res.Outcome != inspection.OutcomeReject || res.Reason != inspection.ReasonUnsupportedMedia {
				t.Fatalf("result = %+v, %v; want reject unsupported_media", res, err)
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
			tx := inspection.NewTransaction(e, inspection.Settings{Mode: mode}, nil)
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
