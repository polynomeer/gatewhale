package inspection

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/polynomeer/gatewhale/internal/inspection/formcheck"
	"github.com/polynomeer/gatewhale/internal/inspection/jsoncheck"
	"github.com/polynomeer/gatewhale/internal/inspection/multipartcheck"
)

type fakeInspector struct {
	headerRes, bodyRes PhaseResult
	headerErr, bodyErr error
	bodyCalls          int
	lastBodyLen        int
	started            int
	closeCalls         int
	closeErr           error
	exceptions         []RuleException // seen by the last InspectHeaders
}

func (f *fakeInspector) InspectHeaders(_ context.Context, req *Request) (PhaseResult, error) {
	f.exceptions = append([]RuleException(nil), req.Exceptions...)
	return f.headerRes, f.headerErr
}

func (f *fakeInspector) InspectBody(_ context.Context, _ *Request, body []byte) (PhaseResult, error) {
	f.bodyCalls++
	f.lastBodyLen = len(body)
	return f.bodyRes, f.bodyErr
}

func (f *fakeInspector) Close() error {
	f.closeCalls++
	return f.closeErr
}

func (f *fakeInspector) NewRequest() Inspector { f.started++; return f }

var ctx = context.Background()

var (
	jsonLimits = jsoncheck.Limits{MaxDepth: 32, MaxKeys: 1000, MaxKeyBytes: 256, MaxStringBytes: 65536}
	formLimits = formcheck.Limits{MaxFields: 1000, MaxNameBytes: 256, MaxValueBytes: 65536}
	mpLimits   = multipartcheck.Limits{MaxParts: 32, MaxHeaderBytes: 8192, MaxNameBytes: 256, MaxValueBytes: 65536}
)

// getReq is a request the test settings allow: GET with a JSON media type,
// so it passes the method check and, when a body follows, the media check.
func getReq() Request {
	return Request{Headers: []Header{
		{Name: ":method", Value: []byte("GET")},
		{Name: "content-type", Value: []byte("application/x-www-form-urlencoded")},
	}}
}

var sqliMatch = RuleMatch{RuleID: 942100, Category: "sqli", TargetName: "ARGS:q"}

func signature() PhaseResult {
	return PhaseResult{Outcome: OutcomeSignature, Matches: []RuleMatch{sqliMatch}}
}

func newTxMode(f *fakeInspector, mode Mode) (*Transaction, *[]Verdict) {
	var closed []Verdict
	tx := NewTransaction(f, Settings{Mode: mode, Limits: Limits{MaxBodyBytes: 8, JSON: jsonLimits, Form: formLimits}, AllowedMethods: []string{"GET", "POST"}, ContentTypes: []string{"application/json", "application/x-www-form-urlencoded"}}, func(v Verdict) { closed = append(closed, v) })
	return tx, &closed
}

func newTx(f *fakeInspector) (*Transaction, *[]Verdict) { return newTxMode(f, ModeBlock) }

func mustValid(t *testing.T, v Verdict) {
	t.Helper()
	if err := v.Validate(); err != nil {
		t.Fatalf("emitted invalid verdict %+v: %v", v, err)
	}
}

func TestHeadersOnlyRunsBodyPhaseAndAllows(t *testing.T) {
	f := &fakeInspector{}
	tx, closed := newTx(f)

	step, err := tx.Headers(ctx, getReq(), true)
	if err != nil {
		t.Fatal(err)
	}
	if f.bodyCalls != 1 || f.lastBodyLen != 0 {
		t.Fatalf("body phase calls=%d len=%d, want one call with empty body (FR02)", f.bodyCalls, f.lastBodyLen)
	}
	if step.Respond || !step.Final || !step.Verdict.Forwarded() || step.Verdict.Mode != ModeBlock {
		t.Fatalf("step = %+v, want final forwarded allow in block mode", step)
	}
	if v := tx.Close(); v.Reason != ReasonPassed || len(*closed) != 1 {
		t.Fatalf("close verdict=%+v closed=%d", v, len(*closed))
	}
}

func TestSignatureByMode(t *testing.T) {
	cases := []struct {
		name      string
		mode      Mode
		atHeaders bool
		want      Verdict
	}{
		{"block mode body signature", ModeBlock, false, Verdict{Decision: DecisionBlock, Inspection: CoverageComplete,
			Reason: ReasonSignatureMatch, Mode: ModeBlock, WouldBlock: true, HTTPStatus: 403, BodyBytesSeen: 5, Matches: []RuleMatch{sqliMatch}}},
		{"block mode header signature", ModeBlock, true, Verdict{Decision: DecisionBlock, Inspection: CoverageIncomplete,
			Reason: ReasonSignatureMatch, Mode: ModeBlock, WouldBlock: true, HTTPStatus: 403, Matches: []RuleMatch{sqliMatch}}},
		{"detect-only body signature", ModeDetectOnly, false, Verdict{Decision: DecisionAllow, Inspection: CoverageComplete,
			Reason: ReasonSignatureMatch, Mode: ModeDetectOnly, WouldBlock: true, BodyBytesSeen: 5, Matches: []RuleMatch{sqliMatch}}},
		{"detect-only header signature still inspects body", ModeDetectOnly, true, Verdict{Decision: DecisionAllow, Inspection: CoverageComplete,
			Reason: ReasonSignatureMatch, Mode: ModeDetectOnly, WouldBlock: true, BodyBytesSeen: 5, Matches: []RuleMatch{sqliMatch}}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f := &fakeInspector{}
			if c.atHeaders {
				f.headerRes = signature()
			} else {
				f.bodyRes = signature()
			}
			tx, _ := newTxMode(f, c.mode)
			step, _ := tx.Headers(ctx, getReq(), false)
			if !step.Final {
				step, _ = tx.Body(ctx, []byte("hello"), true)
			}
			if !reflect.DeepEqual(step.Verdict, c.want) {
				t.Fatalf("verdict = %+v\nwant      %+v", step.Verdict, c.want)
			}
			if step.Respond == step.Verdict.Forwarded() {
				t.Fatalf("respond=%v for forwarded=%v", step.Respond, step.Verdict.Forwarded())
			}
			mustValid(t, step.Verdict)
		})
	}
}

// Input rejections are refused in both modes (INV07, FR04).
func TestRejectionsIgnoreMode(t *testing.T) {
	for _, mode := range []Mode{ModeBlock, ModeDetectOnly} {
		for reason, status := range map[ReasonCode]int{
			ReasonInvalidInput: 400, ReasonUnsupportedMedia: 415, ReasonMethodNotAllowed: 405,
		} {
			t.Run(string(mode)+" "+string(reason), func(t *testing.T) {
				f := &fakeInspector{bodyRes: PhaseResult{Outcome: OutcomeReject, Reason: reason}}
				tx, _ := newTxMode(f, mode)
				tx.Headers(ctx, getReq(), false)
				step, _ := tx.Body(ctx, []byte("x"), true)
				v := step.Verdict
				if !step.Respond || v.Decision != DecisionBlock || v.Reason != reason || v.HTTPStatus != status || v.Inspection != CoverageIncomplete {
					t.Fatalf("verdict = %+v, want block %s %d incomplete", v, reason, status)
				}
				mustValid(t, v)
			})
		}
		t.Run(string(mode)+" body limit", func(t *testing.T) {
			tx, _ := newTxMode(&fakeInspector{}, mode)
			tx.Headers(ctx, getReq(), false)
			step, _ := tx.Body(ctx, make([]byte, 9), true)
			if step.Verdict.Reason != ReasonBodyTooLarge || step.Verdict.HTTPStatus != 413 {
				t.Fatalf("verdict = %+v", step.Verdict)
			}
		})
	}
}

// A detect-only signature followed by a rejection is still refused, and the
// signature evidence is kept.
func TestDetectOnlySignatureThenRejection(t *testing.T) {
	f := &fakeInspector{headerRes: signature(), bodyRes: PhaseResult{Outcome: OutcomeReject, Reason: ReasonInvalidInput}}
	tx, _ := newTxMode(f, ModeDetectOnly)
	tx.Headers(ctx, getReq(), false)
	step, _ := tx.Body(ctx, []byte("x"), true)
	v := step.Verdict
	if v.Forwarded() || v.Reason != ReasonInvalidInput || len(v.Matches) != 1 || v.WouldBlock {
		t.Fatalf("verdict = %+v", v)
	}
	mustValid(t, v)
}

func TestBrokenInspectorResultsFailClosed(t *testing.T) {
	for name, res := range map[string]PhaseResult{
		"reject without reason":  {Outcome: OutcomeReject},
		"reject with error code": {Outcome: OutcomeReject, Reason: ReasonEngineError},
		"unknown outcome":        {Outcome: Outcome(99)},
	} {
		t.Run(name, func(t *testing.T) {
			tx, _ := newTx(&fakeInspector{bodyRes: res})
			step, _ := tx.Headers(ctx, getReq(), true)
			if step.Verdict.Decision != DecisionError || step.Verdict.Reason != ReasonEngineError {
				t.Fatalf("verdict = %+v, want engine error", step.Verdict)
			}
		})
	}
}

func TestInvalidModeRefuses(t *testing.T) {
	f := &fakeInspector{}
	tx, _ := newTxMode(f, Mode("monitor"))
	step, _ := tx.Headers(ctx, getReq(), true)
	if step.Verdict.Forwarded() || step.Verdict.Reason != ReasonPolicyUnavailable || f.bodyCalls != 0 {
		t.Fatalf("verdict = %+v, body calls %d", step.Verdict, f.bodyCalls)
	}
}

func TestEngineErrorsFailClosed(t *testing.T) {
	for name, f := range map[string]*fakeInspector{
		"header": {headerErr: errors.New("down")},
		"body":   {bodyErr: errors.New("down")},
	} {
		t.Run(name, func(t *testing.T) {
			tx, _ := newTx(f)
			step, _ := tx.Headers(ctx, getReq(), true)
			if !step.Respond || step.Verdict.Decision != DecisionError || step.Verdict.HTTPStatus != 503 {
				t.Fatalf("step = %+v, want 503 error", step)
			}
			mustValid(t, step.Verdict)
		})
	}
}

func TestTrailersRejected(t *testing.T) {
	tx, _ := newTx(&fakeInspector{})
	tx.Headers(ctx, getReq(), false)
	step, err := tx.Trailers()
	if err != nil {
		t.Fatal(err)
	}
	if !step.Respond || step.Verdict.HTTPStatus != 400 || step.Verdict.Reason != ReasonInvalidInput {
		t.Fatalf("step = %+v, want 400 invalid_input", step)
	}
}

func TestDeclaredTrailerHeaderRejectedBeforeInspection(t *testing.T) {
	f := &fakeInspector{}
	tx, _ := newTx(f)
	step, _ := tx.Headers(ctx, Request{Headers: append(getReq().Headers, Header{Name: "Trailer", Value: []byte("x-sig")})}, false)
	if !step.Respond || step.Verdict.HTTPStatus != 400 || step.Verdict.Reason != ReasonInvalidInput {
		t.Fatalf("step = %+v, want 400 invalid_input", step)
	}
	if f.bodyCalls != 0 {
		t.Fatal("inspector ran for a request declaring trailers")
	}
}

func TestBodyNotEndingStreamRejected(t *testing.T) {
	tx, _ := newTx(&fakeInspector{})
	tx.Headers(ctx, getReq(), false)
	step, _ := tx.Body(ctx, []byte("abc"), false)
	if step.Verdict.Reason != ReasonInvalidInput || step.Verdict.Forwarded() {
		t.Fatalf("verdict = %+v", step.Verdict)
	}
}

func TestBodyLimitBoundary(t *testing.T) {
	// newTx uses an 8-byte limit.
	for _, c := range []struct {
		size int
		want ReasonCode
	}{{7, ReasonPassed}, {8, ReasonPassed}, {9, ReasonBodyTooLarge}} {
		f := &fakeInspector{}
		tx, _ := newTx(f)
		tx.Headers(ctx, getReq(), false)
		step, _ := tx.Body(ctx, make([]byte, c.size), true)
		if step.Verdict.Reason != c.want {
			t.Fatalf("size %d: verdict = %+v, want %s", c.size, step.Verdict, c.want)
		}
		if c.want == ReasonBodyTooLarge && f.bodyCalls != 0 {
			t.Fatalf("size %d: inspector ran on an over-limit body", c.size)
		}
	}
}

func TestProtocolViolations(t *testing.T) {
	cases := map[string]func(tx *Transaction) error{
		"body before headers":     func(tx *Transaction) error { _, err := tx.Body(ctx, nil, true); return err },
		"trailers before headers": func(tx *Transaction) error { _, err := tx.Trailers(); return err },
		"duplicate headers": func(tx *Transaction) error {
			tx.Headers(ctx, getReq(), false)
			_, err := tx.Headers(ctx, getReq(), false)
			return err
		},
	}
	for name, fn := range cases {
		t.Run(name, func(t *testing.T) {
			tx, closed := newTx(&fakeInspector{})
			if err := fn(tx); !errors.Is(err, ErrProtocol) {
				t.Fatalf("err = %v, want ErrProtocol", err)
			}
			v := tx.Close()
			if len(*closed) != 1 || v.Forwarded() || v.Reason != ReasonProtocolError {
				t.Fatalf("verdict = %+v closed=%d", v, len(*closed))
			}
			mustValid(t, v)
		})
	}
	// A violation after a final allow keeps that verdict.
	tx, _ := newTx(&fakeInspector{})
	tx.Headers(ctx, getReq(), true)
	if _, err := tx.Body(ctx, nil, true); !errors.Is(err, ErrProtocol) {
		t.Fatalf("err = %v", err)
	}
	if v := tx.Close(); !v.Forwarded() {
		t.Fatalf("final allow overwritten: %+v", v)
	}
}

func TestCloseWithoutVerdictNeverAllows(t *testing.T) {
	for _, setup := range []func(*Transaction){
		func(*Transaction) {},
		func(tx *Transaction) { tx.Headers(ctx, getReq(), false) },
	} {
		tx, closed := newTx(&fakeInspector{})
		setup(tx)
		v := tx.Close()
		if v.Forwarded() || v.Decision == DecisionAllow || len(*closed) != 1 {
			t.Fatalf("close without verdict produced %+v (closed %d)", v, len(*closed))
		}
		mustValid(t, v)
	}
}

func TestCancelKeepsFinalVerdict(t *testing.T) {
	tx, _ := newTx(&fakeInspector{})
	tx.Headers(ctx, getReq(), true)
	tx.Cancel()
	if v := tx.Close(); v.Decision != DecisionAllow {
		t.Fatalf("cancel overwrote a final verdict: %+v", v)
	}

	tx, _ = newTx(&fakeInspector{})
	tx.Headers(ctx, getReq(), false)
	tx.Cancel()
	v := tx.Close()
	if v.Decision != DecisionCancelled || v.Inspection != CoverageIncomplete {
		t.Fatalf("cancel in WAIT_BODY = %+v", v)
	}
	mustValid(t, v)
}

func TestCloseRunsOnceAndIsIdempotent(t *testing.T) {
	tx, closed := newTx(&fakeInspector{})
	tx.Headers(ctx, getReq(), true)
	first := tx.Close()
	second := tx.Close()
	if !reflect.DeepEqual(first, second) || len(*closed) != 1 || tx.State() != StateClosed {
		t.Fatalf("first=%+v second=%+v closed=%d state=%s", first, second, len(*closed), tx.State())
	}
}

func TestForwardedOnlyForCompleteAllow(t *testing.T) {
	for _, d := range []Decision{DecisionAllow, DecisionBlock, DecisionError, DecisionCancelled} {
		for _, c := range []Coverage{CoverageComplete, CoverageIncomplete, CoverageNotStarted} {
			got := Verdict{Decision: d, Inspection: c}.Forwarded()
			if want := d == DecisionAllow && c == CoverageComplete; got != want {
				t.Errorf("Forwarded(%s,%s) = %v", d, c, got)
			}
		}
	}
}

func TestValidateRejectsContractViolations(t *testing.T) {
	ok := Verdict{Decision: DecisionAllow, Inspection: CoverageComplete, Reason: ReasonPassed, Mode: ModeBlock}
	mustValid(t, ok)
	bad := map[string]Verdict{
		"allow incomplete":           {Decision: DecisionAllow, Inspection: CoverageIncomplete, Reason: ReasonPassed, Mode: ModeBlock},
		"allow without mode":         {Decision: DecisionAllow, Inspection: CoverageComplete, Reason: ReasonPassed},
		"allow with status":          {Decision: DecisionAllow, Inspection: CoverageComplete, Reason: ReasonPassed, Mode: ModeBlock, HTTPStatus: 200},
		"would_block in block allow": {Decision: DecisionAllow, Inspection: CoverageComplete, Reason: ReasonSignatureMatch, Mode: ModeBlock, WouldBlock: true},
		"allow with reject reason":   {Decision: DecisionAllow, Inspection: CoverageComplete, Reason: ReasonInvalidInput, Mode: ModeBlock},
		"signature block in detect":  {Decision: DecisionBlock, Inspection: CoverageComplete, Reason: ReasonSignatureMatch, Mode: ModeDetectOnly, WouldBlock: true, HTTPStatus: 403},
		"reject wrong status":        {Decision: DecisionBlock, Inspection: CoverageIncomplete, Reason: ReasonInvalidInput, Mode: ModeBlock, HTTPStatus: 403},
		"error with 4xx":             {Decision: DecisionError, Inspection: CoverageIncomplete, Reason: ReasonEngineError, HTTPStatus: 400},
		"error complete":             {Decision: DecisionError, Inspection: CoverageComplete, Reason: ReasonEngineError, HTTPStatus: 503},
		"cancelled with status":      {Decision: DecisionCancelled, Inspection: CoverageIncomplete, Reason: ReasonClientCancelled, HTTPStatus: 499},
		"unknown reason":             {Decision: DecisionBlock, Inspection: CoverageIncomplete, Reason: "weird", HTTPStatus: 400},
		"unknown decision":           {Decision: "maybe", Inspection: CoverageComplete, Reason: ReasonPassed, Mode: ModeBlock},
		"bad rule id":                {Decision: DecisionAllow, Inspection: CoverageComplete, Reason: ReasonPassed, Mode: ModeBlock, Matches: []RuleMatch{{RuleID: 0}}},
	}
	for name, v := range bad {
		if v.Validate() == nil {
			t.Errorf("%s: Validate accepted %+v", name, v)
		}
	}
}

func TestBoundMatches(t *testing.T) {
	long := strings.Repeat("a", 300)
	in := make([]RuleMatch, 0, 120)
	in = append(in, RuleMatch{RuleID: 0, Category: "dropped"})
	for i := 1; i <= 119; i++ {
		in = append(in, RuleMatch{RuleID: i, Category: long, TargetName: long})
	}
	out := BoundMatches(in)
	if len(out) != MaxRuleMatches || out[0].RuleID != 1 {
		t.Fatalf("len=%d first=%d", len(out), out[0].RuleID)
	}
	if out[0].Category != "unknown" || out[0].TargetName != Withheld {
		t.Fatalf("unsafe names kept: %q %q", out[0].Category, out[0].TargetName)
	}
	if validateMatches(out) != nil {
		t.Fatal("bounded matches fail validation")
	}
}

// The Go enums must equal the event schema enums so every verdict can be
// emitted as a valid event (docs/06 section 3).
func TestEnumsMatchEventSchema(t *testing.T) {
	b, err := os.ReadFile(filepath.Join("..", "..", "specs", "security-event.schema.json"))
	if err != nil {
		t.Fatal(err)
	}
	var schema struct {
		Properties map[string]struct {
			Enum []any `json:"enum"`
		} `json:"properties"`
	}
	if err := json.Unmarshal(b, &schema); err != nil {
		t.Fatal(err)
	}
	enum := func(field string) []string {
		var out []string
		for _, v := range schema.Properties[field].Enum {
			if s, ok := v.(string); ok {
				out = append(out, s)
			}
		}
		sort.Strings(out)
		return out
	}
	sorted := func(vs ...string) []string { sort.Strings(vs); return vs }

	var reasons []string
	for _, r := range enum("reason_code") {
		if !KnownReason(ReasonCode(r)) {
			t.Errorf("schema reason_code %q unknown to Go", r)
		}
		reasons = append(reasons, r)
	}
	all := []ReasonCode{ReasonPassed, ReasonSignatureMatch, ReasonBodyTooLarge, ReasonInvalidInput, ReasonUnsupportedMedia,
		ReasonUnknownSite, ReasonMethodNotAllowed, ReasonRateLimited, ReasonEngineError, ReasonTimeout, ReasonOverloaded,
		ReasonPolicyUnavailable, ReasonProtocolError, ReasonClientCancelled}
	var goReasons []string
	for _, r := range all {
		goReasons = append(goReasons, string(r))
	}
	if !reflect.DeepEqual(sorted(goReasons...), reasons) {
		t.Errorf("reason codes differ:\n go     %v\n schema %v", sorted(goReasons...), reasons)
	}
	checks := map[string][]string{
		"decision":   {string(DecisionAllow), string(DecisionBlock), string(DecisionError), string(DecisionCancelled)},
		"inspection": {string(CoverageComplete), string(CoverageIncomplete), string(CoverageNotStarted)},
		"mode":       {string(ModeDetectOnly), string(ModeBlock)},
	}
	for field, goVals := range checks {
		if got := enum(field); !reflect.DeepEqual(sorted(goVals...), got) {
			t.Errorf("%s enums differ: go %v schema %v", field, sorted(goVals...), got)
		}
	}
}

// Client-chosen field names are masked before any event is built: only
// short plain keys with few digits survive (INV08).
func TestMaskTargetName(t *testing.T) {
	for in, want := range map[string]string{
		"ARGS":                            "ARGS",
		"ARGS:json.order.items.0.note":    "ARGS:json.order.items.0.note",
		"REQUEST_HEADERS:user-agent":      "REQUEST_HEADERS:user-agent",
		"ARGS:" + strings.Repeat("가", 10): "ARGS:*",
		"ARGS:tk_fake_51H8xY2eZvKYlo2C":   "ARGS:*",
		"ARGS:token=abc":                  "ARGS:*",
		"ARGS:" + strings.Repeat("a", 33): "ARGS:*",
		"ARGS:a:b":                        "ARGS:*",
		"ARGS:*":                          "ARGS:*",
		"args:x":                          "*",
		"<script>":                        "*",
		"":                                "*",
	} {
		if got := MaskTargetName(in); got != want {
			t.Errorf("MaskTargetName(%q) = %q, want %q", in, got, want)
		}
	}
	out := BoundMatches([]RuleMatch{{RuleID: 1, Category: "sqli", TargetName: "ARGS:password1234567"}})
	if out[0].Category != "sqli" || out[0].TargetName != "ARGS:*" {
		t.Fatalf("BoundMatches = %+v", out[0])
	}
}

func TestInvalidModeKeepsFailureReasons(t *testing.T) {
	tx, _ := newTxMode(&fakeInspector{}, Mode("monitor"))
	tx.Cancel()
	if v := tx.Close(); v.Decision != DecisionCancelled || v.Mode != "" {
		t.Fatalf("cancel with invalid mode = %+v", v)
	}
	tx, _ = newTxMode(&fakeInspector{}, Mode("monitor"))
	tx.Fail(ReasonPolicyUnavailable)
	if v := tx.Close(); v.Reason != ReasonPolicyUnavailable {
		t.Fatalf("fail with invalid mode = %+v", v)
	}
}

// The per-request inspector is released exactly once on every path that
// started it, and never when the request ended before inspection began.
func TestInspectorClosedExactlyOnce(t *testing.T) {
	paths := map[string]func(*Transaction){
		"allow": func(tx *Transaction) { tx.Headers(ctx, getReq(), true) },
		"header error": func(tx *Transaction) {
			tx.engine.(*fakeInspector).headerErr = errors.New("down")
			tx.Headers(ctx, getReq(), true)
		},
		"wait then cancel": func(tx *Transaction) { tx.Headers(ctx, getReq(), false); tx.Cancel() },
		"protocol error": func(tx *Transaction) {
			tx.Headers(ctx, getReq(), false)
			tx.Headers(ctx, getReq(), false)
		},
		"body reject": func(tx *Transaction) {
			tx.Headers(ctx, getReq(), false)
			tx.Body(ctx, make([]byte, 9), true)
		},
	}
	for name, run := range paths {
		t.Run(name, func(t *testing.T) {
			f := &fakeInspector{closeErr: errors.New("close failed")}
			tx, closed := newTx(f)
			run(tx)
			tx.Close()
			tx.Close()
			if f.started != 1 || f.closeCalls != 1 || len(*closed) != 1 {
				t.Fatalf("started=%d closeCalls=%d onClose=%d, want 1 each", f.started, f.closeCalls, len(*closed))
			}
			if tx.CloseErr() == nil {
				t.Fatal("close error not reported")
			}
		})
	}
	f := &fakeInspector{}
	tx, closed := newTxMode(f, Mode("invalid"))
	tx.Headers(ctx, getReq(), true)
	tx.Close()
	if f.started != 0 || f.closeCalls != 0 || len(*closed) != 1 {
		t.Fatalf("refused before inspection: started=%d closeCalls=%d", f.started, f.closeCalls)
	}
}

// Method and media type come from the policy and are enforced in every mode
// before inspection (INV07).
func TestPolicyMethodAndMediaChecks(t *testing.T) {
	req := func(method string, headers ...string) Request {
		r := Request{Headers: []Header{{Name: ":method", Value: []byte(method)}}}
		for i := 0; i+1 < len(headers); i += 2 {
			r.Headers = append(r.Headers, Header{Name: headers[i], Value: []byte(headers[i+1])})
		}
		return r
	}
	cases := []struct {
		name string
		req  Request
		eos  bool
		want ReasonCode
	}{
		{"disallowed method", req("DELETE"), true, ReasonMethodNotAllowed},
		{"missing method", Request{}, true, ReasonMethodNotAllowed},
		{"body without media type", req("POST"), false, ReasonUnsupportedMedia},
		{"body with disallowed media", req("POST", "content-type", "text/plain"), false, ReasonUnsupportedMedia},
		{"two media types", req("POST", "content-type", "application/json", "content-type", "application/json"), false, ReasonInvalidInput},
		{"allowed media with params", req("POST", "content-type", "application/json; charset=utf-8"), false, ""},
		{"form media", req("POST", "content-type", "application/x-www-form-urlencoded"), false, ""},
		{"no body needs no media type", req("POST"), true, ReasonPassed},
	}
	for _, mode := range []Mode{ModeBlock, ModeDetectOnly} {
		for _, c := range cases {
			t.Run(string(mode)+" "+c.name, func(t *testing.T) {
				f := &fakeInspector{}
				tx, _ := newTxMode(f, mode)
				step, _ := tx.Headers(ctx, c.req, c.eos)
				if c.want == "" {
					if step.Final {
						t.Fatalf("step = %+v, want to wait for the body", step)
					}
					return
				}
				if step.Verdict.Reason != c.want {
					t.Fatalf("verdict = %+v, want %s", step.Verdict, c.want)
				}
				if c.want != ReasonPassed && f.started != 0 {
					t.Fatal("inspector started for a request refused by policy")
				}
			})
		}
	}
	tx := NewTransaction(&fakeInspector{}, Settings{Mode: ModeBlock}, nil)
	if step, _ := tx.Headers(ctx, getReq(), true); step.Verdict.Reason != ReasonMethodNotAllowed {
		t.Fatalf("empty allow list allowed a request: %+v", step.Verdict)
	}
}

// cancellingInspector cancels the request context while inspecting, as the
// proxy does when its message timeout fires.
type cancellingInspector struct {
	fakeInspector
	cancel context.CancelFunc
	atBody bool
}

func (c *cancellingInspector) InspectHeaders(ctx context.Context, r *Request) (PhaseResult, error) {
	if !c.atBody {
		c.cancel()
	}
	return PhaseResult{}, nil
}

func (c *cancellingInspector) InspectBody(ctx context.Context, r *Request, b []byte) (PhaseResult, error) {
	c.cancel()
	return PhaseResult{}, nil
}

func (c *cancellingInspector) NewRequest() Inspector { return c }

// A pass found after the proxy stopped waiting is a timeout, never an allow
// (INV02).
func TestProxyGaveUpDuringInspection(t *testing.T) {
	for _, atBody := range []bool{false, true} {
		cctx, cancel := context.WithCancel(context.Background())
		ci := &cancellingInspector{cancel: cancel, atBody: atBody}
		tx := NewTransaction(ci, Settings{Mode: ModeBlock, AllowedMethods: []string{"GET"}, ContentTypes: []string{"application/json"}}, nil)
		tx.Headers(cctx, getReq(), true)
		v := tx.Close()
		if v.Forwarded() || v.Reason != ReasonTimeout || v.Inspection != CoverageIncomplete {
			t.Fatalf("atBody=%v verdict = %+v", atBody, v)
		}
		mustValid(t, v)
	}
}

func TestUndeliveredAllowIsNotRecordedAsAllow(t *testing.T) {
	tx, closed := newTx(&fakeInspector{})
	tx.Headers(ctx, getReq(), true)
	tx.Undelivered()
	v := tx.Close()
	if v.Forwarded() || v.Reason != ReasonTimeout || (*closed)[0].Forwarded() {
		t.Fatalf("verdict = %+v", v)
	}
	mustValid(t, v)

	blocked, _ := newTx(&fakeInspector{bodyRes: signature()})
	blocked.Headers(ctx, getReq(), true)
	blocked.Undelivered()
	if v := blocked.Close(); v.Reason != ReasonSignatureMatch {
		t.Fatalf("a block must stay a block: %+v", v)
	}
}

// JSON bodies are validated strictly before inspection in every mode
// (FR04, INV07); other media types are left to their own checks.
func TestJSONBodyValidation(t *testing.T) {
	jsonReq := Request{Headers: []Header{{Name: ":method", Value: []byte("POST")}, {Name: "content-type", Value: []byte("application/json")}}}
	cases := []struct {
		name string
		body string
		want ReasonCode
	}{
		{"valid", `{"a":1}`, ReasonPassed},
		{"duplicate key", `{"a":1,"\u0061":2}`, ReasonInvalidInput},
		{"truncated", `{"a":`, ReasonInvalidInput},
		{"empty", ``, ReasonInvalidInput},
	}
	for _, mode := range []Mode{ModeBlock, ModeDetectOnly} {
		for _, c := range cases {
			t.Run(string(mode)+" "+c.name, func(t *testing.T) {
				f := &fakeInspector{}
				tx := NewTransaction(f, Settings{Mode: mode, AllowedMethods: []string{"POST"}, ContentTypes: []string{"application/json"},
					Limits: Limits{JSON: jsonLimits}}, nil)
				tx.Headers(ctx, jsonReq, false)
				step, _ := tx.Body(ctx, []byte(c.body), true)
				if step.Verdict.Reason != c.want {
					t.Fatalf("verdict = %+v, want %s", step.Verdict, c.want)
				}
				if c.want == ReasonInvalidInput && f.bodyCalls != 0 {
					t.Fatal("inspector ran on a malformed JSON body")
				}
			})
		}
	}
	// Settings without JSON limits refuse JSON bodies instead of skipping
	// the check.
	tx := NewTransaction(&fakeInspector{}, Settings{Mode: ModeBlock, AllowedMethods: []string{"POST"}, ContentTypes: []string{"application/json"}}, nil)
	tx.Headers(ctx, jsonReq, false)
	if step, _ := tx.Body(ctx, []byte(`{"a":1}`), true); step.Verdict.Reason != ReasonInvalidInput {
		t.Fatalf("missing JSON limits allowed a body: %+v", step.Verdict)
	}
}

// Query strings and form bodies use the strict form grammar in every mode
// (T10, INV07).
func TestQueryAndFormValidation(t *testing.T) {
	req := func(method, path string, headers ...string) Request {
		r := Request{Headers: []Header{{Name: ":method", Value: []byte(method)}, {Name: ":path", Value: []byte(path)}}}
		for i := 0; i+1 < len(headers); i += 2 {
			r.Headers = append(r.Headers, Header{Name: headers[i], Value: []byte(headers[i+1])})
		}
		return r
	}
	form := "application/x-www-form-urlencoded"
	cases := []struct {
		name string
		req  Request
		body string
		want ReasonCode
	}{
		{"duplicate query values pass", req("GET", "/s?a=1&a=2&b=3"), "", ReasonPassed},
		{"malformed query escape", req("GET", "/s?a=%zz"), "", ReasonInvalidInput},
		{"semicolon query", req("GET", "/s?a=1;b=2"), "", ReasonInvalidInput},
		{"fragment after query", req("GET", "/s?a=1#<payload>"), "", ReasonInvalidInput},
		{"fragment before query", req("GET", "/s#?q=<payload>"), "", ReasonInvalidInput},
		{"duplicate form values pass", req("POST", "/s", "content-type", form), "a=1&a=2", ReasonPassed},
		{"empty form body passes", req("POST", "/s", "content-type", form), "", ReasonPassed},
		{"malformed form escape", req("POST", "/s", "content-type", form), "a=%4", ReasonInvalidInput},
		{"empty form pair", req("POST", "/s", "content-type", form), "a=1&&b=2", ReasonInvalidInput},
	}
	for _, mode := range []Mode{ModeBlock, ModeDetectOnly} {
		for _, c := range cases {
			t.Run(string(mode)+" "+c.name, func(t *testing.T) {
				f := &fakeInspector{}
				tx := NewTransaction(f, Settings{Mode: mode, AllowedMethods: []string{"GET", "POST"}, ContentTypes: []string{form},
					Limits: Limits{Form: formLimits}}, nil)
				step, _ := tx.Headers(ctx, c.req, c.req.Headers[0].Value[0] == 'G')
				if !step.Final {
					step, _ = tx.Body(ctx, []byte(c.body), true)
				}
				if step.Verdict.Reason != c.want {
					t.Fatalf("verdict = %+v, want %s", step.Verdict, c.want)
				}
				if c.want == ReasonInvalidInput && f.bodyCalls != 0 {
					t.Fatal("inspector ran on malformed form data")
				}
			})
		}
	}
	tx := NewTransaction(&fakeInspector{}, Settings{Mode: ModeBlock, AllowedMethods: []string{"GET"}}, nil)
	if step, _ := tx.Headers(ctx, req("GET", "/s?a=1"), true); step.Verdict.Reason != ReasonInvalidInput {
		t.Fatalf("missing form limits allowed a query: %+v", step.Verdict)
	}
}

// Multipart bodies are validated strictly before inspection in every mode;
// file parts and a missing or invalid boundary are refused (T12, INV07).
func TestMultipartValidation(t *testing.T) {
	mp := "multipart/form-data"
	req := func(ct string) Request {
		return Request{Headers: []Header{{Name: ":method", Value: []byte("POST")}, {Name: ":path", Value: []byte("/u")}, {Name: "content-type", Value: []byte(ct)}}}
	}
	field := "--xx\r\nContent-Disposition: form-data; name=\"q\"\r\n\r\nwhale\r\n--xx--\r\n"
	file := "--xx\r\nContent-Disposition: form-data; name=\"f\"; filename=\"a.txt\"\r\n\r\ndata\r\n--xx--\r\n"
	smuggled := "--zz\r\nContent-Disposition: form-data; name=\"q\"\r\n\r\nx\r\n--ab\r\nContent-Disposition: form-data; name=\"f\"; filename=\"s.php\"\r\nContent-Type: application/x-php\r\n\r\nPAYLOAD\r\n--ab--\r\n--zz--\r\n"
	cases := []struct {
		name, ct, body string
		want           ReasonCode
	}{
		{"field", mp + "; boundary=xx", field, ReasonPassed},
		{"file part", mp + "; boundary=xx", file, ReasonInvalidInput},
		{"missing boundary", mp, field, ReasonInvalidInput},
		{"invalid boundary", mp + `; boundary="a;b"`, field, ReasonInvalidInput},
		{"duplicate boundary", mp + "; boundary=xx; boundary=yy", field, ReasonUnsupportedMedia},
		{"quoted boundary", mp + `; boundary="xx"`, field, ReasonInvalidInput},
		{"preamble", mp + "; boundary=xx", "hi\r\n" + field, ReasonInvalidInput},
		// Smuggling: Go reads boundary zz, Python and PHP read ab; the body
		// hides a file part behind the ab boundary (S2-03 review).
		{"boundary star override", mp + "; boundary=ab; boundary*=utf-8''zz", smuggled, ReasonInvalidInput},
		{"boundary prefix param", mp + "; xboundary=ab; boundary=zz", smuggled, ReasonInvalidInput},
		{"boundary in quoted param", mp + `; charset="boundary=ab"; boundary=zz`, smuggled, ReasonInvalidInput},
	}
	for _, mode := range []Mode{ModeBlock, ModeDetectOnly} {
		for _, c := range cases {
			t.Run(string(mode)+" "+c.name, func(t *testing.T) {
				f := &fakeInspector{}
				tx := NewTransaction(f, Settings{Mode: mode, AllowedMethods: []string{"POST"}, ContentTypes: []string{mp},
					Limits: Limits{Multipart: mpLimits}}, nil)
				step, _ := tx.Headers(ctx, req(c.ct), false)
				if !step.Final {
					step, _ = tx.Body(ctx, []byte(c.body), true)
				}
				if step.Verdict.Reason != c.want {
					t.Fatalf("verdict = %+v, want %s", step.Verdict, c.want)
				}
				if c.want != ReasonPassed && f.bodyCalls != 0 {
					t.Fatal("inspector ran on refused multipart input")
				}
			})
		}
	}
}

// Content coding and media type parameters are checked in every mode before
// inspection (T11, INV07).
func TestEncodingAndCharsetChecks(t *testing.T) {
	req := func(eos bool, headers ...string) (Request, bool) {
		r := Request{Headers: []Header{{Name: ":method", Value: []byte("POST")}, {Name: ":path", Value: []byte("/u")}}}
		for i := 0; i+1 < len(headers); i += 2 {
			r.Headers = append(r.Headers, Header{Name: headers[i], Value: []byte(headers[i+1])})
		}
		return r, eos
	}
	type c struct {
		name string
		r    Request
		eos  bool
		want ReasonCode
	}
	mk := func(name string, want ReasonCode, eos bool, headers ...string) c {
		r, e := req(eos, headers...)
		return c{name, r, e, want}
	}
	cases := []c{
		mk("gzip body", ReasonUnsupportedMedia, false, "content-type", "application/json", "content-encoding", "gzip"),
		mk("gzip without body", ReasonUnsupportedMedia, true, "content-encoding", "gzip"),
		mk("identity", ReasonPassed, true, "content-encoding", "Identity"),
		mk("two encodings", ReasonUnsupportedMedia, true, "content-encoding", "identity", "content-encoding", "identity"),
		mk("utf-16 form", ReasonUnsupportedMedia, false, "content-type", "application/x-www-form-urlencoded; charset=utf-16"),
		mk("unknown json param", ReasonUnsupportedMedia, false, "content-type", "application/json; version=2"),
		mk("utf-8 json", "", false, "content-type", "application/json; charset=UTF-8"),
		mk("quoted utf-8", "", false, "content-type", `application/json; charset="utf-8"`),
		mk("charset star override", ReasonUnsupportedMedia, false, "content-type", "application/x-www-form-urlencoded; charset=utf-16; charset*=utf-8''utf-8"),
		mk("charset star first", ReasonUnsupportedMedia, false, "content-type", "application/x-www-form-urlencoded; charset*=utf-8''utf-8; charset=utf-16"),
		mk("charset continuation", ReasonUnsupportedMedia, false, "content-type", "application/x-www-form-urlencoded; charset=utf-16; charset*0=utf; charset*1=-8"),
		mk("utf-7 form", ReasonUnsupportedMedia, false, "content-type", "application/x-www-form-urlencoded; charset=utf-7"),
		mk("two charsets", ReasonUnsupportedMedia, false, "content-type", "application/json; charset=utf-8; charset=utf-8"),
	}
	for _, mode := range []Mode{ModeBlock, ModeDetectOnly} {
		for _, tc := range cases {
			t.Run(string(mode)+" "+tc.name, func(t *testing.T) {
				f := &fakeInspector{}
				tx := NewTransaction(f, Settings{Mode: mode, AllowedMethods: []string{"POST"},
					ContentTypes: []string{"application/json", "application/x-www-form-urlencoded"},
					Limits:       Limits{JSON: jsonLimits, Form: formLimits}}, nil)
				step, _ := tx.Headers(ctx, tc.r, tc.eos)
				if tc.want == "" {
					if step.Final {
						t.Fatalf("verdict = %+v, want to wait for the body", step.Verdict)
					}
					return
				}
				if step.Verdict.Reason != tc.want {
					t.Fatalf("verdict = %+v, want %s", step.Verdict, tc.want)
				}
				if tc.want != ReasonPassed && f.started != 0 {
					t.Fatal("inspector started for a refused request")
				}
			})
		}
	}
}

// T21 and T22 (domain part): a request applies exactly the exceptions for
// its path (without the query) and method that had not expired when it
// started, and keeps that set even if one expires while it runs.
func TestExceptionSetPinnedAtRequestStart(t *testing.T) {
	t0 := time.Date(2026, 10, 15, 12, 0, 0, 0, time.UTC)
	defer func() { clock = time.Now }()
	exc := RuleException{Path: "/api/articles", Method: "POST", RuleID: 941100, Collection: "ARGS", Name: "json.content", ExpiresAt: t0.Add(time.Second)}
	settings := Settings{Mode: ModeBlock, Limits: Limits{MaxBodyBytes: 64, JSON: jsonLimits, Form: formLimits},
		AllowedMethods: []string{"GET", "POST"}, ContentTypes: []string{"application/json"}, Exceptions: []RuleException{exc}}
	req := func(method, path string) Request {
		return Request{Headers: []Header{{Name: ":method", Value: []byte(method)}, {Name: ":path", Value: []byte(path)},
			{Name: "content-type", Value: []byte("application/json")}}}
	}
	run := func(start time.Time, headersAt time.Time, r Request) []RuleException {
		clock = func() time.Time { return start }
		f := &fakeInspector{}
		tx := NewTransaction(f, settings, nil)
		clock = func() time.Time { return headersAt }
		tx.Headers(ctx, r, false)
		tx.Close()
		return f.exceptions
	}
	if got := run(t0, t0, req("POST", "/api/articles")); len(got) != 1 {
		t.Fatalf("matching request got %v", got)
	}
	if got := run(t0, t0, req("POST", "/api/articles?draft=1")); len(got) != 1 {
		t.Fatalf("the query must not change the path: %v", got)
	}
	// Started before expiry, headers processed after: the start decides.
	if got := run(t0, t0.Add(time.Hour), req("POST", "/api/articles")); len(got) != 1 {
		t.Fatalf("request that started before expiry lost its exception: %v", got)
	}
	for name, r := range map[string]Request{
		"adjacent path":  req("POST", "/api/articles/1"),
		"prefix path":    req("POST", "/api/articlesx"),
		"other method":   req("GET", "/api/articles"),
		"trailing slash": req("POST", "/api/articles/"),
	} {
		if got := run(t0, t0, r); len(got) != 0 {
			t.Errorf("%s got %v", name, got)
		}
	}
	if got := run(t0.Add(time.Second), t0.Add(time.Second), req("POST", "/api/articles")); len(got) != 0 {
		t.Fatalf("request started at expiry got %v", got)
	}
	// A JSON field exception never covers a same-named query or form field.
	if got := run(t0, t0, req("POST", "/api/articles?JSON.Content=x")); len(got) != 0 {
		t.Fatalf("query field named like the JSON field got %v", got)
	}
	form := Request{Headers: []Header{{Name: ":method", Value: []byte("POST")}, {Name: ":path", Value: []byte("/api/articles")},
		{Name: "content-type", Value: []byte("application/x-www-form-urlencoded")}}}
	settings.ContentTypes = append(settings.ContentTypes, "application/x-www-form-urlencoded")
	if got := run(t0, t0, form); len(got) != 0 {
		t.Fatalf("form request got the JSON field exception: %v", got)
	}
}

// T28 (ADR024): headers that backends read as the path, host, or method,
// and path parameters, are refused before inspection in both modes.
func TestRouteOverridesRefusedInEveryMode(t *testing.T) {
	withHeader := func(name string) Request {
		return Request{Headers: append(getReq().Headers, Header{Name: name, Value: []byte("/admin")})}
	}
	withPath := func(path string) Request {
		return Request{Headers: append(getReq().Headers, Header{Name: ":path", Value: []byte(path)})}
	}
	var cases []Request
	for _, n := range RouteOverrideHeaders {
		cases = append(cases, withHeader(strings.ToUpper(n[:1])+n[1:]))
	}
	cases = append(cases, withPath("/detect/..;/admin"), withPath("/a;jsessionid=1"), withPath("/a%3Bb"), withPath("/a%3bb?x=1"))
	for _, mode := range []Mode{ModeBlock, ModeDetectOnly} {
		for _, req := range cases {
			f := &fakeInspector{}
			tx, _ := newTxMode(f, mode)
			step, _ := tx.Headers(ctx, req, true)
			if !step.Respond || step.Verdict.HTTPStatus != 400 || step.Verdict.Reason != ReasonInvalidInput || f.started != 0 {
				t.Fatalf("%s %+v: step %+v", mode, req.Headers, step)
			}
		}
	}
	// Positive control: the same request without an override is inspected.
	f := &fakeInspector{}
	tx, _ := newTxMode(f, ModeBlock)
	if step, _ := tx.Headers(ctx, withPath("/detect/a"), true); step.Respond && step.Verdict.Reason == ReasonInvalidInput || f.started == 0 {
		t.Fatalf("plain request refused or not inspected: %+v", step)
	}
	// A semicolon in the query is the form grammar's business, not a path
	// parameter.
	if hasPathParameter([]byte("/a?b=c;d")) {
		t.Fatal("query semicolon treated as a path parameter")
	}
}
