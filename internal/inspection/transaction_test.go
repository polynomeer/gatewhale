package inspection

import (
	"context"
	"errors"
	"net/http"
	"testing"
)

type fakeInspector struct {
	headerRes, bodyRes PhaseResult
	headerErr, bodyErr error
	bodyCalls          int
	lastBodyLen        int
}

func (f *fakeInspector) InspectHeaders(context.Context, *Request) (PhaseResult, error) {
	return f.headerRes, f.headerErr
}

func (f *fakeInspector) InspectBody(_ context.Context, _ *Request, body []byte) (PhaseResult, error) {
	f.bodyCalls++
	f.lastBodyLen = len(body)
	return f.bodyRes, f.bodyErr
}

var ctx = context.Background()

func newTx(f *fakeInspector) (*Transaction, *[]Verdict) {
	var closed []Verdict
	return NewTransaction(f, Limits{MaxBodyBytes: 8}, func(v Verdict) { closed = append(closed, v) }), &closed
}

func TestHeadersOnlyRunsBodyPhaseAndAllows(t *testing.T) {
	f := &fakeInspector{}
	tx, closed := newTx(f)

	step, err := tx.Headers(ctx, Request{}, true)
	if err != nil {
		t.Fatal(err)
	}
	if f.bodyCalls != 1 || f.lastBodyLen != 0 {
		t.Fatalf("body phase calls=%d len=%d, want one call with empty body (FR02)", f.bodyCalls, f.lastBodyLen)
	}
	if step.Respond || !step.Final || !step.Verdict.Forwarded() {
		t.Fatalf("step = %+v, want final forwarded allow", step)
	}
	if v := tx.Close(); v.Reason != ReasonPassed || len(*closed) != 1 {
		t.Fatalf("close verdict=%+v closed=%d", v, len(*closed))
	}
}

func TestHeaderBlockIsBlockIncomplete(t *testing.T) {
	f := &fakeInspector{headerRes: PhaseResult{Block: true, Reason: ReasonSignatureMatch}}
	tx, _ := newTx(f)

	step, _ := tx.Headers(ctx, Request{}, false)
	want := Verdict{Decision: DecisionBlock, Inspection: CoverageIncomplete, Reason: ReasonSignatureMatch, HTTPStatus: http.StatusForbidden}
	if !step.Respond || step.Verdict != want {
		t.Fatalf("step = %+v, want respond with %+v", step, want)
	}
	if f.bodyCalls != 0 {
		t.Fatal("body phase ran after a header block")
	}
}

func TestBodyPhaseVerdicts(t *testing.T) {
	cases := []struct {
		name    string
		f       *fakeInspector
		eos     bool
		want    Verdict
		respond bool
	}{
		{"allow", &fakeInspector{}, true,
			Verdict{Decision: DecisionAllow, Inspection: CoverageComplete, Reason: ReasonPassed, BodyBytesSeen: 5}, false},
		{"block", &fakeInspector{bodyRes: PhaseResult{Block: true, Reason: ReasonSignatureMatch}}, true,
			Verdict{Decision: DecisionBlock, Inspection: CoverageComplete, Reason: ReasonSignatureMatch, HTTPStatus: 403, BodyBytesSeen: 5}, true},
		{"engine error", &fakeInspector{bodyErr: errors.New("boom")}, true,
			Verdict{Decision: DecisionError, Inspection: CoverageIncomplete, Reason: ReasonEngineError, HTTPStatus: 503, BodyBytesSeen: 5}, true},
		{"body not ending stream means trailers", &fakeInspector{}, false,
			Verdict{Decision: DecisionBlock, Inspection: CoverageIncomplete, Reason: ReasonInvalidInput, HTTPStatus: 400, BodyBytesSeen: 5}, true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			tx, _ := newTx(c.f)
			if step, _ := tx.Headers(ctx, Request{}, false); step.Final {
				t.Fatalf("headers step final = %+v", step)
			}
			if tx.State() != StateWaitBody {
				t.Fatalf("state = %s, want WAIT_BODY", tx.State())
			}
			step, err := tx.Body(ctx, []byte("hello"), c.eos)
			if err != nil {
				t.Fatal(err)
			}
			if step.Respond != c.respond || step.Verdict != c.want {
				t.Fatalf("step = %+v, want respond=%v %+v", step, c.respond, c.want)
			}
		})
	}
}

func TestHeaderEngineErrorFailsClosed(t *testing.T) {
	tx, _ := newTx(&fakeInspector{headerErr: errors.New("down")})
	step, _ := tx.Headers(ctx, Request{}, true)
	if !step.Respond || step.Verdict.Decision != DecisionError || step.Verdict.HTTPStatus != 503 || step.Verdict.Forwarded() {
		t.Fatalf("step = %+v, want 503 error", step)
	}
}

func TestTrailersRejected(t *testing.T) {
	tx, _ := newTx(&fakeInspector{})
	tx.Headers(ctx, Request{}, false)
	step, err := tx.Trailers()
	if err != nil {
		t.Fatal(err)
	}
	if !step.Respond || step.Verdict.HTTPStatus != 400 || step.Verdict.Reason != ReasonInvalidInput {
		t.Fatalf("step = %+v, want 400 invalid_input", step)
	}
}

func TestProtocolViolations(t *testing.T) {
	cases := map[string]func(tx *Transaction) error{
		"body before headers":     func(tx *Transaction) error { _, err := tx.Body(ctx, nil, true); return err },
		"trailers before headers": func(tx *Transaction) error { _, err := tx.Trailers(); return err },
		"duplicate headers": func(tx *Transaction) error {
			tx.Headers(ctx, Request{}, false)
			_, err := tx.Headers(ctx, Request{}, false)
			return err
		},
		"duplicate body": func(tx *Transaction) error {
			tx.Headers(ctx, Request{}, false)
			tx.Body(ctx, nil, true)
			_, err := tx.Body(ctx, nil, true)
			return err
		},
		"body after headers-only request": func(tx *Transaction) error {
			tx.Headers(ctx, Request{}, true)
			_, err := tx.Body(ctx, nil, true)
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
			if len(*closed) != 1 {
				t.Fatalf("onClose ran %d times", len(*closed))
			}
			// A violation after a final allow keeps that verdict; anything
			// earlier must be a non-forwarding protocol error.
			if v.Forwarded() && name != "duplicate body" && name != "body after headers-only request" {
				t.Fatalf("verdict %+v forwarded after protocol violation", v)
			}
			if !v.Forwarded() && v.Reason != ReasonProtocolError {
				t.Fatalf("verdict reason = %s, want protocol_error", v.Reason)
			}
		})
	}
}

func TestCloseWithoutVerdictNeverAllows(t *testing.T) {
	for _, setup := range []func(*Transaction){
		func(*Transaction) {},
		func(tx *Transaction) { tx.Headers(ctx, Request{}, false) },
	} {
		tx, closed := newTx(&fakeInspector{})
		setup(tx)
		v := tx.Close()
		if v.Forwarded() || v.Decision == DecisionAllow {
			t.Fatalf("close without verdict produced %+v", v)
		}
		if len(*closed) != 1 {
			t.Fatalf("onClose ran %d times", len(*closed))
		}
	}
}

func TestCancelKeepsFinalVerdict(t *testing.T) {
	tx, _ := newTx(&fakeInspector{})
	tx.Headers(ctx, Request{}, true)
	tx.Cancel()
	if v := tx.Close(); v.Decision != DecisionAllow {
		t.Fatalf("cancel overwrote a final verdict: %+v", v)
	}

	tx, _ = newTx(&fakeInspector{})
	tx.Headers(ctx, Request{}, false)
	tx.Cancel()
	if v := tx.Close(); v.Decision != DecisionCancelled || v.Inspection != CoverageIncomplete {
		t.Fatalf("cancel in WAIT_BODY = %+v", v)
	}
}

func TestCloseRunsOnceAndIsIdempotent(t *testing.T) {
	tx, closed := newTx(&fakeInspector{})
	tx.Headers(ctx, Request{}, true)
	first := tx.Close()
	second := tx.Close()
	if first != second || len(*closed) != 1 || tx.State() != StateClosed {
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

func TestDeclaredTrailerHeaderRejectedBeforeInspection(t *testing.T) {
	f := &fakeInspector{}
	tx, _ := newTx(f)
	step, _ := tx.Headers(ctx, Request{Headers: []Header{{Name: "Trailer", Value: []byte("x-sig")}}}, false)
	if !step.Respond || step.Verdict.HTTPStatus != 400 || step.Verdict.Reason != ReasonInvalidInput {
		t.Fatalf("step = %+v, want 400 invalid_input", step)
	}
	if f.bodyCalls != 0 {
		t.Fatal("inspector ran for a request declaring trailers")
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
		tx.Headers(ctx, Request{}, false)
		step, _ := tx.Body(ctx, make([]byte, c.size), true)
		if step.Verdict.Reason != c.want {
			t.Fatalf("size %d: verdict = %+v, want %s", c.size, step.Verdict, c.want)
		}
		if c.want == ReasonBodyTooLarge && (step.Verdict.HTTPStatus != 413 || f.bodyCalls != 0) {
			t.Fatalf("size %d: status=%d inspector calls=%d", c.size, step.Verdict.HTTPStatus, f.bodyCalls)
		}
	}
}
