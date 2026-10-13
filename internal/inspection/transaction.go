package inspection

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
)

// ErrProtocol marks a message that is invalid for the current request state:
// duplicate headers or body, body before headers, or input after the final
// verdict. The adapter must end the stream without forwarding.
var ErrProtocol = errors.New("ext_proc protocol violation")

// Header is one request header as delivered by the proxy, including pseudo
// headers such as :method and :path.
type Header struct {
	Name  string
	Value []byte
}

// RouteIdentity is the trusted route selection made by the proxy: the site and
// route the request matched and the proxy configuration generation. It comes
// from proxy route configuration, never from client headers (INV03).
type RouteIdentity struct {
	SiteID          string
	RouteID         string
	ProxyGeneration uint64
}

// Request is the inspection input assembled from proxy messages.
type Request struct {
	Route   RouteIdentity
	Headers []Header
}

// Get returns the first value of the named header, ignoring case.
func (r *Request) Get(name string) ([]byte, bool) {
	for _, h := range r.Headers {
		if strings.EqualFold(h.Name, name) {
			return h.Value, true
		}
	}
	return nil, false
}

// PhaseResult is an inspector's answer for one phase.
type PhaseResult struct {
	Block  bool
	Reason ReasonCode
}

// Inspector runs the detection phases. Returning an error means inspection
// could not be completed; the transaction then fails closed.
type Inspector interface {
	InspectHeaders(ctx context.Context, req *Request) (PhaseResult, error)
	InspectBody(ctx context.Context, req *Request, body []byte) (PhaseResult, error)
}

// State is the request lifecycle state (docs/04 section 2).
type State int

const (
	StateNew State = iota
	StateHeaders
	StateWaitBody
	StateInspectBody
	StateAllow
	StateBlock
	StateError
	StateCancelled
	StateClosed
)

var stateNames = [...]string{"NEW", "HEADERS", "WAIT_BODY", "INSPECT_BODY", "ALLOW", "BLOCK", "ERROR", "CANCELLED", "CLOSED"}

func (s State) String() string {
	if int(s) < len(stateNames) {
		return stateNames[s]
	}
	return fmt.Sprintf("State(%d)", int(s))
}

// Step tells the adapter how to answer the current proxy message.
type Step struct {
	// Respond is true when the request must be answered locally with
	// Verdict.HTTPStatus instead of continuing.
	Respond bool
	// Final is true when Verdict is the final decision for the request.
	Final   bool
	Verdict Verdict
}

// DefaultMaxBodyBytes is the engine-side body pre-check from docs/04 section 6.
// The proxy enforces the same hard limit; the engine checks again so a
// misconfigured proxy cannot widen the inspected input.
const DefaultMaxBodyBytes = 1 << 20

// Limits are per-request input bounds enforced before any inspector runs, in
// every mode (INV07).
type Limits struct {
	MaxBodyBytes int64 // 0 means DefaultMaxBodyBytes
}

// Transaction is the lifecycle of one request. It is owned by a single
// goroutine (the ext_proc stream) and is not safe for concurrent use.
type Transaction struct {
	insp    Inspector
	limits  Limits
	onClose func(Verdict)

	state     State
	req       Request
	verdict   Verdict
	final     bool
	bodyBytes int64
}

// NewTransaction starts a transaction. onClose runs exactly once from Close
// with the final verdict; it is where resources are released and the event
// is emitted.
func NewTransaction(insp Inspector, limits Limits, onClose func(Verdict)) *Transaction {
	if limits.MaxBodyBytes <= 0 {
		limits.MaxBodyBytes = DefaultMaxBodyBytes
	}
	return &Transaction{insp: insp, limits: limits, onClose: onClose, state: StateNew}
}

// State returns the current lifecycle state.
func (t *Transaction) State() State { return t.state }

// Final reports whether the final verdict has been decided.
func (t *Transaction) Final() bool { return t.final }

// Verdict returns the current verdict; it is meaningful once Final is true.
func (t *Transaction) Verdict() Verdict { return t.verdict }

// Headers handles the request headers message. When endOfStream is true the
// request has no body and the body phase runs immediately with an empty body,
// so the header answer carries the final verdict.
func (t *Transaction) Headers(ctx context.Context, req Request, endOfStream bool) (Step, error) {
	if t.state != StateNew {
		return t.protocolError("request headers in state %s", t.state)
	}
	t.state = StateHeaders
	t.req = req

	// Request trailers are unsupported whether or not they arrive as a
	// separate message; a declared Trailer header is rejected up front so
	// no inspector or mode can let trailer content reach the origin.
	if _, declared := t.req.Get("trailer"); declared {
		return t.finish(StateBlock, blockVerdict(ReasonInvalidInput, http.StatusBadRequest, CoverageIncomplete, 0)), nil
	}

	res, err := t.insp.InspectHeaders(ctx, &t.req)
	if err != nil {
		return t.finish(StateError, errorVerdict(ReasonEngineError, CoverageIncomplete, 0)), nil
	}
	if res.Block {
		// An early header block is block+incomplete by definition.
		return t.finish(StateBlock, blockVerdict(res.Reason, http.StatusForbidden, CoverageIncomplete, 0)), nil
	}
	if endOfStream {
		return t.inspectBody(ctx, nil), nil
	}
	t.state = StateWaitBody
	return Step{}, nil
}

// Body handles the buffered request body message. A body that does not end
// the stream means trailers follow; trailers are unsupported and partial
// bodies are never inspected as complete, so the request is rejected.
func (t *Transaction) Body(ctx context.Context, body []byte, endOfStream bool) (Step, error) {
	if t.state != StateWaitBody {
		return t.protocolError("request body in state %s", t.state)
	}
	t.bodyBytes = int64(len(body))
	if t.bodyBytes > t.limits.MaxBodyBytes {
		return t.finish(StateBlock, blockVerdict(ReasonBodyTooLarge, http.StatusRequestEntityTooLarge, CoverageIncomplete, t.bodyBytes)), nil
	}
	if !endOfStream {
		return t.finish(StateBlock, blockVerdict(ReasonInvalidInput, http.StatusBadRequest, CoverageIncomplete, t.bodyBytes)), nil
	}
	return t.inspectBody(ctx, body), nil
}

// Trailers handles a request trailers message. Request trailers are not
// supported in v0.1 whether or not they were declared.
func (t *Transaction) Trailers() (Step, error) {
	if t.state != StateWaitBody {
		return t.protocolError("request trailers in state %s", t.state)
	}
	return t.finish(StateBlock, blockVerdict(ReasonInvalidInput, http.StatusBadRequest, CoverageIncomplete, t.bodyBytes)), nil
}

// Cancel records that the client or proxy went away before a verdict.
// It does nothing once the verdict is final.
func (t *Transaction) Cancel() {
	if t.final {
		return
	}
	t.finish(StateCancelled, cancelledVerdict(t.coverage(), t.bodyBytes))
}

// Fail records an error before a verdict, for example a stream that ended
// without a final decision. It does nothing once the verdict is final.
func (t *Transaction) Fail(reason ReasonCode) {
	if t.final {
		return
	}
	t.finish(StateError, errorVerdict(reason, t.coverage(), t.bodyBytes))
}

// Close is the single finalize path. It decides a fail-closed verdict if
// none exists, moves to CLOSED, and runs onClose exactly once. Later calls
// return the same verdict without side effects.
func (t *Transaction) Close() Verdict {
	if t.state == StateClosed {
		return t.verdict
	}
	if !t.final {
		t.Fail(ReasonEngineError)
	}
	t.state = StateClosed
	if t.onClose != nil {
		t.onClose(t.verdict)
	}
	return t.verdict
}

func (t *Transaction) inspectBody(ctx context.Context, body []byte) Step {
	t.state = StateInspectBody
	res, err := t.insp.InspectBody(ctx, &t.req, body)
	if err != nil {
		return t.finish(StateError, errorVerdict(ReasonEngineError, CoverageIncomplete, t.bodyBytes))
	}
	if res.Block {
		return t.finish(StateBlock, blockVerdict(res.Reason, http.StatusForbidden, CoverageComplete, t.bodyBytes))
	}
	t.state = StateAllow
	t.verdict = allowVerdict(t.bodyBytes)
	t.final = true
	return Step{Final: true, Verdict: t.verdict}
}

func (t *Transaction) finish(s State, v Verdict) Step {
	t.state = s
	t.verdict = v
	t.final = true
	return Step{Respond: true, Final: true, Verdict: v}
}

func (t *Transaction) protocolError(format string, args ...any) (Step, error) {
	t.Fail(ReasonProtocolError)
	return Step{}, fmt.Errorf("%w: "+format, append([]any{ErrProtocol}, args...)...)
}

func (t *Transaction) coverage() Coverage {
	if t.state == StateNew {
		return CoverageNotStarted
	}
	return CoverageIncomplete
}
