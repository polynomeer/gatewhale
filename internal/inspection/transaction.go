package inspection

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"mime"
	"regexp"
	"strings"
	"time"

	"github.com/polynomeer/gatewhale/internal/inspection/formcheck"
	"github.com/polynomeer/gatewhale/internal/inspection/jsoncheck"
	"github.com/polynomeer/gatewhale/internal/inspection/multipartcheck"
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
	Route RouteIdentity
	// Protocol is the downstream protocol the proxy reports: HTTP/1.0,
	// HTTP/1.1, or HTTP/2. Rules such as CRS 920180 depend on it.
	Protocol string
	Headers  []Header
	// Exceptions are the policy exceptions active for this request: path
	// and method match and the exception had not expired when the request
	// started. The transaction fills it; the inspector applies them.
	Exceptions []RuleException
}

// RuleException stops one detection rule from inspecting one field on one
// exact path and method until it expires (docs/05 section 4). Policy
// validation guarantees the rule inspects the collection and the name is a
// plain field name.
type RuleException struct {
	Path       string
	Method     string
	RuleID     int
	Collection string
	Name       string
	ExpiresAt  time.Time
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

// RouteOverrideHeaders are request headers that common backends and
// frameworks treat as overriding the request path, host, scheme, port, or
// method (for example IIS and Symfony read X-Original-URL, Spring reads
// Forwarded, X-Forwarded-Prefix, and X-Forwarded-Host, many frameworks
// honor X-HTTP-Method-Override). Envoy is the edge in v0.1, so no trusted
// hop in front of it sets them; Envoy itself sets only X-Forwarded-For and
// X-Forwarded-Proto, which are not listed (ADR024, T28).
var RouteOverrideHeaders = []string{
	"x-original-url", "x-rewrite-url", "x-original-uri",
	"x-forwarded-prefix", "x-forwarded-path", "x-forwarded-uri",
	"forwarded", "x-forwarded-host", "x-forwarded-server", "x-original-host", "x-host",
	"x-forwarded-port", "x-forwarded-scheme", "x-forwarded-ssl",
	"x-http-method-override", "x-http-method", "x-method-override",
}

// Outcome is an inspector's finding for one phase.
type Outcome int

const (
	// OutcomePass means nothing in this phase prevents forwarding.
	OutcomePass Outcome = iota
	// OutcomeSignature is an attack signature. It blocks in block mode and
	// becomes would_block in detect-only mode.
	OutcomeSignature
	// OutcomeReject is malformed, unsupported, or over-limit input. It is
	// refused in every mode (INV07); Reason must be a rejection reason.
	OutcomeReject
)

// PhaseResult is an inspector's answer for one phase.
type PhaseResult struct {
	Outcome Outcome
	// Reason is required for OutcomeReject and ignored otherwise.
	Reason  ReasonCode
	Matches []RuleMatch
}

// Engine starts per-request inspections. It holds only immutable shared
// state; every request gets its own Inspector.
type Engine interface {
	NewRequest() Inspector
}

// Inspector runs the detection phases of one request. Returning an error
// means inspection could not be completed; the transaction then fails closed.
type Inspector interface {
	InspectHeaders(ctx context.Context, req *Request) (PhaseResult, error)
	InspectBody(ctx context.Context, req *Request, body []byte) (PhaseResult, error)
	// Close releases the per-request engine state. The transaction calls it
	// exactly once from its finalize path, on every outcome, before the
	// verdict is handed to onClose.
	Close() error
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

// DefaultMaxBodyBytes is the engine-side body pre-check, the largest policy
// body limit in ADR012 (docs/04 section 6). The proxy enforces the same hard
// limit; the engine checks again so a misconfigured proxy cannot widen the
// inspected input.
const DefaultMaxBodyBytes = 256 << 10

// Limits are per-request input bounds enforced before any inspector runs, in
// every mode (INV07).
type Limits struct {
	MaxBodyBytes int64 // 0 means DefaultMaxBodyBytes
	// JSON bounds JSON bodies (docs/04 section 4). Zero values refuse every
	// JSON body rather than leaving it unbounded.
	JSON jsoncheck.Limits
	// Form bounds URL-encoded bodies and query strings. Zero values refuse
	// any query or form body.
	Form formcheck.Limits
	// Multipart bounds multipart/form-data bodies. Zero values refuse any
	// multipart body.
	Multipart multipartcheck.Limits
}

// Settings are the per-request policy settings the transaction enforces.
// They are pinned when the transaction starts and never change during it.
type Settings struct {
	Mode   Mode
	Limits Limits
	// AllowedMethods and ContentTypes come from the policy. An empty list
	// allows nothing: settings that did not come from a validated policy
	// refuse requests instead of leaving them unrestricted.
	AllowedMethods []string
	ContentTypes   []string
	// Exceptions are all the policy's exceptions; each request applies the
	// ones active when it started (T21, T22).
	Exceptions []RuleException
	// EventFieldNames are the lowercase field names security events may
	// record verbatim; nil records every client-chosen name as *.
	EventFieldNames map[string]bool
}

// clock returns the request start time; tests replace it.
var clock = time.Now

// Transaction is the lifecycle of one request. It is owned by a single
// goroutine (the ext_proc stream) and is not safe for concurrent use.
type Transaction struct {
	engine   Engine
	insp     Inspector // nil until the headers phase starts
	closeErr error
	settings Settings
	onClose  func(Verdict)

	state      State
	started    time.Time // pins the active exception set (T22)
	req        Request
	verdict    Verdict
	final      bool
	bodyBytes  int64
	wouldBlock bool
	matches    []RuleMatch
	mediaType  string // declared media type of a request with a body
	boundary   string // multipart boundary parameter
}

// NewTransaction starts a transaction. onClose runs exactly once from Close
// with the final verdict; it is where resources are released and the event
// is emitted.
func NewTransaction(engine Engine, settings Settings, onClose func(Verdict)) *Transaction {
	if settings.Limits.MaxBodyBytes <= 0 {
		settings.Limits.MaxBodyBytes = DefaultMaxBodyBytes
	}
	return &Transaction{engine: engine, settings: settings, onClose: onClose, state: StateNew, started: clock()}
}

// activeExceptions selects the exceptions for this request: exact path
// (without the query) and method, unexpired at the request's start. The set
// is fixed for the whole request even if an exception expires meanwhile.
//
// Coraza keeps query, form, multipart, and flattened JSON values in one ARGS
// collection, so a removal for "json.content" would also exempt a query or
// form field literally named json.content. An exception for a JSON field
// therefore applies only to a JSON body request whose query has no field
// of that name; otherwise the request is fully inspected (ADR014). Other
// ARGS names cover both the query and a form body, as backends that merge
// them would read either.
func (t *Transaction) activeExceptions(method, rawPath string, queryNames map[string]bool) []RuleException {
	path, _, _ := strings.Cut(rawPath, "?")
	var out []RuleException
	for _, e := range t.settings.Exceptions {
		if e.Path != path || e.Method != method || !t.started.Before(e.ExpiresAt) {
			continue
		}
		name := strings.ToLower(e.Name)
		if strings.HasPrefix(name, "json.") && strings.HasPrefix(e.Collection, "ARGS") &&
			(t.mediaType != "application/json" || queryNames[name]) {
			continue
		}
		out = append(out, e)
	}
	return out
}

// State returns the current lifecycle state.
func (t *Transaction) State() State { return t.state }

// Final reports whether the final verdict has been decided.
func (t *Transaction) Final() bool { return t.final }

// CloseErr returns the error from releasing the per-request inspector, if
// any. It is set once Close has run.
func (t *Transaction) CloseErr() error { return t.closeErr }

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

	if m := t.settings.Mode; m != ModeDetectOnly && m != ModeBlock {
		// No valid policy mode means no policy to judge with.
		return t.finish(StateError, errorVerdict(ReasonPolicyUnavailable, "", CoverageIncomplete, 0)), nil
	}

	// Request trailers are unsupported whether or not they arrive as a
	// separate message; a declared Trailer header is rejected up front so
	// no inspector or mode can let trailer content reach the origin.
	if _, declared := t.req.Get("trailer"); declared {
		return t.reject(ReasonInvalidInput, CoverageIncomplete), nil
	}

	// T28 (ADR024): headers that some backends read as the real path, host,
	// or method would let the origin act on another route or method than
	// the one this policy was selected and checked for. They are refused in
	// every mode rather than forwarded or silently removed.
	for _, name := range RouteOverrideHeaders {
		if _, present := t.req.Get(name); present {
			return t.reject(ReasonInvalidInput, CoverageIncomplete), nil
		}
	}
	// Path parameters (";") survive Envoy's dot-segment normalization, so
	// "/detect/..;/admin" routes under /detect while servlet containers
	// read ".." and serve "/admin" (ADR024, T28).
	if p, _ := t.req.Get(":path"); hasPathParameter(p) {
		return t.reject(ReasonInvalidInput, CoverageIncomplete), nil
	}

	// Method and media type are policy checks, enforced in every mode
	// (INV07, FR04) before any inspector runs.
	method, _ := t.req.Get(":method")
	if !contains(t.settings.AllowedMethods, string(method)) {
		return t.reject(ReasonMethodNotAllowed, CoverageIncomplete), nil
	}
	// Only identity content coding is supported; compressed or otherwise
	// encoded requests are refused rather than inspected undecoded (T11).
	if !identityEncoding(t.req) {
		return t.reject(ReasonUnsupportedMedia, CoverageIncomplete), nil
	}
	if !endOfStream {
		if reason := t.mediaTypeCheck(); reason != "" {
			return t.reject(reason, CoverageIncomplete), nil
		}
	}
	// The query uses the form grammar; ambiguous or over-limit queries are
	// refused in every mode (INV07).
	path, _ := t.req.Get(":path")
	if strings.ContainsRune(string(path), '#') {
		// Coraza cuts the URI at '#' but a backend may not; the query this
		// check sees and the one the engine inspects must be the same.
		return t.reject(ReasonInvalidInput, CoverageIncomplete), nil
	}
	queryNames := map[string]bool{}
	if _, query, ok := strings.Cut(string(path), "?"); ok {
		fields, err := formcheck.Parse([]byte(query), t.settings.Limits.Form)
		if err != nil {
			return t.reject(ReasonInvalidInput, CoverageIncomplete), nil
		}
		for _, f := range fields {
			queryNames[strings.ToLower(f.Name)] = true
		}
	}

	t.req.Exceptions = t.activeExceptions(string(method), string(path), queryNames)
	t.insp = t.engine.NewRequest()
	res, err := t.insp.InspectHeaders(ctx, &t.req)
	if ctx.Err() != nil {
		// The proxy stopped waiting (message timeout or reset) while the
		// inspector ran; whatever it found is never an allow (INV02).
		return t.finish(StateError, errorVerdict(ReasonTimeout, t.mode(), CoverageIncomplete, t.bodyBytes)), nil
	}
	if err != nil {
		return t.finish(StateError, errorVerdict(ReasonEngineError, t.mode(), CoverageIncomplete, 0)), nil
	}
	// An early header block or rejection is incomplete by definition.
	if step, done := t.apply(res, CoverageIncomplete); done {
		return step, nil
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
	if t.bodyBytes > t.settings.Limits.MaxBodyBytes {
		return t.reject(ReasonBodyTooLarge, CoverageIncomplete), nil
	}
	if !endOfStream {
		return t.reject(ReasonInvalidInput, CoverageIncomplete), nil
	}
	// Strict format checks run before any inspector, in every mode (INV07).
	// An empty JSON body is not a JSON value and is refused too.
	switch t.mediaType {
	case "application/json":
		if err := jsoncheck.Validate(body, t.settings.Limits.JSON); err != nil {
			return t.reject(ReasonInvalidInput, CoverageIncomplete), nil
		}
	case "application/x-www-form-urlencoded":
		if _, err := formcheck.Parse(body, t.settings.Limits.Form); err != nil {
			return t.reject(ReasonInvalidInput, CoverageIncomplete), nil
		}
	case "multipart/form-data":
		if _, err := multipartcheck.Parse(body, t.boundary, t.settings.Limits.Multipart); err != nil {
			return t.reject(ReasonInvalidInput, CoverageIncomplete), nil
		}
	}
	return t.inspectBody(ctx, body), nil
}

// Trailers handles a request trailers message. Request trailers are not
// supported in v0.1 whether or not they were declared.
func (t *Transaction) Trailers() (Step, error) {
	if t.state != StateWaitBody {
		return t.protocolError("request trailers in state %s", t.state)
	}
	return t.reject(ReasonInvalidInput, CoverageIncomplete), nil
}

// Cancel records that the client or proxy went away before a verdict.
// It does nothing once the verdict is final.
func (t *Transaction) Cancel() {
	if t.final {
		return
	}
	t.finish(StateCancelled, cancelledVerdict(t.mode(), t.coverage(), t.bodyBytes))
}

// Undelivered records that the final answer could not be sent to the proxy.
// The proxy then never forwarded on it, so a final allow is replaced by a
// timeout error before Close records it. It does nothing after Close.
func (t *Transaction) Undelivered() {
	if t.state == StateClosed || !t.final || !t.verdict.Forwarded() {
		return
	}
	t.state = StateError
	t.verdict = errorVerdict(ReasonTimeout, t.mode(), CoverageIncomplete, t.bodyBytes)
}

// Fail records an error before a verdict, for example a stream that ended
// without a final decision. It does nothing once the verdict is final.
func (t *Transaction) Fail(reason ReasonCode) {
	if t.final {
		return
	}
	t.finish(StateError, errorVerdict(reason, t.mode(), t.coverage(), t.bodyBytes))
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
	if t.insp != nil {
		// Release engine state before anything that could fail, such as
		// event emission, so it is never skipped (docs/04 section 3).
		t.closeErr = t.insp.Close()
	}
	if t.onClose != nil {
		t.onClose(t.verdict)
	}
	return t.verdict
}

func (t *Transaction) inspectBody(ctx context.Context, body []byte) Step {
	t.state = StateInspectBody
	res, err := t.insp.InspectBody(ctx, &t.req, body)
	if ctx.Err() != nil {
		return t.finish(StateError, errorVerdict(ReasonTimeout, t.mode(), CoverageIncomplete, t.bodyBytes))
	}
	if err != nil {
		return t.finish(StateError, errorVerdict(ReasonEngineError, t.mode(), CoverageIncomplete, t.bodyBytes))
	}
	if step, done := t.apply(res, CoverageComplete); done {
		return step
	}
	return t.finish(StateAllow, allowVerdict(t.settings.Mode, t.wouldBlock, t.bodyBytes, t.matches))
}

// apply folds one phase result into the transaction. It finishes the request
// for a rejection in any mode, and for a signature in block mode; in
// detect-only a signature only sets would_block (INV07).
func (t *Transaction) apply(res PhaseResult, coverage Coverage) (Step, bool) {
	t.matches = BoundMatches(append(t.matches, res.Matches...))
	switch res.Outcome {
	case OutcomePass:
		return Step{}, false
	case OutcomeSignature:
		t.wouldBlock = true
		if t.settings.Mode == ModeDetectOnly {
			return Step{}, false
		}
		return t.finish(StateBlock, signatureBlockVerdict(coverage, t.bodyBytes, t.matches)), true
	case OutcomeReject:
		if _, ok := rejectStatus[res.Reason]; !ok {
			// An inspector that rejects without a rejection reason is
			// broken; refuse rather than guess a status.
			return t.finish(StateError, errorVerdict(ReasonEngineError, t.mode(), CoverageIncomplete, t.bodyBytes)), true
		}
		return t.reject(res.Reason, CoverageIncomplete), true
	default:
		return t.finish(StateError, errorVerdict(ReasonEngineError, t.mode(), CoverageIncomplete, t.bodyBytes)), true
	}
}

// reject refuses the request in every mode. Signature matches seen so far are
// kept for the event.
func (t *Transaction) reject(reason ReasonCode, coverage Coverage) Step {
	return t.finish(StateBlock, rejectVerdict(reason, t.mode(), coverage, t.bodyBytes, t.matches))
}

// finish records the final verdict. A verdict that violates the contract is
// replaced by an engine error so nothing invalid is ever forwarded or logged.
func (t *Transaction) finish(s State, v Verdict) Step {
	if err := v.Validate(); err != nil {
		s = StateError
		v = errorVerdict(ReasonEngineError, t.mode(), CoverageIncomplete, t.bodyBytes)
	}
	t.state = s
	t.verdict = v
	t.final = true
	return Step{Respond: !v.Forwarded(), Final: true, Verdict: v}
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

// mode returns the pinned policy mode, or no mode when the settings carry an
// invalid one, so failure verdicts stay valid and keep their reason.
func (t *Transaction) mode() Mode {
	if m := t.settings.Mode; m == ModeDetectOnly || m == ModeBlock {
		return m
	}
	return ""
}

// mediaTypeCheck judges the Content-Type of a request with a body. More
// than one header is ambiguous (invalid_input); a missing, malformed, or
// disallowed media type is unsupported_media. JSON and form allow only a
// charset=utf-8 parameter; multipart allows only one unquoted boundary.
func (t *Transaction) mediaTypeCheck() ReasonCode {
	var values [][]byte
	for _, h := range t.req.Headers {
		if strings.EqualFold(h.Name, "content-type") {
			values = append(values, h.Value)
		}
	}
	if len(values) > 1 {
		return ReasonInvalidInput
	}
	if len(values) == 0 {
		return ReasonUnsupportedMedia
	}
	mediaType, _, err := mime.ParseMediaType(string(values[0]))
	if err != nil || !contains(t.settings.ContentTypes, mediaType) {
		return ReasonUnsupportedMedia
	}
	if mediaType != "multipart/form-data" && !strictTextContentType.MatchString(string(values[0])) {
		// JSON and form bodies are UTF-8. The raw value is checked because
		// Go's parameter parsing lets RFC 2231 forms (charset*=) override a
		// plain charset= that most backends read instead (docs/05 section 2).
		return ReasonUnsupportedMedia
	}
	if mediaType == "multipart/form-data" {
		// Take the boundary from the raw value with a strict shape, not from
		// Go's parameter parsing, which other backends do not share.
		b, err := multipartcheck.BoundaryFromContentType(string(values[0]))
		if err != nil {
			return ReasonInvalidInput
		}
		t.boundary = b
	}
	t.mediaType = mediaType
	return ""
}

func contains(list []string, v string) bool {
	for _, x := range list {
		if x == v {
			return true
		}
	}
	return false
}

// strictTextContentType is the only JSON or form Content-Type shape
// accepted: the media type and at most one charset=utf-8 parameter.
var strictTextContentType = regexp.MustCompile(`^(?i:application/json|application/x-www-form-urlencoded)[ \t]*(?:;[ \t]*(?i:charset)=(?i:utf-8|"utf-8")[ \t]*)?$`)

// identityEncoding reports whether the request declares no content coding
// other than identity, in at most one Content-Encoding header.
func identityEncoding(r Request) bool {
	n := 0
	for _, h := range r.Headers {
		if !strings.EqualFold(h.Name, "content-encoding") {
			continue
		}
		n++
		if n > 1 || !strings.EqualFold(strings.TrimSpace(string(h.Value)), "identity") {
			return false
		}
	}
	return true
}

// hasPathParameter reports a ";" or its percent encoding in the path part
// of a request target.
func hasPathParameter(target []byte) bool {
	path := target
	if i := bytes.IndexByte(target, '?'); i >= 0 {
		path = target[:i]
	}
	return bytes.IndexByte(path, ';') >= 0 || bytes.Contains(bytes.ToLower(path), []byte("%3b"))
}
