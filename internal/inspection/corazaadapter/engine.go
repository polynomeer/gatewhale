package corazaadapter

import (
	"context"
	"errors"
	"fmt"
	"mime"
	"net/http"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/corazawaf/coraza/v3"
	"github.com/corazawaf/coraza/v3/experimental/plugins/plugintypes"
	"github.com/corazawaf/coraza/v3/types"
	ruleVars "github.com/corazawaf/coraza/v3/types/variables"

	"github.com/polynomeer/gatewhale/internal/inspection"
	"github.com/polynomeer/gatewhale/third_party/coreruleset"
)

// Config holds the engine-wide settings compiled into the immutable WAF.
type Config struct {
	// MaxBodyBytes is the request body limit. It must match the transaction
	// limit; a larger body is rejected, never partially processed.
	MaxBodyBytes int
	// ParanoiaLevel is the CRS blocking paranoia level (1 or 2 in v0.1).
	ParanoiaLevel int
	// InboundThreshold is the CRS inbound anomaly score threshold (5 in v0.1).
	InboundThreshold int
	// Trace, development only, receives at the end of every request the IDs
	// of all rules that matched and the value of the MarkerHeader request
	// header, for the CRS regression runner (go-ftw, S5-04a). It never
	// receives matched values or other request data (INV08).
	Trace        func(marker string, ruleIDs []int)
	MarkerHeader string
	// WithoutCRS, experiment only, compiles Coraza without the rule set to
	// measure parsing and transaction cost alone (docs/11 configuration C).
	// Nothing is detected; the engine binary refuses it outside the
	// development profile.
	WithoutCRS bool
}

// Engine is an immutable Coraza WAF with the embedded CRS. It is safe for
// concurrent use; each request gets its own transaction.
type Engine struct {
	waf          coraza.WAF
	threshold    int
	trace        func(marker string, ruleIDs []int)
	markerHeader string
	withoutCRS   bool
}

// GateWhale-generated rule IDs use 10000-19999, outside the CRS ranges.
//
// Body processors are selected explicitly from the Content-Type type name:
// CRS does not select JSON under Coraza (ADR002), and unsupported types never
// reach Coraza with a body (see bodyProcessor). The adapter guarantees a
// single Content-Type header, so exactly one of these rules can match.
// Multipart bodies are validated strictly by the domain before they reach
// Coraza (multipartcheck); the adapter also refuses any MULTIPART_* error
// Coraza reports.
const generatedRules = `
SecRule REQUEST_HEADERS:Content-Type "@rx (?i)^\s*application/json\s*(?:;|$)" "id:10001,phase:1,pass,nolog,ctl:requestBodyProcessor=JSON"
SecRule REQUEST_HEADERS:Content-Type "@rx (?i)^\s*application/x-www-form-urlencoded\s*(?:;|$)" "id:10002,phase:1,pass,nolog,ctl:requestBodyProcessor=URLENCODED"
SecRule REQUEST_HEADERS:Content-Type "@rx (?i)^\s*multipart/form-data\s*;" "id:10003,phase:1,pass,nolog,ctl:requestBodyProcessor=MULTIPART"
`

// maxArguments bounds each argument collection (query, form, JSON keys) as
// in docs/04 section 4. Coraza silently drops arguments past the limit and
// only sets ARGUMENTS_LIMIT_REACHED, so the adapter rejects such requests.
const maxArguments = 1000

// NewEngine compiles the WAF. Body access is on with a hard limit whose
// action is Reject: partial processing is never configured (docs/04 section
// 3). Response inspection, the audit log, and the debug log are off; they
// would write raw request data (INV08).
func NewEngine(cfg Config) (*Engine, error) {
	if builtWithFSAccess {
		return nil, errors.New("corazaadapter: build with -tags no_fs_access (see Makefile GO_TAGS) so request bodies never reach disk")
	}
	if cfg.MaxBodyBytes <= 0 {
		return nil, errors.New("corazaadapter: MaxBodyBytes must be positive")
	}
	if cfg.ParanoiaLevel < 1 || cfg.ParanoiaLevel > 2 || cfg.InboundThreshold != 5 {
		return nil, fmt.Errorf("corazaadapter: unsupported CRS settings PL%d threshold %d", cfg.ParanoiaLevel, cfg.InboundThreshold)
	}
	// The CRS setup rule IDs 900000 and 900110 are the documented places for
	// these values; the example setup file leaves both commented out.
	crsSetup := fmt.Sprintf(`SecAction "id:900000,phase:1,pass,t:none,nolog,setvar:tx.blocking_paranoia_level=%d"
SecAction "id:900110,phase:1,pass,t:none,nolog,setvar:tx.inbound_anomaly_score_threshold=%d"`, cfg.ParanoiaLevel, cfg.InboundThreshold)
	directives := strings.Join([]string{
		"SecRuleEngine On",
		"SecRequestBodyAccess On",
		// Coraza rejects a body whose length reaches the limit, while the
		// policy limit is inclusive and enforced by the domain before Coraza
		// runs. One more byte keeps a body of exactly the limit inspectable
		// and still rejects anything larger (TestCorazaBodyLimitIsExclusive).
		"SecRequestBodyLimit " + strconv.Itoa(cfg.MaxBodyBytes+1),
		"SecRequestBodyInMemoryLimit " + strconv.Itoa(cfg.MaxBodyBytes+1),
		"SecRequestBodyLimitAction Reject",
		"SecArgumentsLimit " + strconv.Itoa(maxArguments),
		"SecResponseBodyAccess Off",
		"SecAuditEngine Off",
		// No debug log either: its rule traces include matched values. No
		// error callback is registered for the same reason (INV08).
		"SecDebugLogLevel 0",
		generatedRules,
	}, "\n")
	if !cfg.WithoutCRS {
		directives += "\n" + strings.Join([]string{crsSetup, "Include crs-setup.conf.example", "Include rules/*.conf"}, "\n")
	}
	waf, err := coraza.NewWAF(coraza.NewWAFConfig().WithRootFS(coreruleset.FS).WithDirectives(directives))
	if err != nil {
		return nil, fmt.Errorf("corazaadapter: compile WAF: %w", err)
	}
	return &Engine{waf: waf, threshold: cfg.InboundThreshold, trace: cfg.Trace, markerHeader: cfg.MarkerHeader, withoutCRS: cfg.WithoutCRS}, nil
}

// NewRequest starts a per-request inspector. The Coraza transaction is
// created in the headers phase and released by Close.
func (e *Engine) NewRequest() inspection.Inspector {
	return &request{engine: e}
}

type request struct {
	engine    *Engine
	tx        types.Transaction
	processor string // expected REQBODY_PROCESSOR for a body, "" when none
	closed    bool
	marker    string // development trace only
}

var errNoTransaction = errors.New("corazaadapter: body phase without a headers phase")

// targetRemover is the per-transaction method Coraza's own
// ctl:ruleRemoveTargetById uses. Exceptions are applied through it in Go,
// so no exception value is ever written into SecLang (docs/05 section 3).
// TestTargetRemovalAPI pins its presence and behavior in the pinned Coraza.
type targetRemover interface {
	RemoveRuleTargetByID(id int, variable ruleVars.RuleVariable, key string, keyRx *regexp.Regexp)
}

// exceptionCollections maps the collections an exception may name.
var exceptionCollections = map[string]ruleVars.RuleVariable{
	"ARGS":            ruleVars.Args,
	"ARGS_GET":        ruleVars.ArgsGet,
	"ARGS_POST":       ruleVars.ArgsPost,
	"REQUEST_HEADERS": ruleVars.RequestHeaders,
	"REQUEST_COOKIES": ruleVars.RequestCookies,
}

// applyExceptions removes each exception's field from its rule for this
// transaction, before any rule runs. An exception that cannot be applied
// fails the request rather than inspecting with a different policy (INV02).
func applyExceptions(tx types.Transaction, es []inspection.RuleException) error {
	if len(es) == 0 {
		return nil
	}
	rm, ok := tx.(targetRemover)
	if !ok {
		return errors.New("corazaadapter: engine cannot apply exceptions")
	}
	for _, e := range es {
		v, ok := exceptionCollections[e.Collection]
		// An empty key would remove the whole collection from the rule.
		if !ok || e.Name == "" || e.RuleID <= 0 {
			return errors.New("corazaadapter: invalid exception")
		}
		rm.RemoveRuleTargetByID(e.RuleID, v, strings.ToLower(e.Name), nil)
	}
	return nil
}

// InspectHeaders runs phase 1. CRS in anomaly scoring mode normally only
// scores here; the blocking evaluation runs in phase 2.
func (r *request) InspectHeaders(_ context.Context, req *inspection.Request) (inspection.PhaseResult, error) {
	if r.tx != nil || r.closed {
		return inspection.PhaseResult{}, errors.New("corazaadapter: headers phase repeated")
	}
	if r.engine.trace != nil && r.engine.markerHeader != "" {
		if v, ok := req.Get(r.engine.markerHeader); ok {
			r.marker = string(v)
		}
	}
	method, okM := req.Get(":method")
	path, okP := req.Get(":path")
	authority, okA := req.Get(":authority")
	if !okM || !okP || !okA {
		return inspection.PhaseResult{}, errors.New("corazaadapter: missing pseudo headers")
	}

	// Coraza reads only the first Content-Type and an origin may read
	// another; with more than one the parsed body is ambiguous (INV02).
	var contentType string
	contentTypes := 0
	for _, h := range req.Headers {
		if strings.EqualFold(h.Name, "content-type") {
			contentTypes++
			contentType = string(h.Value)
		}
	}
	if contentTypes > 1 {
		return reject(inspection.ReasonInvalidInput, nil), nil
	}

	switch req.Protocol {
	case "HTTP/1.0", "HTTP/1.1", "HTTP/2":
	default:
		return inspection.PhaseResult{}, errors.New("corazaadapter: unknown downstream protocol")
	}

	tx := r.engine.waf.NewTransaction()
	r.tx = tx
	// The client address is not forwarded by the proxy yet; CRS rules that
	// use REMOTE_ADDR see a fixed placeholder.
	tx.ProcessConnection("0.0.0.0", 0, "0.0.0.0", 0)
	// The downstream protocol comes from the proxy (request.protocol); CRS
	// rules such as 920180 treat HTTP/2 differently.
	tx.ProcessURI(string(path), string(method), req.Protocol)
	tx.AddRequestHeader("Host", string(authority))
	for _, h := range req.Headers {
		if strings.HasPrefix(h.Name, ":") {
			continue
		}
		tx.AddRequestHeader(h.Name, string(h.Value))
	}
	r.processor = bodyProcessor(contentType)
	if err := applyExceptions(tx, req.Exceptions); err != nil {
		return inspection.PhaseResult{}, err
	}

	it := tx.ProcessRequestHeaders()
	vars, err := variables(tx)
	if err != nil {
		return inspection.PhaseResult{}, err
	}
	// Input limits decide before signatures, in every mode (INV07).
	if limited(vars) {
		return reject(inspection.ReasonInvalidInput, matches(tx)), nil
	}
	if it == nil {
		// CRS adds score in phase 1 but evaluates blocking in phase 2, so a
		// score at the threshold without an interruption is expected here.
		return inspection.PhaseResult{Outcome: inspection.OutcomePass}, nil
	}
	return r.verdictFromScore(it, vars, nil)
}

// InspectBody runs phase 2 on the complete body. It never reports a pass
// unless Coraza accepted every byte, the expected body processor ran, and
// the processor reported no parse error (INV02).
func (r *request) InspectBody(_ context.Context, _ *inspection.Request, body []byte) (inspection.PhaseResult, error) {
	tx := r.tx
	if tx == nil || r.closed {
		return inspection.PhaseResult{}, errNoTransaction
	}
	if tx.IsInterrupted() {
		// Coraza skips every rule after an interruption, so the body would
		// not be inspected. Phase-1 blocking is off with the CRS settings in
		// use; if it ever fires, refuse instead of reporting a complete
		// inspection (INV02).
		return inspection.PhaseResult{}, errors.New("corazaadapter: body phase after a header interruption")
	}
	if len(body) > 0 {
		if r.processor == "" {
			return inspection.PhaseResult{Outcome: inspection.OutcomeReject, Reason: inspection.ReasonUnsupportedMedia}, nil
		}
		it, n, err := tx.WriteRequestBody(body)
		if err != nil {
			return inspection.PhaseResult{}, fmt.Errorf("corazaadapter: write body: %w", err)
		}
		if it != nil {
			if it.Status == http.StatusRequestEntityTooLarge {
				return inspection.PhaseResult{Outcome: inspection.OutcomeReject, Reason: inspection.ReasonBodyTooLarge}, nil
			}
			return r.verdictFromScore(it, nil, nil)
		}
		if n != len(body) {
			return inspection.PhaseResult{}, fmt.Errorf("corazaadapter: engine accepted %d of %d body bytes", n, len(body))
		}
	}

	it, err := tx.ProcessRequestBody()
	if err != nil {
		return inspection.PhaseResult{}, fmt.Errorf("corazaadapter: process body: %w", err)
	}
	vars, err := variables(tx)
	if err != nil {
		return inspection.PhaseResult{}, err
	}
	if limited(vars) {
		return reject(inspection.ReasonInvalidInput, matches(tx)), nil
	}
	if len(body) > 0 {
		if got := vars.RequestBodyProcessor().Get(); got != r.processor {
			return inspection.PhaseResult{}, fmt.Errorf("corazaadapter: body processor %q, want %q", got, r.processor)
		}
		// Coraza neither interrupts nor errors on a parse failure (ADR002);
		// the parser state decides.
		if vars.RequestBodyError().Get() != "0" || multipartError(vars) {
			return reject(inspection.ReasonInvalidInput, matches(tx)), nil
		}
	}
	return r.verdictFromScore(it, vars, matches(tx))
}

// Close finalizes the Coraza transaction once: ProcessLogging, then Close.
func (r *request) Close() error {
	if r.closed {
		return nil
	}
	r.closed = true
	if r.tx == nil {
		return nil
	}
	r.tx.ProcessLogging()
	if r.engine.trace != nil {
		seen := map[int]bool{}
		var ids []int
		for _, mr := range r.tx.MatchedRules() {
			if id := mr.Rule().ID(); !seen[id] {
				seen[id] = true
				ids = append(ids, id)
			}
		}
		sort.Ints(ids)
		r.engine.trace(r.marker, ids)
	}
	err := r.tx.Close()
	r.tx = nil
	return err
}

// CRS blocking evaluation rules: 949110 checks the inbound anomaly score in
// phase 2, 949111 is the optional phase-1 early blocking variant.
var blockingEvaluationRules = map[int]bool{949110: true, 949111: true}

// verdictFromScore classifies the end of a phase from the CRS inbound anomaly
// score, not from how many rules matched (docs/05 section 3). At the end of
// phase 2 the score and the interruption must agree: a signature
// requires both the blocking evaluation interruption and a score at the
// threshold; any disagreement between the two, or an interruption from
// another rule, is an engine error, never a pass. Coraza runs in On mode for
// both policy modes so parsing and limits are identical; the domain decides
// whether a signature blocks or only sets would_block (ADR002).
func (r *request) verdictFromScore(it *types.Interruption, vars plugintypes.TransactionVariables, passMatches []inspection.RuleMatch) (inspection.PhaseResult, error) {
	if r.engine.withoutCRS {
		// No rule set, so no score: only an unexpected interruption can
		// stop the request, and it is an engine error, never a pass.
		if it != nil {
			return inspection.PhaseResult{}, fmt.Errorf("corazaadapter: interruption by rule %d without CRS", it.RuleID)
		}
		return inspection.PhaseResult{Outcome: inspection.OutcomePass, Matches: passMatches}, nil
	}
	if vars == nil {
		v, err := variables(r.tx)
		if err != nil {
			return inspection.PhaseResult{}, err
		}
		vars = v
	}
	score, err := inboundScore(vars)
	if err != nil {
		return inspection.PhaseResult{}, err
	}
	reached := score >= r.engine.threshold
	switch {
	case it == nil && !reached:
		return inspection.PhaseResult{Outcome: inspection.OutcomePass, Matches: passMatches}, nil
	case it != nil && reached && blockingEvaluationRules[it.RuleID]:
		return inspection.PhaseResult{Outcome: inspection.OutcomeSignature, Matches: matches(r.tx)}, nil
	case it != nil && !blockingEvaluationRules[it.RuleID]:
		return inspection.PhaseResult{}, fmt.Errorf("corazaadapter: unsupported interruption by rule %d", it.RuleID)
	default:
		return inspection.PhaseResult{}, fmt.Errorf("corazaadapter: interruption=%v but inbound score %d vs threshold %d", it != nil, score, r.engine.threshold)
	}
}

// inboundScore reads TX:blocking_inbound_anomaly_score. CRS initializes it
// to 0 in phase 1, so an absent or malformed value is an engine error.
func inboundScore(vars plugintypes.TransactionVariables) (int, error) {
	v := vars.TX().Get("blocking_inbound_anomaly_score")
	if len(v) != 1 {
		return 0, fmt.Errorf("corazaadapter: blocking_inbound_anomaly_score has %d values", len(v))
	}
	n, err := strconv.Atoi(v[0])
	if err != nil || n < 0 {
		return 0, fmt.Errorf("corazaadapter: blocking_inbound_anomaly_score %q", v[0])
	}
	return n, nil
}

func reject(reason inspection.ReasonCode, ms []inspection.RuleMatch) inspection.PhaseResult {
	return inspection.PhaseResult{Outcome: inspection.OutcomeReject, Reason: reason, Matches: ms}
}

// limited reports whether Coraza dropped arguments past maxArguments; the
// dropped part was never inspected.
func limited(vars plugintypes.TransactionVariables) bool {
	v := vars.ArgumentsLimitReached().Get()
	return v != "" && v != "0"
}

func variables(tx types.Transaction) (plugintypes.TransactionVariables, error) {
	st, ok := tx.(plugintypes.TransactionState)
	if !ok {
		return nil, errors.New("corazaadapter: transaction variables unavailable")
	}
	return st.Variables(), nil
}

// bodyProcessor returns the Coraza body processor for a supported content
// type name, or "" when the type is missing or unsupported. Parameters such
// as charset and boundary are not judged here (S2-04).
func bodyProcessor(contentType string) string {
	if contentType == "" {
		return ""
	}
	mediaType, _, err := mime.ParseMediaType(contentType)
	if err != nil {
		return ""
	}
	switch mediaType {
	case "application/json":
		return "JSON"
	case "application/x-www-form-urlencoded":
		return "URLENCODED"
	case "multipart/form-data":
		return "MULTIPART"
	}
	return ""
}

// CRS request detection rules: method enforcement through Java attacks. The
// initialization, exclusion, and blocking evaluation rules are bookkeeping.
const (
	minDetectionRuleID = 911000
	maxDetectionRuleID = 944999
)

// matches summarizes the CRS detection rules that matched. Only the rule ID,
// an attack category from the rule tags, and a sanitized field name are kept;
// matched values never leave the engine (INV08).
func matches(tx types.Transaction) []inspection.RuleMatch {
	if tx == nil {
		return nil
	}
	var out []inspection.RuleMatch
	for _, mr := range tx.MatchedRules() {
		meta := mr.Rule()
		id := meta.ID()
		if id < minDetectionRuleID || id > maxDetectionRuleID {
			continue
		}
		// Detection rules carry an attack-* tag; paranoia-level skips and
		// other bookkeeping rules do not, or only touch TX variables.
		cat, ok := category(meta.Tags())
		if !ok {
			continue
		}
		md := mr.MatchedDatas()
		if len(md) == 0 || md[0].Variable().Name() == "TX" {
			continue
		}
		out = append(out, inspection.RuleMatch{RuleID: id, Category: cat, TargetName: targetName(md[0].Variable().Name(), md[0].Key())})
	}
	return inspection.BoundMatches(out)
}

func category(tags []string) (string, bool) {
	for _, t := range tags {
		if c, ok := strings.CutPrefix(t, "attack-"); ok && c != "" {
			return c, true
		}
	}
	return "", false
}

// targetName joins a Coraza variable and key; BoundMatches masks the key
// before anything is recorded (inspection.MaskTargetName).
func targetName(variable, key string) string {
	if key == "" {
		return variable
	}
	return variable + ":" + key
}

// multipartError reports any multipart parse problem Coraza flags. The
// domain validator refuses these first; this is defense in depth.
func multipartError(vars plugintypes.TransactionVariables) bool {
	for _, v := range []string{
		vars.MultipartStrictError().Get(),
		vars.MultipartDuplicatePartHeader().Get(),
		vars.MultipartInvalidQuoting().Get(),
		vars.MultipartDataAfter().Get(),
	} {
		if v != "" && v != "0" {
			return true
		}
	}
	return false
}
