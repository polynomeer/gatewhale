package inspection

import (
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"strings"
)

// Decision is the final outcome of a request (docs/04 section 7).
type Decision string

const (
	DecisionAllow     Decision = "allow"
	DecisionBlock     Decision = "block"
	DecisionError     Decision = "error"
	DecisionCancelled Decision = "cancelled"
)

// Coverage states how much of the required request inspection finished.
// Allow is only valid with CoverageComplete.
type Coverage string

const (
	CoverageComplete   Coverage = "complete"
	CoverageIncomplete Coverage = "incomplete"
	CoverageNotStarted Coverage = "not_started"
)

// Mode is the policy enforcement mode (docs/05 section 3).
type Mode string

const (
	// ModeDetectOnly forwards requests whose only finding is an attack
	// signature and records would_block. Input limits, format checks, and
	// fail-closed behavior are unchanged (INV07).
	ModeDetectOnly Mode = "detect_only"
	// ModeBlock refuses requests with an attack signature.
	ModeBlock Mode = "block"
)

// ReasonCode values mirror specs/security-event.schema.json; a test keeps
// the two in sync.
type ReasonCode string

const (
	ReasonPassed            ReasonCode = "passed"
	ReasonSignatureMatch    ReasonCode = "signature_match"
	ReasonBodyTooLarge      ReasonCode = "body_too_large"
	ReasonInvalidInput      ReasonCode = "invalid_input"
	ReasonUnsupportedMedia  ReasonCode = "unsupported_media"
	ReasonUnknownSite       ReasonCode = "unknown_site"
	ReasonMethodNotAllowed  ReasonCode = "method_not_allowed"
	ReasonRateLimited       ReasonCode = "rate_limited"
	ReasonEngineError       ReasonCode = "engine_error"
	ReasonTimeout           ReasonCode = "timeout"
	ReasonOverloaded        ReasonCode = "overloaded"
	ReasonPolicyUnavailable ReasonCode = "policy_unavailable"
	ReasonProtocolError     ReasonCode = "protocol_error"
	ReasonClientCancelled   ReasonCode = "client_cancelled"
)

// rejectStatus maps the reasons a request is refused for regardless of mode
// to the external status in docs/02 section 4.
var rejectStatus = map[ReasonCode]int{
	ReasonInvalidInput:     http.StatusBadRequest,
	ReasonBodyTooLarge:     http.StatusRequestEntityTooLarge,
	ReasonUnsupportedMedia: http.StatusUnsupportedMediaType,
	ReasonMethodNotAllowed: http.StatusMethodNotAllowed,
	ReasonUnknownSite:      http.StatusMisdirectedRequest,
	ReasonRateLimited:      http.StatusTooManyRequests,
}

// errorReasons are the reasons an inspection fails (5xx, never forwarded).
var errorReasons = map[ReasonCode]bool{
	ReasonEngineError:       true,
	ReasonTimeout:           true,
	ReasonOverloaded:        true,
	ReasonPolicyUnavailable: true,
	ReasonProtocolError:     true,
}

// Bounds from specs/security-event.schema.json matched_rules.
const (
	MaxRuleMatches    = 100
	maxCategoryLen    = 64
	maxTargetNameLen  = 256
	minRuleID         = 1
	errInvalidVerdict = "invalid verdict"
)

// RuleMatch summarizes one matched rule. It carries the rule ID, a category,
// and the inspected field name only; matched data is never kept (INV08,
// docs/06 section 3).
type RuleMatch struct {
	RuleID     int
	Category   string
	TargetName string
}

// Verdict is the final result of one request transaction.
type Verdict struct {
	Decision   Decision
	Inspection Coverage
	Reason     ReasonCode
	// Mode is the policy mode the request was judged under; empty when the
	// request was refused before a policy applied.
	Mode Mode
	// WouldBlock is true when an attack signature decided the outcome: the
	// request is blocked in block mode and forwarded with this flag in
	// detect-only. It stays false when an input rejection decided the outcome
	// even if a signature also matched; the matches are still kept.
	WouldBlock    bool
	HTTPStatus    int // status returned to the client; 0 when forwarded or cancelled
	BodyBytesSeen int64
	Matches       []RuleMatch
}

// Forwarded reports whether the request may be sent to the origin. Only a
// completed allow forwards; every other combination fails closed (INV01,
// INV02).
func (v Verdict) Forwarded() bool {
	return v.Decision == DecisionAllow && v.Inspection == CoverageComplete
}

// Validate checks the verdict against the security event contract
// (specs/security-event.schema.json) and the response contract (docs/02
// section 4). The transaction never emits a verdict that fails it.
func (v Verdict) Validate() error {
	bad := func(format string, args ...any) error {
		return fmt.Errorf("%s: "+format, append([]any{errInvalidVerdict}, args...)...)
	}
	switch v.Inspection {
	case CoverageComplete, CoverageIncomplete, CoverageNotStarted:
	default:
		return bad("inspection %q", v.Inspection)
	}
	if !KnownReason(v.Reason) {
		return bad("reason_code %q", v.Reason)
	}
	switch v.Mode {
	case "", ModeDetectOnly, ModeBlock:
	default:
		return bad("mode %q", v.Mode)
	}
	if v.BodyBytesSeen < 0 {
		return bad("negative body_bytes_seen")
	}
	if err := validateMatches(v.Matches); err != nil {
		return bad("%v", err)
	}

	switch v.Decision {
	case DecisionAllow:
		switch {
		case v.Inspection != CoverageComplete:
			return bad("allow with inspection %s", v.Inspection)
		case v.Mode == "":
			return bad("allow without a policy mode")
		case v.HTTPStatus != 0:
			return bad("allow with local status %d", v.HTTPStatus)
		case v.WouldBlock && (v.Mode != ModeDetectOnly || v.Reason != ReasonSignatureMatch):
			return bad("allow with would_block requires detect_only and signature_match")
		case !v.WouldBlock && v.Reason != ReasonPassed:
			return bad("allow with reason %s", v.Reason)
		}
	case DecisionBlock:
		if v.Reason == ReasonSignatureMatch {
			if v.HTTPStatus != http.StatusForbidden || !v.WouldBlock || v.Mode != ModeBlock {
				return bad("signature block requires 403, would_block, and block mode")
			}
			return nil
		}
		want, ok := rejectStatus[v.Reason]
		if !ok || v.HTTPStatus != want {
			return bad("block reason %s with status %d", v.Reason, v.HTTPStatus)
		}
		if v.WouldBlock {
			return bad("would_block on an input rejection")
		}
	case DecisionError:
		if !errorReasons[v.Reason] || v.HTTPStatus < 500 || v.HTTPStatus > 599 {
			return bad("error reason %s with status %d", v.Reason, v.HTTPStatus)
		}
		if v.Inspection == CoverageComplete {
			return bad("error with complete inspection")
		}
	case DecisionCancelled:
		if v.Reason != ReasonClientCancelled || v.HTTPStatus != 0 || v.Inspection == CoverageComplete {
			return bad("cancelled must be client_cancelled, status 0, and not complete")
		}
	default:
		return bad("decision %q", v.Decision)
	}
	return nil
}

// KnownReason reports whether r is a schema reason code.
func KnownReason(r ReasonCode) bool {
	switch r {
	case ReasonPassed, ReasonSignatureMatch:
		return true
	}
	_, reject := rejectStatus[r]
	return reject || errorReasons[r] || r == ReasonClientCancelled
}

func validateMatches(ms []RuleMatch) error {
	if len(ms) > MaxRuleMatches {
		return fmt.Errorf("%d matched rules, max %d", len(ms), MaxRuleMatches)
	}
	for _, m := range ms {
		if m.RuleID < minRuleID || len(m.Category) > maxCategoryLen || len(m.TargetName) > maxTargetNameLen {
			return errors.New("matched rule out of bounds")
		}
	}
	return nil
}

// Field names in rule matches come from the client (form keys, JSON paths,
// header names), so only a conservative shape is ever recorded (INV08,
// docs/09 section 6). A key that is long, contains other characters, or has
// more than maxKeyDigits digits is withheld: API keys, tokens, and user
// identifiers used as keys are digit-heavy, while field names rarely are.
var (
	targetVariable = regexp.MustCompile(`^[A-Z][A-Z_]{0,63}$`)
	safeTargetKey  = regexp.MustCompile(`^[A-Za-z0-9_.\-]{1,32}$`)
	safeCategory   = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,63}$`)
)

const (
	maxKeyDigits = 4
	// Withheld replaces a client-chosen name that is not safe to record.
	Withheld = "*"
	// unknownCategory replaces a category that is not a plain tag word.
	unknownCategory = "unknown"
)

// MaskTargetName returns name in the recordable form VARIABLE or
// VARIABLE:key, replacing an unsafe key, or the whole name if the variable
// part is not a plain upper-case name, with Withheld.
func MaskTargetName(name string) string {
	variable, key, hasKey := strings.Cut(name, ":")
	if !targetVariable.MatchString(variable) {
		return Withheld
	}
	if !hasKey {
		return variable
	}
	if key != Withheld && (!safeTargetKey.MatchString(key) || countDigits(key) > maxKeyDigits) {
		key = Withheld
	}
	return variable + ":" + key
}

func countDigits(s string) int {
	n := 0
	for _, c := range s {
		if c >= '0' && c <= '9' {
			n++
		}
	}
	return n
}

// BoundMatches returns ms in recordable form: at most MaxRuleMatches
// entries, target names masked with MaskTargetName, and categories that are
// not plain tag words replaced. Entries with an invalid rule ID are dropped.
// Every event passes through it before it is queued.
func BoundMatches(ms []RuleMatch) []RuleMatch {
	out := make([]RuleMatch, 0, min(len(ms), MaxRuleMatches))
	for _, m := range ms {
		if len(out) == MaxRuleMatches {
			break
		}
		if m.RuleID < minRuleID {
			continue
		}
		if !safeCategory.MatchString(m.Category) {
			m.Category = unknownCategory
		}
		m.TargetName = MaskTargetName(m.TargetName)
		out = append(out, m)
	}
	return out
}

func allowVerdict(mode Mode, wouldBlock bool, bodyBytes int64, matches []RuleMatch) Verdict {
	reason := ReasonPassed
	if wouldBlock {
		reason = ReasonSignatureMatch
	}
	return Verdict{Decision: DecisionAllow, Inspection: CoverageComplete, Reason: reason, Mode: mode,
		WouldBlock: wouldBlock, BodyBytesSeen: bodyBytes, Matches: matches}
}

func signatureBlockVerdict(coverage Coverage, bodyBytes int64, matches []RuleMatch) Verdict {
	return Verdict{Decision: DecisionBlock, Inspection: coverage, Reason: ReasonSignatureMatch, Mode: ModeBlock,
		WouldBlock: true, HTTPStatus: http.StatusForbidden, BodyBytesSeen: bodyBytes, Matches: matches}
}

func rejectVerdict(reason ReasonCode, mode Mode, coverage Coverage, bodyBytes int64, matches []RuleMatch) Verdict {
	return Verdict{Decision: DecisionBlock, Inspection: coverage, Reason: reason, Mode: mode,
		HTTPStatus: rejectStatus[reason], BodyBytesSeen: bodyBytes, Matches: matches}
}

func errorVerdict(reason ReasonCode, mode Mode, coverage Coverage, bodyBytes int64) Verdict {
	return Verdict{Decision: DecisionError, Inspection: coverage, Reason: reason, Mode: mode,
		HTTPStatus: http.StatusServiceUnavailable, BodyBytesSeen: bodyBytes}
}

func cancelledVerdict(mode Mode, coverage Coverage, bodyBytes int64) Verdict {
	return Verdict{Decision: DecisionCancelled, Inspection: coverage, Reason: ReasonClientCancelled, Mode: mode,
		BodyBytesSeen: bodyBytes}
}

// MaskUndeclared replaces the key of every match target that is not in
// declared (lowercase names) with Withheld, so security events record only
// field names the policy declares (S3-04, docs/09 section 6). A nil set
// declares nothing. It runs after BoundMatches, whose shape rules still
// apply to declared names.
func MaskUndeclared(ms []RuleMatch, declared map[string]bool) []RuleMatch {
	out := make([]RuleMatch, len(ms))
	for i, m := range ms {
		if variable, key, ok := strings.Cut(m.TargetName, ":"); ok && key != Withheld && !declared[strings.ToLower(key)] {
			m.TargetName = variable + ":" + Withheld
		}
		out[i] = m
	}
	return out
}
