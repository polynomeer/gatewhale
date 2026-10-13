package inspection

import "net/http"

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

// ReasonCode values mirror specs/security-event.schema.json.
type ReasonCode string

const (
	ReasonPassed            ReasonCode = "passed"
	ReasonSignatureMatch    ReasonCode = "signature_match"
	ReasonBodyTooLarge      ReasonCode = "body_too_large"
	ReasonInvalidInput      ReasonCode = "invalid_input"
	ReasonEngineError       ReasonCode = "engine_error"
	ReasonPolicyUnavailable ReasonCode = "policy_unavailable"
	ReasonProtocolError     ReasonCode = "protocol_error"
	ReasonClientCancelled   ReasonCode = "client_cancelled"
)

// Verdict is the final, immutable result of one request transaction.
type Verdict struct {
	Decision      Decision
	Inspection    Coverage
	Reason        ReasonCode
	HTTPStatus    int // status returned to the client; 0 when forwarded
	BodyBytesSeen int64
}

// Forwarded reports whether the request may be sent to the origin. Only a
// completed allow forwards; every other combination fails closed (INV01,
// INV02).
func (v Verdict) Forwarded() bool {
	return v.Decision == DecisionAllow && v.Inspection == CoverageComplete
}

func allowVerdict(bodyBytes int64) Verdict {
	return Verdict{Decision: DecisionAllow, Inspection: CoverageComplete, Reason: ReasonPassed, BodyBytesSeen: bodyBytes}
}

func blockVerdict(reason ReasonCode, status int, coverage Coverage, bodyBytes int64) Verdict {
	return Verdict{Decision: DecisionBlock, Inspection: coverage, Reason: reason, HTTPStatus: status, BodyBytesSeen: bodyBytes}
}

func errorVerdict(reason ReasonCode, coverage Coverage, bodyBytes int64) Verdict {
	return Verdict{Decision: DecisionError, Inspection: coverage, Reason: reason, HTTPStatus: http.StatusServiceUnavailable, BodyBytesSeen: bodyBytes}
}

func cancelledVerdict(coverage Coverage, bodyBytes int64) Verdict {
	return Verdict{Decision: DecisionCancelled, Inspection: coverage, Reason: ReasonClientCancelled, BodyBytesSeen: bodyBytes}
}
