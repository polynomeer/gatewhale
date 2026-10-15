package telemetry

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
	"time"

	"github.com/polynomeer/gatewhale/internal/inspection"
)

// EventSchemaVersion is the security event schema version
// (specs/security-event.schema.json).
const EventSchemaVersion = 1

// Event is a security event, version 1. Its fields are the schema's fields
// and nothing else: the event is built from typed verdict and identity
// values, so request headers, bodies, queries, paths, and match data cannot
// reach it (INV08, docs/06 section 3).
type Event struct {
	SchemaVersion   int           `json:"schema_version"`
	EventID         string        `json:"event_id"`
	RequestID       string        `json:"request_id"`
	OccurredAt      string        `json:"occurred_at"`
	NodeID          string        `json:"node_id"`
	SiteID          *string       `json:"site_id"`
	RouteID         *string       `json:"route_id"`
	PolicyVersionID *string       `json:"policy_version_id"`
	PolicyHash      *string       `json:"policy_hash"`
	Decision        string        `json:"decision"`
	Inspection      string        `json:"inspection"`
	ReasonCode      string        `json:"reason_code"`
	Mode            *string       `json:"mode"`
	WouldBlock      bool          `json:"would_block"`
	BodyBytesSeen   int64         `json:"body_bytes_seen"`
	InspectionMS    float64       `json:"inspection_ms"`
	MatchedRules    []MatchedRule `json:"matched_rules"`
}

// MatchedRule is one matched_rules entry.
type MatchedRule struct {
	RuleID     int    `json:"rule_id"`
	Category   string `json:"category"`
	TargetName string `json:"target_name"`
}

// EventInput is what the data path knows when a request is finalized.
// Identity fields are empty when the request was refused before they were
// established.
type EventInput struct {
	RequestID  string
	NodeID     string
	SiteID     string
	RouteID    string
	PolicyHash string
	// PolicyVersionID is the control-plane version of a policy from a
	// signed bundle; empty for local development files.
	PolicyVersionID string
	Verdict         inspection.Verdict
	Started         time.Time
	Finished        time.Time
	// FieldNames are the lowercase field names the request's policy lets
	// events record verbatim; others become *. Nil declares none.
	FieldNames map[string]bool
}

var (
	uuidPattern = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
	hashPattern = regexp.MustCompile(`^[a-f0-9]{64}$`)
)

// NewEvent builds and validates the event for one finalized request.
func NewEvent(in EventInput) (Event, error) {
	v := in.Verdict
	if err := v.Validate(); err != nil {
		return Event{}, err
	}
	ev := Event{
		SchemaVersion: EventSchemaVersion,
		EventID:       newUUID(),
		RequestID:     in.RequestID,
		OccurredAt:    in.Finished.UTC().Format(time.RFC3339Nano),
		NodeID:        in.NodeID,
		SiteID:        optional(in.SiteID),
		RouteID:       optional(in.RouteID),
		PolicyHash:    optional(in.PolicyHash),
		Decision:      string(v.Decision),
		Inspection:    string(v.Inspection),
		ReasonCode:    string(v.Reason),
		Mode:          optional(string(v.Mode)),
		WouldBlock:    v.WouldBlock,
		BodyBytesSeen: v.BodyBytesSeen,
		InspectionMS:  float64(in.Finished.Sub(in.Started).Microseconds()) / 1000,
		MatchedRules:  make([]MatchedRule, 0, len(v.Matches)),
	}
	switch {
	case in.PolicyVersionID != "":
		id := in.PolicyVersionID
		ev.PolicyVersionID = &id
	case in.PolicyHash != "":
		// Local development policy files have no version record.
		id := LocalPolicyVersionID(in.PolicyHash)
		ev.PolicyVersionID = &id
	}
	for _, m := range inspection.MaskUndeclared(inspection.BoundMatches(v.Matches), in.FieldNames) {
		ev.MatchedRules = append(ev.MatchedRules, MatchedRule{RuleID: m.RuleID, Category: m.Category, TargetName: m.TargetName})
	}
	if ev.InspectionMS < 0 {
		ev.InspectionMS = 0
	}
	if err := ev.validate(); err != nil {
		return Event{}, err
	}
	return ev, nil
}

// LocalPolicyVersionID derives a stable UUID-shaped identifier from a policy
// hash. Only policies loaded from local files in the development profile
// use it, because they have no control-plane version record; policies from
// signed bundles carry the real policy_version_id (docs/06 section 3). The
// derived value is marked by its UUID version nibble 8 (RFC 9562 custom).
func LocalPolicyVersionID(policyHash string) string {
	sum := sha256.Sum256([]byte("gatewhale-local-policy-version:" + policyHash))
	b := sum[:16]
	b[6] = (b[6] & 0x0f) | 0x80 // version 8
	b[8] = (b[8] & 0x3f) | 0x80 // RFC 9562 variant
	return formatUUID(b)
}

// validate checks the identity formats and the schema's conditional rules
// that are not already part of Verdict.Validate.
func (ev Event) validate() error {
	if !uuidPattern.MatchString(ev.EventID) || !uuidPattern.MatchString(ev.NodeID) {
		return errors.New("telemetry: event_id and node_id must be lowercase UUIDs")
	}
	if l := len(ev.RequestID); l < 1 || l > 128 {
		return fmt.Errorf("telemetry: request_id length %d", l)
	}
	for name, v := range map[string]*string{"site_id": ev.SiteID, "route_id": ev.RouteID, "policy_version_id": ev.PolicyVersionID} {
		if v != nil && !uuidPattern.MatchString(*v) {
			return fmt.Errorf("telemetry: %s is not a lowercase UUID", name)
		}
	}
	if ev.PolicyHash != nil && !hashPattern.MatchString(*ev.PolicyHash) {
		return errors.New("telemetry: policy_hash is not a SHA-256 hex digest")
	}
	if ev.Decision == string(inspection.DecisionAllow) &&
		(ev.SiteID == nil || ev.RouteID == nil || ev.PolicyVersionID == nil || ev.PolicyHash == nil || ev.Mode == nil) {
		return errors.New("telemetry: an allow event needs site, route, policy version, hash, and mode")
	}
	return nil
}

func optional(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}

func newUUID() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic("telemetry: crypto/rand failed: " + err.Error())
	}
	b[6] = (b[6] & 0x0f) | 0x40 // version 4
	b[8] = (b[8] & 0x3f) | 0x80 // RFC 9562 variant
	return formatUUID(b[:])
}

func formatUUID(b []byte) string {
	h := hex.EncodeToString(b)
	return h[0:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:32]
}
