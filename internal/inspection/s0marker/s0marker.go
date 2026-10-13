// Package s0marker is a test-only inspector for the S0 non-delivery
// experiments. It decides on fixed markers so integration tests can force a
// header-phase block, a body-phase block, or an engine error without a rule
// engine. It must never be enabled in the production profile; the engine
// binary refuses to load it there.
package s0marker

import (
	"bytes"
	"context"
	"errors"

	"github.com/polynomeer/gatewhale/internal/inspection"
)

// Markers recognized by the inspector. Header markers match any header value
// including the :path pseudo header; body markers match anywhere in the
// fully buffered body, so a marker at the end proves the whole body was
// inspected before forwarding.
var (
	HeaderBlockMarker = []byte("GW-S0-BLOCK-HEADER")
	HeaderErrorMarker = []byte("GW-S0-ERROR-HEADER")
	BodyBlockMarker   = []byte("GW-S0-BLOCK-BODY")
	BodyErrorMarker   = []byte("GW-S0-ERROR-BODY")
)

// ErrInjected is returned when an error marker is present.
var ErrInjected = errors.New("s0marker: injected engine error")

// Inspector implements inspection.Inspector.
type Inspector struct{}

func (Inspector) InspectHeaders(_ context.Context, req *inspection.Request) (inspection.PhaseResult, error) {
	for _, h := range req.Headers {
		if bytes.Contains(h.Value, HeaderErrorMarker) {
			return inspection.PhaseResult{}, ErrInjected
		}
	}
	for _, h := range req.Headers {
		if bytes.Contains(h.Value, HeaderBlockMarker) {
			return inspection.PhaseResult{Block: true, Reason: inspection.ReasonSignatureMatch}, nil
		}
	}
	return inspection.PhaseResult{}, nil
}

func (Inspector) InspectBody(_ context.Context, _ *inspection.Request, body []byte) (inspection.PhaseResult, error) {
	if bytes.Contains(body, BodyErrorMarker) {
		return inspection.PhaseResult{}, ErrInjected
	}
	if bytes.Contains(body, BodyBlockMarker) {
		return inspection.PhaseResult{Block: true, Reason: inspection.ReasonSignatureMatch}, nil
	}
	return inspection.PhaseResult{}, nil
}
