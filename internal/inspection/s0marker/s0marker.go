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
	"os"

	"github.com/polynomeer/gatewhale/internal/inspection"
)

// Markers recognized by the inspector. Header markers match any header value
// including the :path pseudo header; body markers match anywhere in the
// fully buffered body, so a marker at the end proves the whole body was
// inspected before forwarding. Crash markers terminate the engine process
// mid-stream so T14 can observe a real engine death. The spin marker never
// returns, so the stall watchdog can be observed (OQ05).
var (
	HeaderBlockMarker = []byte("GW-S0-BLOCK-HEADER")
	HeaderErrorMarker = []byte("GW-S0-ERROR-HEADER")
	BodyBlockMarker   = []byte("GW-S0-BLOCK-BODY")
	BodyErrorMarker   = []byte("GW-S0-ERROR-BODY")
	HeaderCrashMarker = []byte("GW-S0-CRASH-HEADER")
	BodyCrashMarker   = []byte("GW-S0-CRASH-BODY")
	// BodySpinMarker keeps the inspector busy on the CPU until the process
	// ends, standing in for a rule evaluation that never finishes (S2-08).
	BodySpinMarker = []byte("GW-S0-SPIN-BODY")
)

// exit terminates the process on a crash marker; tests replace it.
var exit = os.Exit

// spin burns CPU without returning, like a stuck rule evaluation; tests
// replace it.
var spin = func() {
	for n := uint64(0); ; n++ {
		spinSink = n
	}
}

// spinSink keeps the spin loop from being optimized away.
var spinSink uint64

// crashExitCode is the exit status used for injected crashes.
const crashExitCode = 70

// ErrInjected is returned when an error marker is present.
var ErrInjected = errors.New("s0marker: injected engine error")

// Inspector implements inspection.Inspector.
type Inspector struct {
	// AllowCrash enables the crash and spin markers. It is off unless the engine is
	// started with -s0-allow-crash, so a development engine cannot be killed
	// by a query string by default. An injected crash skips the transaction
	// finalize path on purpose: it is a deliberate INV06 exception that
	// simulates process death for T14.
	AllowCrash bool
}

func (i Inspector) InspectHeaders(_ context.Context, req *inspection.Request) (inspection.PhaseResult, error) {
	for _, h := range req.Headers {
		if i.AllowCrash && bytes.Contains(h.Value, HeaderCrashMarker) {
			exit(crashExitCode)
		}
		if bytes.Contains(h.Value, HeaderErrorMarker) {
			return inspection.PhaseResult{}, ErrInjected
		}
	}
	for _, h := range req.Headers {
		if bytes.Contains(h.Value, HeaderBlockMarker) {
			return inspection.PhaseResult{Outcome: inspection.OutcomeSignature, Matches: []inspection.RuleMatch{{RuleID: 1, Category: "s0_marker", TargetName: "S0_MARKER"}}}, nil
		}
	}
	return inspection.PhaseResult{}, nil
}

func (i Inspector) InspectBody(_ context.Context, _ *inspection.Request, body []byte) (inspection.PhaseResult, error) {
	if i.AllowCrash && bytes.Contains(body, BodyCrashMarker) {
		exit(crashExitCode)
	}
	if i.AllowCrash && bytes.Contains(body, BodySpinMarker) {
		spin()
	}
	if bytes.Contains(body, BodyErrorMarker) {
		return inspection.PhaseResult{}, ErrInjected
	}
	if bytes.Contains(body, BodyBlockMarker) {
		return inspection.PhaseResult{Outcome: inspection.OutcomeSignature, Matches: []inspection.RuleMatch{{RuleID: 1, Category: "s0_marker", TargetName: "S0_MARKER"}}}, nil
	}
	return inspection.PhaseResult{}, nil
}

// NewRequest returns the inspector itself; it keeps no per-request state.
func (i Inspector) NewRequest() inspection.Inspector { return i }

// Close has nothing to release.
func (Inspector) Close() error { return nil }
