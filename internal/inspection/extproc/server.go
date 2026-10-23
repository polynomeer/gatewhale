// Package extproc adapts Envoy's external processing gRPC protocol to the
// inspection domain. It answers each proxy message exactly once, never
// forwards before the final verdict, and keeps Envoy protobuf types out of
// the domain package.
package extproc

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"sync/atomic"
	"time"

	corev3 "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	extprocfilterv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/http/ext_proc/v3"
	extprocv3 "github.com/envoyproxy/go-control-plane/envoy/service/ext_proc/v3"
	typev3 "github.com/envoyproxy/go-control-plane/envoy/type/v3"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/durationpb"

	"github.com/polynomeer/gatewhale/internal/inspection"
	"github.com/polynomeer/gatewhale/internal/policy"
	"github.com/polynomeer/gatewhale/internal/telemetry"
)

// RequestIDHeader is the header GateWhale sets on local replies so clients
// can quote the internal request ID. Client-supplied IDs are never adopted.
const RequestIDHeader = "x-gatewhale-request-id"

// Server implements the ext_proc ExternalProcessor service.
type Server struct {
	extprocv3.UnimplementedExternalProcessorServer

	policies *policy.Store
	events   *telemetry.Queue
	active   atomic.Int64
	started  atomic.Int64
	cfg      Config
	log      *slog.Logger
	// OnClose, when set, observes every finalized transaction. Tests use it
	// to check that finalize runs exactly once.
	OnClose func(requestID string, v inspection.Verdict)
}

// Config holds the engine settings the adapter enforces per stream.
type Config struct {
	// ProxyGeneration is the proxy configuration generation this engine
	// serves. Streams from routes of any other generation, or without a route
	// identity, are refused (INV03). Zero refuses every stream.
	ProxyGeneration uint64
	// NodeID identifies this data node in security events.
	NodeID string
	// Slots bounds concurrent inspector calls. Nil refuses every request
	// as overloaded rather than inspecting without a bound.
	Slots *Slots
	// Memory refuses new inspector calls while the engine's memory is above
	// its threshold (NF03, ADR023). Nil disables the check.
	Memory *MemoryGate
	// BodyTimeout sizes the proxy's message timeout for the body message.
	BodyTimeout BodyTimeout
	// Watchdog, when set, times every inspector call (docs/04 section 6).
	Watchdog *Watchdog
	// Metrics, when set, counts every finalized request (docs/12 section 2).
	Metrics *telemetry.Metrics
	// Traffic, when set, counts requests judged with a loaded policy per
	// route for the canary criteria (docs/05 section 7).
	Traffic *telemetry.Traffic
}

// BodyTimeout extends the proxy's per-message timeout for one buffered body
// in proportion to its size (ADR012): Base plus PerKiB for each started
// KiB, at most Max. Bodies whose expected cost is under half of Base keep
// the proxy's timer. Base must equal the proxy's message_timeout and Max
// must not exceed its max_message_timeout. A zero Max never extends.
type BodyTimeout struct {
	Base, PerKiB, Max time.Duration
}

// For returns the timeout for a body of n bytes and whether it exceeds Base,
// that is, whether the proxy's timer should be replaced.
func (b BodyTimeout) For(n int) (time.Duration, bool) {
	if b.Max <= 0 || n <= 0 {
		return 0, false
	}
	cost := b.PerKiB * time.Duration((n+1023)/1024)
	if cost < b.Base/2 {
		return 0, false
	}
	d := min(b.Base+cost, b.Max)
	return d, d > b.Base
}

// NewServer returns a server that judges each request with the policy the
// store holds when the request starts.
func NewServer(policies *policy.Store, events *telemetry.Queue, cfg Config, log *slog.Logger) *Server {
	return &Server{policies: policies, events: events, cfg: cfg, log: log}
}

// Process handles one request stream. The stream is served by this
// goroutine only, so the transaction is never mutated concurrently.
func (s *Server) Process(stream extprocv3.ExternalProcessor_ProcessServer) error {
	ctx := stream.Context()
	requestID := newRequestID()
	started := time.Now()
	s.started.Add(1)
	s.active.Add(1)
	defer s.active.Add(-1)
	// proxyRequestID is the ID Envoy generated for the request. The front proxy
	// does not adopt client-supplied IDs (deploy/dev/envoy.yaml), so it is safe
	// to log for correlating engine, proxy, and origin records.
	var proxyRequestID string
	route, routeErr := routeIdentityFrom(ctx)
	if routeErr == nil && route.ProxyGeneration != s.cfg.ProxyGeneration {
		routeErr = fmt.Errorf("%w: proxy generation %d, engine serves %d", errRouteIdentity, route.ProxyGeneration, s.cfg.ProxyGeneration)
	}

	// Pin the policy snapshot for the whole request (INV03). The lease is
	// released after the transaction is finalized: deferred calls run in
	// reverse order, so this runs after tx.Close below.
	lease, err := s.policies.Acquire()
	if err == nil {
		defer lease.Release()
	} else if routeErr == nil {
		routeErr = fmt.Errorf("%w: %v", errPolicyUnavailable, err)
	}
	var compiled *policy.Compiled
	if routeErr == nil {
		c, ok := lease.Policy(route.RouteID)
		switch {
		case !ok:
			routeErr = fmt.Errorf("%w: no policy for the route", errPolicyUnavailable)
		case c.Policy.SiteID != route.SiteID:
			// A policy from another site is never applied (INV05).
			routeErr = fmt.Errorf("%w: policy belongs to another site", errPolicyUnavailable)
		default:
			compiled = c
		}
	}
	var (
		engine     inspection.Engine
		settings   inspection.Settings
		policyHash string
		versionID  string
	)
	if compiled != nil {
		engine, settings, policyHash, versionID = compiled.Engine, compiled.Settings, compiled.Hash, compiled.VersionID
	}

	var tx *inspection.Transaction
	tx = inspection.NewTransaction(engine, settings, func(v inspection.Verdict) {
		if err := tx.CloseErr(); err != nil {
			s.log.LogAttrs(context.Background(), slog.LevelError, "inspector close failed",
				slog.String("request_id", requestID), slog.String("error", err.Error()))
		}
		s.log.LogAttrs(context.Background(), slog.LevelInfo, "request finalized",
			slog.String("request_id", requestID),
			slog.String("proxy_request_id", proxyRequestID),
			slog.String("site_id", route.SiteID),
			slog.String("route_id", route.RouteID),
			slog.Uint64("proxy_generation", route.ProxyGeneration),
			slog.String("policy_hash", policyHash),
			slog.String("decision", string(v.Decision)),
			slog.String("mode", string(v.Mode)),
			slog.Bool("would_block", v.WouldBlock),
			slog.Int("matched_rules", len(v.Matches)),
			slog.String("inspection", string(v.Inspection)),
			slog.String("reason_code", string(v.Reason)),
			slog.Int("http_status", v.HTTPStatus),
			slog.Int64("body_bytes_seen", v.BodyBytesSeen),
			slog.Duration("duration", time.Since(started)),
		)
		if s.cfg.Metrics != nil {
			// Only an identity that matched a loaded policy becomes a label;
			// anything else is "unknown", so stream senders cannot create
			// unbounded series.
			var siteLabel, routeLabel string
			if compiled != nil {
				siteLabel, routeLabel = route.SiteID, route.RouteID
			}
			s.cfg.Metrics.ObserveRequest(siteLabel, routeLabel, v, time.Since(started))
		}
		if s.cfg.Traffic != nil && compiled != nil {
			s.cfg.Traffic.Observe(route.RouteID, versionID, v, time.Since(started))
		}
		s.emit(telemetry.EventInput{
			RequestID: requestID, NodeID: s.cfg.NodeID,
			SiteID: route.SiteID, RouteID: route.RouteID, PolicyHash: policyHash, PolicyVersionID: versionID,
			Verdict: v, Started: started, Finished: time.Now(),
			FieldNames: settings.EventFieldNames,
		})
		if s.OnClose != nil {
			s.OnClose(requestID, v)
		}
	})
	defer tx.Close()

	extended := false
	for {
		msg, err := stream.Recv()
		if errors.Is(err, io.EOF) {
			// The proxy closed the stream. Without a final verdict this is
			// never an allow. While waiting for the body it means the client
			// went away (Envoy ends the stream cleanly on a downstream reset);
			// at any other point the stream ended out of protocol.
			if tx.State() == inspection.StateWaitBody {
				tx.Cancel()
			} else {
				tx.Fail(inspection.ReasonProtocolError)
			}
			return nil
		}
		if err != nil {
			if ctx.Err() != nil || status.Code(err) == codes.Canceled {
				tx.Cancel()
				return nil
			}
			tx.Fail(inspection.ReasonProtocolError)
			return err
		}

		if tx.State() == inspection.StateNew {
			proxyRequestID = proxyRequestIDOf(msg)
			s.log.LogAttrs(ctx, slog.LevelDebug, "ext_proc stream opened",
				slog.String("request_id", requestID),
				slog.String("proxy_request_id", proxyRequestID),
				slog.String("protocol_config_body_mode", protocolConfigMode(msg)),
				slog.String("request_protocol", requestProtocolOf(msg)),
			)
		}
		// Ask the proxy for more time before inspecting a large body, once
		// per request; the timer still bounds the request (ADR012).
		// A body over the policy limit is refused without inspection.
		if body := msg.GetRequestBody(); body != nil && !extended && tx.State() == inspection.StateWaitBody &&
			int64(len(body.GetBody())) <= maxBodyBytes(settings) {
			if d, ok := s.cfg.BodyTimeout.For(len(body.GetBody())); ok {
				extended = true
				if err := stream.Send(&extprocv3.ProcessingResponse{OverrideMessageTimeout: durationpb.New(d)}); err != nil {
					tx.Cancel()
					return nil
				}
			}
		}
		resp, stage, err := s.handle(ctx, tx, requestID, route, routeErr, msg)
		if err != nil {
			s.log.LogAttrs(ctx, slog.LevelWarn, "ext_proc protocol error",
				slog.String("request_id", requestID),
				slog.String("stage", stage),
				slog.String("state", tx.State().String()),
			)
			return status.Error(codes.InvalidArgument, "ext_proc protocol violation")
		}
		s.log.LogAttrs(ctx, slog.LevelDebug, "ext_proc message",
			slog.String("request_id", requestID),
			slog.String("stage", stage),
			slog.String("state", tx.State().String()),
		)
		if err := stream.Send(resp); err != nil {
			tx.Undelivered()
			tx.Cancel()
			return nil
		}
	}
}

func (s *Server) handle(ctx context.Context, tx *inspection.Transaction, requestID string, route inspection.RouteIdentity, routeErr error, msg *extprocv3.ProcessingRequest) (*extprocv3.ProcessingResponse, string, error) {
	if tx.State() == inspection.StateNew {
		if resp, err := s.checkProxyMode(ctx, tx, requestID, msg); resp != nil || err != nil {
			return resp, "proxy_mode", err
		}
		if routeErr != nil && msg.GetRequestHeaders() != nil {
			// Without a trusted route identity of the served generation no
			// policy can be selected; refuse rather than inspect with a guess.
			tx.Fail(inspection.ReasonPolicyUnavailable)
			s.log.LogAttrs(ctx, slog.LevelWarn, "route or policy rejected",
				slog.String("request_id", requestID),
				slog.String("error", routeErr.Error()))
			return immediate(tx.Verdict(), requestID), "route_identity", nil
		}
	}
	switch r := msg.GetRequest().(type) {
	case *extprocv3.ProcessingRequest_RequestHeaders:
		h := r.RequestHeaders
		release, resp := s.acquire(ctx, tx, requestID)
		if resp != nil {
			return resp, "request_headers", nil
		}
		step, err := tx.Headers(ctx, inspection.Request{Route: route, Protocol: requestProtocolOf(msg), Headers: convertHeaders(h.GetHeaders())}, h.GetEndOfStream())
		release()
		if err != nil {
			return nil, "request_headers", err
		}
		if step.Respond {
			return immediate(step.Verdict, requestID), "request_headers", nil
		}
		return &extprocv3.ProcessingResponse{Response: &extprocv3.ProcessingResponse_RequestHeaders{
			RequestHeaders: &extprocv3.HeadersResponse{Response: &extprocv3.CommonResponse{}},
		}}, "request_headers", nil

	case *extprocv3.ProcessingRequest_RequestBody:
		b := r.RequestBody
		release, resp := s.acquire(ctx, tx, requestID)
		if resp != nil {
			return resp, "request_body", nil
		}
		step, err := tx.Body(ctx, b.GetBody(), b.GetEndOfStream())
		release()
		if err != nil {
			return nil, "request_body", err
		}
		if step.Respond {
			return immediate(step.Verdict, requestID), "request_body", nil
		}
		return &extprocv3.ProcessingResponse{Response: &extprocv3.ProcessingResponse_RequestBody{
			RequestBody: &extprocv3.BodyResponse{Response: &extprocv3.CommonResponse{}},
		}}, "request_body", nil

	case *extprocv3.ProcessingRequest_RequestTrailers:
		step, err := tx.Trailers()
		if err != nil {
			return nil, "request_trailers", err
		}
		return immediate(step.Verdict, requestID), "request_trailers", nil

	default:
		// Response phases are configured as SKIP/NONE; anything else is
		// unknown. Neither may reach a forwarding decision.
		tx.Fail(inspection.ReasonProtocolError)
		return nil, "unexpected", inspection.ErrProtocol
	}
}

func maxBodyBytes(s inspection.Settings) int64 {
	if s.Limits.MaxBodyBytes == 0 {
		return inspection.DefaultMaxBodyBytes
	}
	return s.Limits.MaxBodyBytes
}

// acquire takes an execution slot for an inspector call. Without one the
// request is refused with 503 overloaded and never forwarded; a stream that
// ended while waiting is cancelled. On success resp is nil and release must
// be called after the call returns.
func (s *Server) acquire(ctx context.Context, tx *inspection.Transaction, requestID string) (release func(), resp *extprocv3.ProcessingResponse) {
	if s.cfg.Memory != nil && !s.cfg.Memory.admit() {
		tx.Fail(inspection.ReasonOverloaded)
		s.log.LogAttrs(ctx, slog.LevelWarn, "engine memory above the admission threshold; refusing request",
			slog.String("request_id", requestID))
		return nil, immediate(tx.Verdict(), requestID)
	}
	if s.cfg.Slots != nil {
		release, err := s.cfg.Slots.Acquire(ctx)
		if err == nil {
			end := s.cfg.Watchdog.Begin()
			return func() { end(); release() }, nil
		}
		if ctx.Err() != nil {
			tx.Cancel()
			return nil, immediate(tx.Verdict(), requestID)
		}
	}
	tx.Fail(inspection.ReasonOverloaded)
	s.log.LogAttrs(ctx, slog.LevelWarn, "no inspection slot; refusing request",
		slog.String("request_id", requestID))
	return nil, immediate(tx.Verdict(), requestID)
}

// immediate builds the local reply for a non-forwarded verdict. The body is
// a generic message with the internal request ID only; rule details, scores,
// and versions are never returned (docs/09 section 6).
func immediate(v inspection.Verdict, requestID string) *extprocv3.ProcessingResponse {
	msg := "request rejected"
	switch v.Decision {
	case inspection.DecisionBlock:
		msg = "request blocked"
	case inspection.DecisionError:
		msg = "request could not be inspected"
	}
	body, _ := json.Marshal(map[string]string{"error": msg, "request_id": requestID})
	return &extprocv3.ProcessingResponse{Response: &extprocv3.ProcessingResponse_ImmediateResponse{
		ImmediateResponse: &extprocv3.ImmediateResponse{
			Status: &typev3.HttpStatus{Code: typev3.StatusCode(v.HTTPStatus)},
			Headers: &extprocv3.HeaderMutation{SetHeaders: []*corev3.HeaderValueOption{
				{Header: &corev3.HeaderValue{Key: "content-type", RawValue: []byte("application/json")}},
				{Header: &corev3.HeaderValue{Key: RequestIDHeader, RawValue: []byte(requestID)}},
			}},
			Body:    body,
			Details: "gatewhale_" + string(v.Reason),
		},
	}}
}

func convertHeaders(m *corev3.HeaderMap) []inspection.Header {
	out := make([]inspection.Header, 0, len(m.GetHeaders()))
	for _, h := range m.GetHeaders() {
		v := h.GetRawValue()
		if v == nil {
			v = []byte(h.GetValue())
		}
		out = append(out, inspection.Header{Name: h.GetKey(), Value: v})
	}
	return out
}

func newRequestID() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic("gatewhale: crypto/rand failed: " + err.Error())
	}
	return hex.EncodeToString(b[:])
}

// checkProxyMode refuses streams from a proxy whose ext_proc filter is not
// configured to hold the request until the final verdict. Envoy reports its
// body mode in protocol_config on the first message; anything but BUFFERED
// could forward body bytes, and observability mode never waits for answers,
// so neither may be served (INV01). The S0 integration tests showed the pinned
// Envoy sends protocol_config on every stream, so its absence is refused too.
func (s *Server) checkProxyMode(ctx context.Context, tx *inspection.Transaction, requestID string, msg *extprocv3.ProcessingRequest) (*extprocv3.ProcessingResponse, error) {
	if msg.GetObservabilityMode() {
		tx.Fail(inspection.ReasonProtocolError)
		s.log.LogAttrs(ctx, slog.LevelError, "proxy ext_proc filter runs in observability mode; refusing stream",
			slog.String("request_id", requestID))
		return nil, inspection.ErrProtocol
	}
	if msg.GetRequestHeaders() == nil {
		// Any other first message is a protocol violation handled by the
		// state machine.
		return nil, nil
	}
	pc := msg.GetProtocolConfig()
	if pc != nil && pc.GetRequestBodyMode() == extprocfilterv3.ProcessingMode_BUFFERED {
		return nil, nil
	}
	tx.Fail(inspection.ReasonEngineError)
	s.log.LogAttrs(ctx, slog.LevelError, "proxy ext_proc request_body_mode is not BUFFERED; refusing request",
		slog.String("request_id", requestID),
		slog.String("request_body_mode", protocolConfigMode(msg)))
	return immediate(tx.Verdict(), requestID), nil
}

// proxyRequestIDLen is the length of the UUIDs Envoy generates.
const proxyRequestIDLen = 36

func proxyRequestIDOf(msg *extprocv3.ProcessingRequest) string {
	for _, h := range msg.GetRequestHeaders().GetHeaders().GetHeaders() {
		if h.GetKey() != "x-request-id" {
			continue
		}
		v := h.GetRawValue()
		if v == nil {
			v = []byte(h.GetValue())
		}
		// Log only values shaped like an Envoy-generated UUID. Whether a
		// client-supplied ID can reach here depends on proxy settings the
		// engine cannot see, so anything else is never logged verbatim (INV08).
		if !isUUIDShaped(v) {
			return "invalid"
		}
		return string(v)
	}
	return ""
}

func protocolConfigMode(msg *extprocv3.ProcessingRequest) string {
	if pc := msg.GetProtocolConfig(); pc != nil {
		return pc.GetRequestBodyMode().String()
	}
	return "absent"
}

func isUUIDShaped(v []byte) bool {
	if len(v) != proxyRequestIDLen {
		return false
	}
	for i, c := range v {
		switch i {
		case 8, 13, 18, 23:
			if c != '-' {
				return false
			}
		default:
			if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
				return false
			}
		}
	}
	return true
}

// emit builds the request's single security event and queues it without
// blocking. It runs from the finalize path after the inspector has been
// released, so a failure here never skips cleanup.
func (s *Server) emit(in telemetry.EventInput) {
	ev, err := telemetry.NewEvent(in)
	if err != nil {
		s.events.Count(telemetry.DropBuild)
		s.log.LogAttrs(context.Background(), slog.LevelError, "security event not built",
			slog.String("request_id", in.RequestID), slog.String("error", err.Error()))
		return
	}
	s.events.Enqueue(ev)
}

// ActiveStreams reports the ext_proc streams currently being served. With
// the policy store's lease counts it shows whether cancelled and reset
// requests released their resources (T16).
func (s *Server) ActiveStreams() int64 { return s.active.Load() }

// StreamsStarted reports how many ext_proc streams this engine has accepted.
func (s *Server) StreamsStarted() int64 { return s.started.Load() }

// requestProtocolOf returns the downstream protocol Envoy reports through
// the request.protocol attribute (ext_proc request_attributes), or "" when
// it is absent. Values are limited to the protocols v0.1 serves.
func requestProtocolOf(msg *extprocv3.ProcessingRequest) string {
	for _, st := range msg.GetAttributes() {
		if v, ok := st.GetFields()["request.protocol"]; ok {
			switch p := v.GetStringValue(); p {
			case "HTTP/1.0", "HTTP/1.1", "HTTP/2":
				return p
			default:
				return "unsupported"
			}
		}
	}
	return ""
}
