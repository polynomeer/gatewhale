// These tests exercise the engine side of the ext_proc contract over an
// in-memory gRPC connection. They are preconditions for T01, T03, T04, T13 and
// T14 but do not prove origin non-delivery; only the Envoy integration tests
// (work plan S0-06, S0-07) can.
package extproc

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	corev3 "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	extprocfilterv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/http/ext_proc/v3"
	extprocv3 "github.com/envoyproxy/go-control-plane/envoy/service/ext_proc/v3"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/grpc/test/bufconn"
	"google.golang.org/protobuf/types/known/structpb"

	"github.com/polynomeer/gatewhale/internal/inspection"
	"github.com/polynomeer/gatewhale/internal/inspection/s0marker"
	"github.com/polynomeer/gatewhale/internal/policy"
	"github.com/polynomeer/gatewhale/internal/telemetry"
)

const testNodeID = "00000000-0000-4000-8000-0000000000aa"

type closedLog struct {
	events   *telemetry.Queue
	mu       sync.Mutex
	verdicts map[string][]inspection.Verdict
	ch       chan string
}

func (c *closedLog) record(id string, v inspection.Verdict) {
	c.mu.Lock()
	c.verdicts[id] = append(c.verdicts[id], v)
	c.mu.Unlock()
	c.ch <- id
}

// waitClosed returns the verdicts of the next finalized transaction.
func (c *closedLog) waitClosed(t *testing.T) []inspection.Verdict {
	t.Helper()
	select {
	case id := <-c.ch:
		time.Sleep(20 * time.Millisecond) // catch an erroneous second finalize
		c.mu.Lock()
		defer c.mu.Unlock()
		return append([]inspection.Verdict(nil), c.verdicts[id]...)
	case <-time.After(3 * time.Second):
		t.Fatal("transaction was not finalized")
		return nil
	}
}

// testPolicy is a block-mode policy for the route in validRoute.
func testPolicy(mode, siteID string) []byte {
	return []byte(`{"schema_version":1,"site_id":"` + siteID + `","route_id":"00000000-0000-4000-8000-000000000101",
"mode":"` + mode + `","failure_mode":"fail_closed","crs":{"paranoia_level":1,"inbound_threshold":5},
"limits":{"body_bytes":65536,"json_depth":32,"json_keys":1000,"field_count":1000,"field_name_bytes":256,
"field_value_bytes":65536,"multipart_parts":32,"multipart_header_bytes":8192},
"allowed_methods":["GET","POST"],"content_types":["application/json","application/x-www-form-urlencoded"],"exceptions":[]}`)
}

const testSiteID = "00000000-0000-4000-8000-000000000001"

func s0Factory(policy.EngineConfig) (inspection.Engine, error) { return s0marker.Inspector{}, nil }

func storeWith(t *testing.T, docs ...[]byte) *policy.Store {
	t.Helper()
	st := &policy.Store{}
	if len(docs) == 0 {
		return st
	}
	snap, err := policy.Build(docs, s0Factory)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.Activate(snap); err != nil {
		t.Fatal(err)
	}
	return st
}

func startServer(t *testing.T) (extprocv3.ExternalProcessorClient, *closedLog, *strings.Builder) {
	t.Helper()
	return startServerWith(t, storeWith(t, testPolicy("block", testSiteID)))
}

// testConfig is the server configuration the tests use unless they need
// other slot or timeout settings.
func testConfig(t *testing.T) Config {
	t.Helper()
	slots, err := NewSlots(4, 4, 20*time.Millisecond)
	if err != nil {
		t.Fatal(err)
	}
	return Config{ProxyGeneration: 1, NodeID: testNodeID, Slots: slots,
		BodyTimeout: BodyTimeout{Base: 200 * time.Millisecond, PerKiB: 8 * time.Millisecond, Max: 2 * time.Second}}
}

func startServerWith(t *testing.T, st *policy.Store) (extprocv3.ExternalProcessorClient, *closedLog, *strings.Builder) {
	t.Helper()
	return startServerCfg(t, st, testConfig(t))
}

func startServerCfg(t *testing.T, st *policy.Store, cfg Config) (extprocv3.ExternalProcessorClient, *closedLog, *strings.Builder) {
	t.Helper()
	logs := &strings.Builder{}
	var logMu sync.Mutex
	log := slog.New(slog.NewJSONHandler(lockedWriter{&logMu, logs}, &slog.HandlerOptions{Level: slog.LevelDebug}))

	cl := &closedLog{verdicts: map[string][]inspection.Verdict{}, ch: make(chan string, 16)}
	events := telemetry.NewQueue(0, 0)
	srv := NewServer(st, events, cfg, log)
	cl.events = events
	srv.OnClose = cl.record

	lis := bufconn.Listen(1 << 20)
	gs := grpc.NewServer()
	extprocv3.RegisterExternalProcessorServer(gs, srv)
	go gs.Serve(lis)
	t.Cleanup(gs.Stop)

	conn, err := grpc.NewClient("passthrough:///bufnet",
		grpc.WithContextDialer(func(context.Context, string) (net.Conn, error) { return lis.Dial() }),
		grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	return extprocv3.NewExternalProcessorClient(conn), cl, logs
}

type lockedWriter struct {
	mu *sync.Mutex
	w  io.Writer
}

func (l lockedWriter) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.w.Write(p)
}

func headersMsg(path string, eos bool, extra ...string) *extprocv3.ProcessingRequest {
	hv := []*corev3.HeaderValue{
		{Key: ":method", RawValue: []byte("POST")},
		{Key: ":path", RawValue: []byte(path)},
		{Key: ":authority", RawValue: []byte("app.example.test")},
		{Key: "content-type", RawValue: []byte("application/x-www-form-urlencoded")},
	}
	for i := 0; i+1 < len(extra); i += 2 {
		hv = append(hv, &corev3.HeaderValue{Key: extra[i], RawValue: []byte(extra[i+1])})
	}
	// The pinned Envoy sends protocol_config on the first message of every
	// stream (S0-06), so the helper does too.
	return &extprocv3.ProcessingRequest{
		Request: &extprocv3.ProcessingRequest_RequestHeaders{
			RequestHeaders: &extprocv3.HttpHeaders{Headers: &corev3.HeaderMap{Headers: hv}, EndOfStream: eos},
		},
		ProtocolConfig: &extprocv3.ProtocolConfiguration{RequestBodyMode: extprocfilterv3.ProcessingMode_BUFFERED},
		Attributes: map[string]*structpb.Struct{"envoy.filters.http.ext_proc": {Fields: map[string]*structpb.Value{
			"request.protocol": structpb.NewStringValue("HTTP/1.1"),
		}}},
	}
}

func bodyMsg(body string, eos bool) *extprocv3.ProcessingRequest {
	return &extprocv3.ProcessingRequest{Request: &extprocv3.ProcessingRequest_RequestBody{
		RequestBody: &extprocv3.HttpBody{Body: []byte(body), EndOfStream: eos},
	}}
}

func trailersMsg() *extprocv3.ProcessingRequest {
	return &extprocv3.ProcessingRequest{Request: &extprocv3.ProcessingRequest_RequestTrailers{
		RequestTrailers: &extprocv3.HttpTrailers{Trailers: &corev3.HeaderMap{}},
	}}
}

// validRoute is the route identity Envoy attaches for a generation-1 route.
var validRoute = []string{
	MetaSiteID, "00000000-0000-4000-8000-000000000001",
	MetaRouteID, "00000000-0000-4000-8000-000000000101",
	MetaProxyGeneration, "1",
}

func open(t *testing.T, c extprocv3.ExternalProcessorClient) extprocv3.ExternalProcessor_ProcessClient {
	t.Helper()
	return openWithMetadata(t, c, validRoute...)
}

func openWithMetadata(t *testing.T, c extprocv3.ExternalProcessorClient, kv ...string) extprocv3.ExternalProcessor_ProcessClient {
	t.Helper()
	ctx, cancel := context.WithTimeout(metadata.AppendToOutgoingContext(context.Background(), kv...), 5*time.Second)
	t.Cleanup(cancel)
	s, err := c.Process(ctx)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func exchange(t *testing.T, s extprocv3.ExternalProcessor_ProcessClient, msg *extprocv3.ProcessingRequest) *extprocv3.ProcessingResponse {
	t.Helper()
	if err := s.Send(msg); err != nil {
		t.Fatal(err)
	}
	resp, err := s.Recv()
	if err != nil {
		t.Fatal(err)
	}
	return resp
}

// exchangeFinal is exchange for a body message that may first be answered
// with an override_message_timeout; it returns the verdict response.
func exchangeFinal(t *testing.T, s extprocv3.ExternalProcessor_ProcessClient, msg *extprocv3.ProcessingRequest) *extprocv3.ProcessingResponse {
	t.Helper()
	resp := exchange(t, s, msg)
	if resp.GetOverrideMessageTimeout() == nil {
		return resp
	}
	resp, err := s.Recv()
	if err != nil {
		t.Fatal(err)
	}
	return resp
}

func assertImmediate(t *testing.T, resp *extprocv3.ProcessingResponse, code int) {
	t.Helper()
	ir := resp.GetImmediateResponse()
	if ir == nil {
		t.Fatalf("response = %v, want immediate response %d", resp, code)
	}
	if int(ir.GetStatus().GetCode()) != code {
		t.Fatalf("immediate status = %d, want %d", ir.GetStatus().GetCode(), code)
	}
	var body map[string]string
	if err := json.Unmarshal(ir.GetBody(), &body); err != nil {
		t.Fatalf("reply body: %v", err)
	}
	if len(body["request_id"]) != 32 || len(body) != 2 {
		t.Fatalf("reply body = %v, want only a generic error and the internal request_id", body)
	}
}

func TestHeadersOnlyRequestAllowedOnHeaderAnswer(t *testing.T) {
	c, cl, _ := startServer(t)
	s := open(t, c)
	resp := exchange(t, s, headersMsg("/api/orders", true))
	if resp.GetRequestHeaders() == nil {
		t.Fatalf("response = %v, want headers CONTINUE", resp)
	}
	s.CloseSend()
	v := cl.waitClosed(t)
	if len(v) != 1 || !v[0].Forwarded() {
		t.Fatalf("verdicts = %+v, want one complete allow", v)
	}
}

func TestBodyAllowed(t *testing.T) {
	c, cl, _ := startServer(t)
	s := open(t, c)
	if resp := exchange(t, s, headersMsg("/api", false)); resp.GetRequestHeaders() == nil {
		t.Fatalf("headers response = %v", resp)
	}
	if resp := exchange(t, s, bodyMsg(`{"a":1}`, true)); resp.GetRequestBody() == nil {
		t.Fatalf("body response = %v, want body CONTINUE", resp)
	}
	s.CloseSend()
	if v := cl.waitClosed(t); len(v) != 1 || !v[0].Forwarded() || v[0].BodyBytesSeen != 7 {
		t.Fatalf("verdicts = %+v", v)
	}
}

func TestHeaderMarkerRepliesImmediate403(t *testing.T) {
	c, cl, _ := startServer(t)
	s := open(t, c)
	assertImmediate(t, exchange(t, s, headersMsg("/api?q="+string(s0marker.HeaderBlockMarker), false)), 403)
	s.CloseSend()
	if v := cl.waitClosed(t); len(v) != 1 || v[0].Decision != inspection.DecisionBlock || v[0].Inspection != inspection.CoverageIncomplete {
		t.Fatalf("verdicts = %+v", v)
	}
}

func TestBodyTailMarkerRepliesImmediate403(t *testing.T) {
	c, cl, _ := startServer(t)
	s := open(t, c)
	exchange(t, s, headersMsg("/api", false))
	// About 60 KiB of valid form fields, under the 64 KiB policy limit, with
	// the marker in the last value.
	var b strings.Builder
	for i := 0; b.Len() < 60<<10; i++ {
		fmt.Fprintf(&b, "f%d=%s&", i, strings.Repeat("a", 4096))
	}
	body := b.String() + "tail=" + string(s0marker.BodyBlockMarker)
	assertImmediate(t, exchangeFinal(t, s, bodyMsg(body, true)), 403)
	s.CloseSend()
	if v := cl.waitClosed(t); len(v) != 1 || v[0].Decision != inspection.DecisionBlock || v[0].Inspection != inspection.CoverageComplete {
		t.Fatalf("verdicts = %+v", v)
	}
}

func TestTrailersReplyImmediate400(t *testing.T) {
	t.Run("trailers without body", func(t *testing.T) {
		c, cl, _ := startServer(t)
		s := open(t, c)
		exchange(t, s, headersMsg("/api", false))
		assertImmediate(t, exchange(t, s, trailersMsg()), 400)
		s.CloseSend()
		if v := cl.waitClosed(t); v[0].Forwarded() {
			t.Fatalf("verdict = %+v", v[0])
		}
	})
	t.Run("body followed by trailers", func(t *testing.T) {
		c, cl, _ := startServer(t)
		s := open(t, c)
		exchange(t, s, headersMsg("/api", false))
		assertImmediate(t, exchange(t, s, bodyMsg("abc", false)), 400)
		s.CloseSend()
		if v := cl.waitClosed(t); v[0].Forwarded() {
			t.Fatalf("verdict = %+v", v[0])
		}
	})
}

func TestInspectorErrorsReplyImmediate503(t *testing.T) {
	t.Run("header phase", func(t *testing.T) {
		c, _, _ := startServer(t)
		s := open(t, c)
		assertImmediate(t, exchange(t, s, headersMsg("/api", true, "x-probe", string(s0marker.HeaderErrorMarker))), 503)
	})
	t.Run("body phase", func(t *testing.T) {
		c, cl, _ := startServer(t)
		s := open(t, c)
		exchange(t, s, headersMsg("/api", false))
		assertImmediate(t, exchange(t, s, bodyMsg(string(s0marker.BodyErrorMarker), true)), 503)
		s.CloseSend()
		if v := cl.waitClosed(t); v[0].Decision != inspection.DecisionError || v[0].Reason != inspection.ReasonEngineError {
			t.Fatalf("verdict = %+v", v[0])
		}
	})
}

func TestProtocolErrorsEndStream(t *testing.T) {
	cases := map[string][]*extprocv3.ProcessingRequest{
		"body before headers": {bodyMsg("x", true)},
		"duplicate headers":   {headersMsg("/a", false), headersMsg("/a", false)},
		"response headers": {{Request: &extprocv3.ProcessingRequest_ResponseHeaders{
			ResponseHeaders: &extprocv3.HttpHeaders{},
		}}},
	}
	for name, msgs := range cases {
		t.Run(name, func(t *testing.T) {
			c, cl, _ := startServer(t)
			s := open(t, c)
			for i, m := range msgs {
				if err := s.Send(m); err != nil {
					t.Fatal(err)
				}
				resp, err := s.Recv()
				if i < len(msgs)-1 {
					if err != nil {
						t.Fatal(err)
					}
					continue
				}
				if status.Code(err) != codes.InvalidArgument {
					t.Fatalf("resp=%v err=%v, want InvalidArgument stream error", resp, err)
				}
			}
			v := cl.waitClosed(t)
			if len(v) != 1 || v[0].Forwarded() || v[0].Reason != inspection.ReasonProtocolError {
				t.Fatalf("verdicts = %+v", v)
			}
		})
	}
}

func TestEOFWithoutVerdictIsNotAllow(t *testing.T) {
	c, cl, _ := startServer(t)
	s := open(t, c)
	exchange(t, s, headersMsg("/api", false))
	s.CloseSend()
	v := cl.waitClosed(t)
	// EOF while waiting for the body: the client went away.
	if len(v) != 1 || v[0].Forwarded() || v[0].Decision != inspection.DecisionCancelled {
		t.Fatalf("verdicts = %+v", v)
	}

	s = open(t, c)
	s.CloseSend()
	if v := cl.waitClosed(t); v[0].Forwarded() || v[0].Reason != inspection.ReasonProtocolError {
		t.Fatalf("EOF before any message = %+v", v[0])
	}
}

func TestClientCancelFinalizesOnce(t *testing.T) {
	c, cl, _ := startServer(t)
	ctx, cancel := context.WithCancel(metadata.AppendToOutgoingContext(context.Background(), validRoute...))
	s, err := c.Process(ctx)
	if err != nil {
		t.Fatal(err)
	}
	exchange(t, s, headersMsg("/api", false))
	cancel()
	v := cl.waitClosed(t)
	if len(v) != 1 || v[0].Decision != inspection.DecisionCancelled {
		t.Fatalf("verdicts = %+v", v)
	}
}

func TestLogsCarryNoHeaderOrBodyContent(t *testing.T) {
	c, cl, logs := startServer(t)
	const secret = "Bearer s3cr3t-token-value"
	s := open(t, c)
	exchange(t, s, headersMsg("/api?token=abc123", false, "authorization", secret))
	exchange(t, s, bodyMsg(`{"password":"hunter2"}`, true))
	s.CloseSend()
	cl.waitClosed(t)
	out := logs.String()
	for _, leak := range []string{"s3cr3t", "abc123", "hunter2", "/api"} {
		if strings.Contains(out, leak) {
			t.Fatalf("log output contains %q:\n%s", leak, out)
		}
	}
	if !strings.Contains(out, `"stage":"request_body"`) {
		t.Fatalf("expected stage logs, got:\n%s", out)
	}
}

func withProtocolConfig(m *extprocv3.ProcessingRequest, mode extprocfilterv3.ProcessingMode_BodySendMode) *extprocv3.ProcessingRequest {
	m.ProtocolConfig = &extprocv3.ProtocolConfiguration{RequestBodyMode: mode}
	return m
}

func TestProxyBodyModeMustBeBuffered(t *testing.T) {
	for _, mode := range []extprocfilterv3.ProcessingMode_BodySendMode{
		extprocfilterv3.ProcessingMode_NONE,
		extprocfilterv3.ProcessingMode_STREAMED,
		extprocfilterv3.ProcessingMode_BUFFERED_PARTIAL,
		extprocfilterv3.ProcessingMode_FULL_DUPLEX_STREAMED,
	} {
		t.Run(mode.String(), func(t *testing.T) {
			c, cl, _ := startServer(t)
			s := open(t, c)
			assertImmediate(t, exchange(t, s, withProtocolConfig(headersMsg("/api", false), mode)), 503)
			s.CloseSend()
			if v := cl.waitClosed(t); len(v) != 1 || v[0].Decision != inspection.DecisionError {
				t.Fatalf("verdicts = %+v", v)
			}
		})
	}

	c, cl, _ := startServer(t)
	s := open(t, c)
	if resp := exchange(t, s, withProtocolConfig(headersMsg("/api", true), extprocfilterv3.ProcessingMode_BUFFERED)); resp.GetRequestHeaders() == nil {
		t.Fatalf("BUFFERED response = %v, want headers CONTINUE", resp)
	}
	s.CloseSend()
	if v := cl.waitClosed(t); !v[0].Forwarded() {
		t.Fatalf("verdict = %+v", v[0])
	}
}

func TestObservabilityModeRefused(t *testing.T) {
	c, cl, _ := startServer(t)
	s := open(t, c)
	m := headersMsg("/api", true)
	m.ObservabilityMode = true
	if err := s.Send(m); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Recv(); status.Code(err) != codes.InvalidArgument {
		t.Fatalf("err = %v, want InvalidArgument", err)
	}
	if v := cl.waitClosed(t); v[0].Forwarded() || v[0].Reason != inspection.ReasonProtocolError {
		t.Fatalf("verdict = %+v", v[0])
	}
}

func TestBodyOverEngineLimitReplies413(t *testing.T) {
	c, cl, _ := startServer(t)
	s := open(t, c)
	exchange(t, s, headersMsg("/api", false))
	assertImmediate(t, exchange(t, s, bodyMsg(strings.Repeat("a", 1<<20+1), true)), 413)
	s.CloseSend()
	if v := cl.waitClosed(t); v[0].Reason != inspection.ReasonBodyTooLarge || v[0].Forwarded() {
		t.Fatalf("verdict = %+v", v[0])
	}
}

func TestDeclaredTrailerHeaderReplies400(t *testing.T) {
	c, _, _ := startServer(t)
	s := open(t, c)
	assertImmediate(t, exchange(t, s, headersMsg("/api", false, "trailer", "x-sig")), 400)
}

func TestMissingProtocolConfigReplies503(t *testing.T) {
	c, cl, _ := startServer(t)
	s := open(t, c)
	m := headersMsg("/api", true)
	m.ProtocolConfig = nil
	assertImmediate(t, exchange(t, s, m), 503)
	s.CloseSend()
	if v := cl.waitClosed(t); v[0].Forwarded() || v[0].Decision != inspection.DecisionError {
		t.Fatalf("verdict = %+v", v[0])
	}
}

func TestProxyRequestIDLoggedOnlyWhenUUIDShaped(t *testing.T) {
	c, cl, logs := startServer(t)
	s := open(t, c)
	exchange(t, s, headersMsg("/api", true, "x-request-id", "Bearer leaked-token-value-0123456789"))
	s.CloseSend()
	cl.waitClosed(t)

	s = open(t, c)
	const envoyID = "5dea6dcc-c372-4ada-95ae-2e95b83d52a8"
	exchange(t, s, headersMsg("/api", true, "x-request-id", envoyID))
	s.CloseSend()
	cl.waitClosed(t)

	out := logs.String()
	if strings.Contains(out, "leaked-token") {
		t.Fatalf("non-UUID x-request-id was logged:\n%s", out)
	}
	if !strings.Contains(out, `"proxy_request_id":"invalid"`) || !strings.Contains(out, envoyID) {
		t.Fatalf("expected an invalid marker and the Envoy UUID in logs:\n%s", out)
	}
}

func TestRouteIdentityRequired(t *testing.T) {
	site, route := "00000000-0000-4000-8000-000000000001", "00000000-0000-4000-8000-000000000101"
	cases := map[string][]string{
		"missing":             nil,
		"missing generation":  {MetaSiteID, site, MetaRouteID, route},
		"generation mismatch": {MetaSiteID, site, MetaRouteID, route, MetaProxyGeneration, "2"},
		"zero generation":     {MetaSiteID, site, MetaRouteID, route, MetaProxyGeneration, "0"},
		"malformed site":      {MetaSiteID, "site-1", MetaRouteID, route, MetaProxyGeneration, "1"},
		"duplicate route":     {MetaSiteID, site, MetaRouteID, route, MetaRouteID, route, MetaProxyGeneration, "1"},
	}
	for name, kv := range cases {
		t.Run(name, func(t *testing.T) {
			c, cl, _ := startServer(t)
			s := openWithMetadata(t, c, kv...)
			assertImmediate(t, exchange(t, s, headersMsg("/api", true)), 503)
			s.CloseSend()
			v := cl.waitClosed(t)
			if len(v) != 1 || v[0].Forwarded() || v[0].Reason != inspection.ReasonPolicyUnavailable {
				t.Fatalf("verdicts = %+v", v)
			}
		})
	}
}

func TestRouteIdentityIgnoresRequestHeaders(t *testing.T) {
	c, cl, logs := startServer(t)
	s := open(t, c)
	spoof := "11111111-1111-4111-8111-111111111111"
	resp := exchange(t, s, headersMsg("/api", true, MetaSiteID, spoof, MetaRouteID, spoof, MetaProxyGeneration, "1"))
	if resp.GetRequestHeaders() == nil {
		t.Fatalf("response = %v, want CONTINUE", resp)
	}
	s.CloseSend()
	cl.waitClosed(t)
	out := logs.String()
	if strings.Contains(out, spoof) || !strings.Contains(out, `"site_id":"00000000-0000-4000-8000-000000000001"`) {
		t.Fatalf("engine used request headers for route identity:\n%s", out)
	}
}

func TestPolicySelection(t *testing.T) {
	cases := map[string]*policy.Store{
		"no snapshot":            storeWith(t),
		"policy of another site": storeWith(t, testPolicy("block", "00000000-0000-4000-8000-000000000999")),
	}
	for name, st := range cases {
		t.Run(name, func(t *testing.T) {
			c, cl, _ := startServerWith(t, st)
			s := open(t, c)
			assertImmediate(t, exchange(t, s, headersMsg("/api", true)), 503)
			s.CloseSend()
			if v := cl.waitClosed(t); v[0].Forwarded() || v[0].Reason != inspection.ReasonPolicyUnavailable {
				t.Fatalf("verdict = %+v", v[0])
			}
		})
	}
	t.Run("route without policy", func(t *testing.T) {
		c, cl, _ := startServer(t)
		s := openWithMetadata(t, c, MetaSiteID, testSiteID, MetaRouteID, "00000000-0000-4000-8000-000000000555", MetaProxyGeneration, "1")
		assertImmediate(t, exchange(t, s, headersMsg("/api", true)), 503)
		s.CloseSend()
		if v := cl.waitClosed(t); v[0].Reason != inspection.ReasonPolicyUnavailable {
			t.Fatalf("verdict = %+v", v[0])
		}
	})
}

// The policy mode decides: in detect-only a signature is forwarded with
// would_block, and the snapshot lease is released when the stream ends.
func TestDetectOnlyPolicyAndLeaseRelease(t *testing.T) {
	st := storeWith(t, testPolicy("detect_only", testSiteID))
	c, cl, logs := startServerWith(t, st)
	s := open(t, c)
	exchange(t, s, headersMsg("/api", false))
	if resp := exchange(t, s, bodyMsg(string(s0marker.BodyBlockMarker), true)); resp.GetRequestBody() == nil {
		t.Fatalf("response = %v, want body CONTINUE in detect-only", resp)
	}
	s.CloseSend()
	v := cl.waitClosed(t)
	if !v[0].Forwarded() || !v[0].WouldBlock || v[0].Mode != inspection.ModeDetectOnly {
		t.Fatalf("verdict = %+v", v[0])
	}
	if !strings.Contains(logs.String(), `"policy_hash":"`) {
		t.Fatal("finalize log lacks the policy hash")
	}
	deadline := time.Now().Add(2 * time.Second)
	for {
		active, _ := st.Refs()
		if active == 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("lease not released: %d active refs", active)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// Every finalized request queues exactly one security event, including
// requests refused before a policy applied, and the event carries no request
// content (INV08).
func TestOneSecurityEventPerRequest(t *testing.T) {
	c, cl, _ := startServer(t)

	s := open(t, c)
	exchange(t, s, headersMsg("/api?token=abc123", false, "authorization", "Bearer s3cr3t"))
	exchange(t, s, bodyMsg(`{"password":"hunter2"}`, true))
	s.CloseSend()
	cl.waitClosed(t)

	s = openWithMetadata(t, c) // no route identity
	exchange(t, s, headersMsg("/api", true))
	s.CloseSend()
	cl.waitClosed(t)

	if n := cl.events.Len(); n != 2 {
		t.Fatalf("queued %d events for 2 requests", n)
	}
	var out bytes.Buffer
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	cl.events.Drain(ctx, &out)
	text := out.String()
	for _, leak := range []string{"abc123", "s3cr3t", "hunter2", "/api", "password"} {
		if strings.Contains(text, leak) {
			t.Fatalf("event output contains %q:\n%s", leak, text)
		}
	}
	lines := strings.Split(strings.TrimSpace(text), "\n")
	var first, second map[string]any
	json.Unmarshal([]byte(lines[0]), &first)
	json.Unmarshal([]byte(lines[1]), &second)
	// Priority order: the refused request's event drains first.
	if first["reason_code"] != "policy_unavailable" || first["site_id"] != nil {
		t.Fatalf("refused event = %s", lines[0])
	}
	if second["decision"] != "allow" || second["node_id"] != testNodeID || second["policy_version_id"] == nil {
		t.Fatalf("allowed event = %s", lines[1])
	}
}

// A body larger than the base budget first gets an override_message_timeout
// sized to it, then the verdict; small bodies get the verdict only (ADR012).
func TestLargeBodyExtendsMessageTimeout(t *testing.T) {
	c, cl, _ := startServer(t)
	s := open(t, c)
	exchange(t, s, headersMsg("/api", false))
	resp := exchange(t, s, bodyMsg("a="+strings.Repeat("x", 20<<10), true))
	if d := resp.GetOverrideMessageTimeout(); d == nil || d.AsDuration() != 200*time.Millisecond+21*8*time.Millisecond || resp.GetResponse() != nil {
		t.Fatalf("first response = %v, want only an override of 368ms", resp)
	}
	final, err := s.Recv()
	if err != nil || final.GetRequestBody() == nil {
		t.Fatalf("second response = %v, %v; want body CONTINUE", final, err)
	}
	s.CloseSend()
	if v := cl.waitClosed(t); len(v) != 1 || !v[0].Forwarded() {
		t.Fatalf("verdicts = %+v", v)
	}

	s = open(t, c)
	exchange(t, s, headersMsg("/api", false))
	if resp := exchange(t, s, bodyMsg("a=1", true)); resp.GetRequestBody() == nil || resp.GetOverrideMessageTimeout() != nil {
		t.Fatalf("small body response = %v, want body CONTINUE only", resp)
	}
	s.CloseSend()
	cl.waitClosed(t)
}

func TestBodyTimeoutFor(t *testing.T) {
	b := BodyTimeout{Base: 200 * time.Millisecond, PerKiB: 8 * time.Millisecond, Max: 2 * time.Second}
	for n, want := range map[int]time.Duration{12<<10 + 1: 304 * time.Millisecond, 13 << 10: 304 * time.Millisecond,
		64 << 10: 712 * time.Millisecond, 256 << 10: 2 * time.Second} {
		if d, ok := b.For(n); !ok || d != want {
			t.Errorf("For(%d) = %v, %v; want %v", n, d, ok, want)
		}
	}
	for _, n := range []int{0, 1, 12 << 10} {
		if _, ok := b.For(n); ok {
			t.Errorf("%d-byte body extended; its cost is under half the base", n)
		}
	}
	if _, ok := (BodyTimeout{Base: time.Second, PerKiB: time.Millisecond}).For(1 << 20); ok {
		t.Error("zero Max extended")
	}
	if _, ok := (BodyTimeout{Base: 2 * time.Second, PerKiB: time.Millisecond, Max: 2 * time.Second}).For(1 << 20); ok {
		t.Error("Max equal to Base extended")
	}
}

// With every slot busy the request is refused with 503 overloaded after the
// bounded wait and is never forwarded; nil slots refuse everything.
func TestOverloadRefusesWithoutForwarding(t *testing.T) {
	cfg := testConfig(t)
	slots, _ := NewSlots(1, 1, 20*time.Millisecond)
	cfg.Slots = slots
	c, cl, logs := startServerCfg(t, storeWith(t, testPolicy("block", testSiteID)), cfg)
	release, err := slots.Acquire(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	s := open(t, c)
	assertImmediate(t, exchange(t, s, headersMsg("/api", true)), 503)
	s.CloseSend()
	if v := cl.waitClosed(t); v[0].Forwarded() || v[0].Reason != inspection.ReasonOverloaded {
		t.Fatalf("verdict = %+v", v[0])
	}
	if !strings.Contains(logs.String(), "no inspection slot") || slots.Refused() != 1 {
		t.Fatalf("refusal not recorded: refused=%d", slots.Refused())
	}
	release()

	// The slot is free again and the body phase takes and returns it.
	s = open(t, c)
	exchange(t, s, headersMsg("/api", false))
	if resp := exchange(t, s, bodyMsg("a=1", true)); resp.GetRequestBody() == nil {
		t.Fatalf("response = %v", resp)
	}
	s.CloseSend()
	cl.waitClosed(t)
	if slots.InUse() != 0 {
		t.Fatalf("slots in use = %d after the request", slots.InUse())
	}

	cfg.Slots = nil
	c, cl, _ = startServerCfg(t, storeWith(t, testPolicy("block", testSiteID)), cfg)
	s = open(t, c)
	assertImmediate(t, exchange(t, s, headersMsg("/api", true)), 503)
	s.CloseSend()
	if v := cl.waitClosed(t); v[0].Reason != inspection.ReasonOverloaded {
		t.Fatalf("nil slots verdict = %+v", v[0])
	}
}
