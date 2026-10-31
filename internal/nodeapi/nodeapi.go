// Package nodeapi serves the node control API of specs/node-protocol.md:
// desired state, bundle download, acknowledgements, and heartbeats. It runs
// on its own mTLS listener; the client certificate's subject identifies the
// node, and a node may only act on its own path, deliveries, and bundles.
// Management bearer tokens are not accepted here.
package nodeapi

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"time"

	"github.com/polynomeer/gatewhale/internal/nodeproto"
	"github.com/polynomeer/gatewhale/internal/storage"
)

// Limits from specs/node-protocol.md.
const (
	maxCommands      = 100
	maxActiveEntries = 1000
	maxRequestBytes  = 256 << 10
)

var (
	uuidPattern   = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
	digestPattern = regexp.MustCompile(`^[a-f0-9]{64}$`)
)

// Ack reason codes (specs/node-protocol.md section 3).
var reasonCodes = map[string]bool{nodeproto.ReasonCompileFailed: true, nodeproto.ReasonInvalidSignature: true,
	nodeproto.ReasonIncompatibleGeneration: true, nodeproto.ReasonDeadlineExceeded: true, nodeproto.ReasonSelfTestFailed: true}

// Server is the node API handler.
type Server struct {
	store *storage.Store
	log   *slog.Logger
}

// NewServer returns a node API server.
func NewServer(store *storage.Store, log *slog.Logger) *Server {
	return &Server{store: store, log: log}
}

// TLSConfig returns the listener's TLS settings: TLS 1.3 and a client
// certificate signed by clientCAs is required, so an unauthenticated peer
// never reaches a handler (specs/node-protocol.md: authentication failures
// end the TLS connection).
func TLSConfig(cert tls.Certificate, clientCAs *x509.CertPool) *tls.Config {
	return &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{cert},
		ClientAuth:   tls.RequireAndVerifyClientCert,
		ClientCAs:    clientCAs,
	}
}

// Handler returns the routed handler.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /internal/v1/nodes/{node_id}/desired", s.node(s.desired))
	mux.HandleFunc("POST /internal/v1/nodes/{node_id}/acks", s.node(s.ack))
	mux.HandleFunc("POST /internal/v1/nodes/{node_id}/heartbeat", s.node(s.heartbeat))
	mux.HandleFunc("GET /internal/v1/bundles/{digest}", s.authenticated(s.bundle))
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) { http.Error(w, "not found", http.StatusNotFound) })
	return mux
}

type nodeKey struct{}

// authenticated resolves the node from the verified client certificate.
// A certificate no node is registered for is 403.
func (s *Server) authenticated(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.TLS == nil || len(r.TLS.VerifiedChains) == 0 {
			http.Error(w, "client certificate required", http.StatusForbidden)
			return
		}
		subject := r.TLS.VerifiedChains[0][0].Subject.CommonName
		var nodeID string
		err := s.store.InTx(r.Context(), func(tx *storage.Tx) error {
			var err error
			nodeID, err = tx.NodeBySubject(r.Context(), subject)
			return err
		})
		if err != nil {
			if !errors.Is(err, storage.ErrNotFound) {
				s.log.Error("node lookup failed", slog.String("error", err.Error()))
			}
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		next(w, r.WithContext(context.WithValue(r.Context(), nodeKey{}, nodeID)))
	}
}

// node additionally requires the path's node_id to be the certificate's
// node (specs/node-protocol.md: a mismatch is 403).
func (s *Server) node(next http.HandlerFunc) http.HandlerFunc {
	return s.authenticated(func(w http.ResponseWriter, r *http.Request) {
		if r.PathValue("node_id") != nodeOf(r) {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		next(w, r)
	})
}

func nodeOf(r *http.Request) string { return r.Context().Value(nodeKey{}).(string) }

// Command is the protocol type of the same name.
type Command = nodeproto.Command

// Desired is the protocol type of the same name.
type Desired = nodeproto.Desired

func (s *Server) desired(w http.ResponseWriter, r *http.Request) {
	var ds []storage.Delivery
	var gen int64
	err := s.store.InTx(r.Context(), func(tx *storage.Tx) error {
		var err error
		ds, gen, err = tx.PendingDeliveries(r.Context(), nodeOf(r), maxCommands)
		return err
	})
	if err != nil {
		s.fail(w, err)
		return
	}
	out := Desired{Generation: gen, Commands: []Command{}}
	for _, d := range ds {
		out.Commands = append(out.Commands, Command{DeliveryID: d.DeliveryID, DeploymentID: d.DeploymentID, SiteID: d.SiteID,
			PolicyID: d.PolicyID, VersionID: d.VersionID, Phase: d.Phase, BundleDigest: d.BundleDigest,
			BundlePath: nodeproto.BundlesPath + d.BundleDigest, ProxyGeneration: d.ProxyGeneration, Generation: d.Generation,
			DeadlineAt: d.DeadlineAt.UTC().Format(time.RFC3339)})
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) bundle(w http.ResponseWriter, r *http.Request) {
	digest := r.PathValue("digest")
	if !digestPattern.MatchString(digest) {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	var b []byte
	err := s.store.InTx(r.Context(), func(tx *storage.Tx) error {
		var err error
		b, err = tx.NodeBundle(r.Context(), nodeOf(r), digest)
		return err
	})
	if err != nil {
		s.fail(w, err)
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Length", strconv.Itoa(len(b)))
	w.WriteHeader(http.StatusOK)
	w.Write(b)
}

// AckRequest is the protocol type of the same name.
type AckRequest = nodeproto.AckRequest

func (s *Server) ack(w http.ResponseWriter, r *http.Request) {
	raw, ok := s.body(w, r)
	if !ok {
		return
	}
	var a AckRequest
	if !decodeStrict(raw, &a) || !uuidPattern.MatchString(a.DeliveryID) || !uuidPattern.MatchString(a.DeploymentID) ||
		!uuidPattern.MatchString(a.VersionID) || !digestPattern.MatchString(a.BundleDigest) || a.ProxyGeneration <= 0 {
		http.Error(w, "invalid acknowledgement", http.StatusBadRequest)
		return
	}
	switch {
	case (a.Phase == "prepared" || a.Phase == "active") && a.ReasonCode == nil:
	case a.Phase == "rejected" && a.ReasonCode != nil && reasonCodes[*a.ReasonCode]:
	default:
		http.Error(w, "invalid acknowledgement", http.StatusBadRequest)
		return
	}
	// The stored hash is over the canonical re-encoding, so whitespace in
	// a retry does not make it a different acknowledgement.
	canon, _ := json.Marshal(a)
	sum := sha256.Sum256(canon)
	hash := hex.EncodeToString(sum[:])
	node := nodeOf(r)
	status := http.StatusNoContent
	err := s.store.InTx(r.Context(), func(tx *storage.Tx) error {
		d, err := tx.NodeDelivery(r.Context(), node, a.DeliveryID)
		if err != nil {
			return err
		}
		// The acknowledgement must describe the command it answers.
		want := map[string]string{"prepare": "prepared", "activate": "active"}[d.Phase]
		if d.DeploymentID != a.DeploymentID || d.VersionID != a.VersionID || d.BundleDigest != a.BundleDigest ||
			d.ProxyGeneration != a.ProxyGeneration || (a.Phase != want && a.Phase != "rejected") {
			status = http.StatusConflict
			return nil
		}
		prev, err := tx.RecordAck(r.Context(), d, node, a.Phase, hash, canon)
		if err != nil {
			return err
		}
		if prev != "" {
			if prev != hash {
				status = http.StatusConflict
			}
			return nil
		}
		applied, err := tx.ApplyAck(r.Context(), d, node, a.Phase, a.ReasonCode)
		if err == nil && !applied {
			// Recorded so the node stops retrying; the heartbeat reports
			// what it actually runs.
			s.log.Info("stale acknowledgement recorded without effect", slog.String("node_id", node), slog.String("delivery_id", d.DeliveryID))
		}
		return err
	})
	if err != nil {
		s.fail(w, err)
		return
	}
	if status == http.StatusConflict {
		http.Error(w, "acknowledgement conflicts with the delivery or an earlier acknowledgement", http.StatusConflict)
		return
	}
	w.WriteHeader(status)
}

// Heartbeat is the protocol type of the same name.
type Heartbeat = nodeproto.Heartbeat

// ActiveVersion is the protocol type of the same name.
type ActiveVersion = nodeproto.ActiveVersion

// trafficOf checks a heartbeat's traffic counters: a boot ID with them,
// one entry per route, every latency bucket present, and counts that add
// up, so a node cannot report more errors, slow requests, or outcomes than
// requests. The outcome counters do not overlap (ADR027).
func trafficOf(h Heartbeat) ([]storage.RouteCounters, bool) {
	if len(h.Traffic) == 0 {
		return nil, h.BootID == "" || uuidPattern.MatchString(h.BootID)
	}
	if !uuidPattern.MatchString(h.BootID) {
		return nil, false
	}
	if len(h.Traffic) > maxActiveEntries {
		// Too many entries to judge with: keep the readiness part of the
		// heartbeat and drop the counters.
		return []storage.RouteCounters{}, true
	}
	seen := map[[2]string]bool{}
	out := make([]storage.RouteCounters, 0, len(h.Traffic))
	for _, t := range h.Traffic {
		key := [2]string{t.RouteID, t.VersionID}
		if !uuidPattern.MatchString(t.RouteID) || !uuidPattern.MatchString(t.VersionID) || seen[key] || t.Requests < 0 || t.EngineErrors < 0 ||
			t.EngineErrors > t.Requests || len(t.LatencyBuckets) != len(nodeproto.LatencyBounds)+1 ||
			t.Blocked < 0 || t.WouldBlock < 0 || t.Refused < 0 || t.Incomplete < 0 ||
			// Subtract in steps so no step can overflow.
			t.WouldBlock > t.Requests || t.Refused > t.Requests-t.WouldBlock ||
			t.Blocked > t.Requests-t.WouldBlock-t.Refused || t.Incomplete > t.Requests {
			return nil, false
		}
		seen[key] = true
		var sum int64
		for _, b := range t.LatencyBuckets {
			if b < 0 {
				return nil, false
			}
			sum += b
		}
		if sum != t.Requests {
			return nil, false
		}
		out = append(out, storage.RouteCounters{RouteID: t.RouteID, VersionID: t.VersionID, Requests: t.Requests, EngineErrors: t.EngineErrors, LatencyBuckets: t.LatencyBuckets,
			Blocked: t.Blocked, WouldBlock: t.WouldBlock, Refused: t.Refused, Incomplete: t.Incomplete})
	}
	return out, true
}

// eventsOf checks a heartbeat's event queue state: it needs a boot ID and
// counts of zero or more. A loss reason this server does not know keeps
// the heartbeat but drops the report, which then reads as not reported
// rather than as fewer losses (ADR028).
func eventsOf(h Heartbeat) (*storage.EventOutput, bool) {
	if h.Events == nil {
		return nil, true
	}
	if h.BootID == "" || h.Events.Queued < 0 {
		return nil, false
	}
	known := true
	for reason, n := range h.Events.Dropped {
		if n < 0 {
			return nil, false
		}
		known = known && slices.Contains(nodeproto.EventDropReasons, reason)
	}
	if !known {
		return nil, true
	}
	return &storage.EventOutput{BootID: h.BootID, Queued: h.Events.Queued, Dropped: h.Events.Dropped}, true
}

func (s *Server) heartbeat(w http.ResponseWriter, r *http.Request) {
	raw, ok := s.body(w, r)
	if !ok {
		return
	}
	var h Heartbeat
	if !decodeStrict(raw, &h) || h.ProxyGeneration <= 0 || len(h.ActiveVersions) > maxActiveEntries || h.ActiveJobs < 0 || h.QueueDepth < 0 || h.RSSBytes < 0 {
		http.Error(w, "invalid heartbeat", http.StatusBadRequest)
		return
	}
	for _, v := range h.ActiveVersions {
		if !uuidPattern.MatchString(v.PolicyID) || !uuidPattern.MatchString(v.VersionID) || !digestPattern.MatchString(v.BundleDigest) || !digestPattern.MatchString(v.ContentHash) {
			http.Error(w, "invalid heartbeat", http.StatusBadRequest)
			return
		}
	}
	routes, ok := trafficOf(h)
	events, eventsOK := eventsOf(h)
	if !ok || !eventsOK {
		http.Error(w, "invalid heartbeat", http.StatusBadRequest)
		return
	}
	if h.Events != nil && events == nil {
		s.log.Warn("event queue report with an unknown loss reason not recorded", slog.String("node_id", nodeOf(r)))
	}
	err := s.store.InTx(r.Context(), func(tx *storage.Tx) error {
		if err := tx.RecordHeartbeat(r.Context(), nodeOf(r), h.Ready, h.ProxyGeneration, len(h.ActiveVersions)); err != nil {
			return err
		}
		// Resources and running versions are for display only; a failed
		// write never costs the heartbeat its readiness. A running engine
		// always holds memory, so zero means an engine that does not
		// measure, not an idle one.
		var report storage.NodeReport
		if h.RSSBytes > 0 {
			report.Resources = &storage.Resources{ActiveJobs: h.ActiveJobs, QueueDepth: h.QueueDepth, MemoryBytes: h.RSSBytes}
		}
		for _, v := range h.ActiveVersions {
			report.Versions = append(report.Versions, storage.ReportedVersion{PolicyID: v.PolicyID, VersionID: v.VersionID, BundleDigest: v.BundleDigest})
		}
		if err := tx.RecordNodeReport(r.Context(), nodeOf(r), report); errors.Is(err, storage.ErrNodeReport) {
			s.log.Warn("node report not recorded", slog.String("node_id", nodeOf(r)), slog.String("error", err.Error()))
		} else if err != nil {
			return err
		}
		// The last report replaces the previous one; a heartbeat without it
		// clears it, so an older engine is shown as not reporting. A failed
		// write never costs the heartbeat its readiness (ADR028).
		if err := tx.RecordEventOutput(r.Context(), nodeOf(r), events); errors.Is(err, storage.ErrEventOutput) {
			s.log.Warn("event queue report not recorded", slog.String("node_id", nodeOf(r)), slog.String("error", err.Error()))
		} else if err != nil {
			return err
		}
		if h.BootID == "" {
			return nil
		}
		// The counters replace the node's previous ones, so versions it no
		// longer runs disappear. A failed history minute never costs the
		// heartbeat its readiness (ADR027).
		err := tx.RecordTraffic(r.Context(), nodeOf(r), h.BootID, routes)
		if errors.Is(err, storage.ErrTrafficHistory) {
			s.log.Warn("traffic history not recorded", slog.String("node_id", nodeOf(r)), slog.String("error", err.Error()))
			return nil
		}
		return err
	})
	if err != nil {
		s.fail(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) body(w http.ResponseWriter, r *http.Request) ([]byte, bool) {
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxRequestBytes))
	if err != nil {
		http.Error(w, "request body too large", http.StatusRequestEntityTooLarge)
		return nil, false
	}
	return raw, true
}

func decodeStrict(raw []byte, v any) bool {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if dec.Decode(v) != nil {
		return false
	}
	_, err := dec.Token()
	return errors.Is(err, io.EOF)
}

func (s *Server) fail(w http.ResponseWriter, err error) {
	if errors.Is(err, storage.ErrNotFound) {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	s.log.Error("node API request failed", slog.String("error", err.Error()))
	http.Error(w, "internal error", http.StatusInternalServerError)
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(v)
}
