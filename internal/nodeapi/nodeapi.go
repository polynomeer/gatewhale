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
	"strconv"
	"time"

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
var reasonCodes = map[string]bool{"compile_failed": true, "invalid_signature": true, "incompatible_generation": true,
	"deadline_exceeded": true, "self_test_failed": true}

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

// Command is one desired-state command (specs/node-protocol.md section 1).
type Command struct {
	DeliveryID      string `json:"delivery_id"`
	DeploymentID    string `json:"deployment_id"`
	SiteID          string `json:"site_id"`
	PolicyID        string `json:"policy_id"`
	VersionID       string `json:"version_id"`
	Phase           string `json:"phase"`
	BundleDigest    string `json:"bundle_digest"`
	BundlePath      string `json:"bundle_path"`
	ProxyGeneration int64  `json:"proxy_generation"`
	DeadlineAt      string `json:"deadline_at"`
}

// Desired is the desired-state response.
type Desired struct {
	Generation int64     `json:"generation"`
	Commands   []Command `json:"commands"`
}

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
			BundlePath: "/internal/v1/bundles/" + d.BundleDigest, ProxyGeneration: d.ProxyGeneration,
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

// AckRequest is an acknowledgement (specs/node-protocol.md section 3).
type AckRequest struct {
	DeliveryID      string  `json:"delivery_id"`
	DeploymentID    string  `json:"deployment_id"`
	Phase           string  `json:"phase"`
	VersionID       string  `json:"version_id"`
	BundleDigest    string  `json:"bundle_digest"`
	ProxyGeneration int64   `json:"proxy_generation"`
	ReasonCode      *string `json:"reason_code"`
}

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

// Heartbeat is a node status report (specs/node-protocol.md section 4).
type Heartbeat struct {
	Ready           bool            `json:"ready"`
	ProxyGeneration int64           `json:"proxy_generation"`
	ActiveVersions  []ActiveVersion `json:"active_versions"`
	ActiveJobs      int64           `json:"active_jobs"`
	QueueDepth      int64           `json:"queue_depth"`
	RSSBytes        int64           `json:"rss_bytes"`
}

// ActiveVersion is one policy a node reports as active.
type ActiveVersion struct {
	PolicyID     string `json:"policy_id"`
	VersionID    string `json:"version_id"`
	BundleDigest string `json:"bundle_digest"`
	ContentHash  string `json:"content_hash"`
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
	err := s.store.InTx(r.Context(), func(tx *storage.Tx) error { return tx.RecordHeartbeat(r.Context(), nodeOf(r), h.Ready) })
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
