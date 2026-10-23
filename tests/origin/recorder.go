// Package origin implements the recording origin used by integration tests
// to prove what actually reached the protected server (docs/10 section 1).
//
// It records, per test ID, when HTTP headers arrived, how many body bytes
// were read, the body hash, and how many times the application handler ran
// to completion. Header arrival and handler completion are tracked
// separately so a configuration that forwards headers before the verdict is
// detected even when the body never arrives. Connection and raw byte
// counters cover data that never parses as a request.
//
// The recorder never stores body bytes or header values other than the test
// ID and the proxy request ID.
package origin

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// TestIDHeader carries the test client's correlation ID. It is a test-only
// header; production request IDs are generated internally.
const TestIDHeader = "X-Gatewhale-Test-Id"

// ProxyRequestIDHeader is the request ID Envoy forwards to the origin.
const ProxyRequestIDHeader = "X-Request-Id"

// unattributed is the key for requests that arrive without a test ID.
const unattributed = "_unattributed"

// Record is what the origin observed for one test ID.
type Record struct {
	TestID            string    `json:"test_id"`
	ProxyRequestIDs   []string  `json:"proxy_request_ids"`
	HeadersReceived   int       `json:"headers_received"`
	FirstHeadersAt    time.Time `json:"first_headers_at"`
	BodyBytes         int64     `json:"body_bytes"`
	BodySHA256        string    `json:"body_sha256,omitempty"`
	BodyReadErrors    int       `json:"body_read_errors"`
	HandlerCompleted  int       `json:"handler_completed"`
	LastMethod        string    `json:"last_method"`
	LastPath          string    `json:"last_path"`
	LastHost          string    `json:"last_host"`
	TrailerKeysSeen   []string  `json:"trailer_keys_seen,omitempty"`
	LastCompletedAt   time.Time `json:"last_completed_at"`
	ObservedProtocols []string  `json:"observed_protocols"`
	// LastHeaderNames are the lowercase names of the last request's
	// headers, never their values, so tests can show what the proxy
	// forwarded (S5-04a).
	LastHeaderNames []string `json:"last_header_names"`
}

// Stats are origin-wide counters, including traffic that never became a
// parsed HTTP request.
type Stats struct {
	ConnectionsAccepted int64 `json:"connections_accepted"`
	RawBytesRead        int64 `json:"raw_bytes_read"`
	RequestsParsed      int64 `json:"requests_parsed"`
	Unattributed        int64 `json:"unattributed"`
}

// Recorder stores observations. The zero value is not usable; use New.
type Recorder struct {
	mu      sync.Mutex
	records map[string]*Record

	conns    atomic.Int64
	rawBytes atomic.Int64
	requests atomic.Int64
	noID     atomic.Int64
}

// New returns an empty recorder.
func New() *Recorder {
	return &Recorder{records: map[string]*Record{}}
}

// Listener wraps l so that accepted connections and raw bytes read are
// counted before any HTTP parsing happens.
func (r *Recorder) Listener(l net.Listener) net.Listener {
	return &countingListener{Listener: l, rec: r}
}

// OriginHandler is the protected application. It records header arrival on
// entry, reads and hashes the whole body, and records completion only after
// the body was read without error.
func (r *Recorder) OriginHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		r.requests.Add(1)
		id := req.Header.Get(TestIDHeader)
		if id == "" {
			id = unattributed
			r.noID.Add(1)
		}
		r.headersArrived(id, req)

		h := sha256.New()
		n, err := io.Copy(h, req.Body)
		if err != nil {
			r.bodyFailed(id, n)
			http.Error(w, "body read failed", http.StatusBadRequest)
			return
		}
		sum := hex.EncodeToString(h.Sum(nil))
		r.completed(id, n, sum, req.Trailer)

		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"test_id":     id,
			"body_bytes":  n,
			"body_sha256": sum,
		})
	})
}

// ControlHandler serves the query API on a separate listener so test
// queries never count as origin traffic.
//
//	GET  /records/{id}  one record (404 when nothing arrived)
//	GET  /records       all records
//	GET  /stats         origin-wide counters
//	POST /reset         clear everything
func (r *Recorder) ControlHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /records/{id}", func(w http.ResponseWriter, req *http.Request) {
		rec, ok := r.Get(req.PathValue("id"))
		if !ok {
			http.NotFound(w, req)
			return
		}
		writeJSON(w, rec)
	})
	mux.HandleFunc("GET /records", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, r.All())
	})
	mux.HandleFunc("GET /stats", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, r.Stats())
	})
	mux.HandleFunc("POST /reset", func(w http.ResponseWriter, _ *http.Request) {
		r.Reset()
		w.WriteHeader(http.StatusNoContent)
	})
	return mux
}

// Get returns a copy of the record for id.
func (r *Recorder) Get(id string) (Record, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	rec, ok := r.records[id]
	if !ok {
		return Record{}, false
	}
	return rec.clone(), true
}

// All returns copies of every record keyed by test ID.
func (r *Recorder) All() map[string]Record {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make(map[string]Record, len(r.records))
	for k, v := range r.records {
		out[k] = v.clone()
	}
	return out
}

// Stats returns the origin-wide counters.
func (r *Recorder) Stats() Stats {
	return Stats{
		ConnectionsAccepted: r.conns.Load(),
		RawBytesRead:        r.rawBytes.Load(),
		RequestsParsed:      r.requests.Load(),
		Unattributed:        r.noID.Load(),
	}
}

// Reset clears records and counters.
func (r *Recorder) Reset() {
	r.mu.Lock()
	r.records = map[string]*Record{}
	r.mu.Unlock()
	r.conns.Store(0)
	r.rawBytes.Store(0)
	r.requests.Store(0)
	r.noID.Store(0)
}

func (r *Recorder) record(id string) *Record {
	rec, ok := r.records[id]
	if !ok {
		rec = &Record{TestID: id}
		r.records[id] = rec
	}
	return rec
}

func (r *Recorder) headersArrived(id string, req *http.Request) {
	r.mu.Lock()
	defer r.mu.Unlock()
	rec := r.record(id)
	rec.HeadersReceived++
	if rec.FirstHeadersAt.IsZero() {
		rec.FirstHeadersAt = time.Now().UTC()
	}
	if pid := req.Header.Get(ProxyRequestIDHeader); pid != "" {
		rec.ProxyRequestIDs = append(rec.ProxyRequestIDs, pid)
	}
	rec.LastMethod = req.Method
	rec.LastPath = req.URL.Path
	rec.LastHost = req.Host
	rec.LastHeaderNames = rec.LastHeaderNames[:0]
	for name := range req.Header {
		rec.LastHeaderNames = append(rec.LastHeaderNames, strings.ToLower(name))
	}
	sort.Strings(rec.LastHeaderNames)
	rec.ObservedProtocols = appendUnique(rec.ObservedProtocols, req.Proto)
}

func (r *Recorder) bodyFailed(id string, n int64) {
	r.mu.Lock()
	defer r.mu.Unlock()
	rec := r.record(id)
	rec.BodyBytes += n
	rec.BodyReadErrors++
}

func (r *Recorder) completed(id string, n int64, sum string, trailer http.Header) {
	r.mu.Lock()
	defer r.mu.Unlock()
	rec := r.record(id)
	rec.BodyBytes += n
	rec.BodySHA256 = sum
	rec.HandlerCompleted++
	rec.LastCompletedAt = time.Now().UTC()
	for k := range trailer {
		rec.TrailerKeysSeen = appendUnique(rec.TrailerKeysSeen, k)
	}
}

func (rec *Record) clone() Record {
	c := *rec
	c.ProxyRequestIDs = append([]string(nil), rec.ProxyRequestIDs...)
	c.TrailerKeysSeen = append([]string(nil), rec.TrailerKeysSeen...)
	c.ObservedProtocols = append([]string(nil), rec.ObservedProtocols...)
	return c
}

func appendUnique(s []string, v string) []string {
	for _, x := range s {
		if x == v {
			return s
		}
	}
	return append(s, v)
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}

type countingListener struct {
	net.Listener
	rec *Recorder
}

func (l *countingListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	l.rec.conns.Add(1)
	return &countingConn{Conn: c, rec: l.rec}, nil
}

type countingConn struct {
	net.Conn
	rec *Recorder
}

func (c *countingConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	c.rec.rawBytes.Add(int64(n))
	return n, err
}
