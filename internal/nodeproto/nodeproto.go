// Package nodeproto holds the wire types of the node control protocol
// (specs/node-protocol.md), shared by the control plane's node API and the
// node agent. It has no dependencies, so the engine binary can use it
// without importing the control plane or storage.
package nodeproto

// Path prefixes of the node API.
const (
	NodesPath   = "/internal/v1/nodes/"
	BundlesPath = "/internal/v1/bundles/"
)

// Command is one prepare or activate instruction in the desired state.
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
	// Generation is this command's node generation; the desired state's
	// generation is the highest one issued to the node.
	Generation int64  `json:"generation"`
	DeadlineAt string `json:"deadline_at"`
}

// Desired is the desired-state response.
type Desired struct {
	Generation int64     `json:"generation"`
	Commands   []Command `json:"commands"`
}

// AckRequest is a node's acknowledgement of one delivery.
type AckRequest struct {
	DeliveryID      string  `json:"delivery_id"`
	DeploymentID    string  `json:"deployment_id"`
	Phase           string  `json:"phase"`
	VersionID       string  `json:"version_id"`
	BundleDigest    string  `json:"bundle_digest"`
	ProxyGeneration int64   `json:"proxy_generation"`
	ReasonCode      *string `json:"reason_code"`
}

// Heartbeat is a node's periodic status report.
type Heartbeat struct {
	Ready           bool            `json:"ready"`
	ProxyGeneration int64           `json:"proxy_generation"`
	ActiveVersions  []ActiveVersion `json:"active_versions"`
	// ActiveJobs and QueueDepth are the inspections running and waiting
	// for a slot. RSSBytes is the engine's memory as its memory limit
	// measures it: the larger of the Go runtime's mapped memory and the
	// cgroup usage without inactive file cache. Engines before S7-04a send
	// zero for all three.
	ActiveJobs int64 `json:"active_jobs"`
	QueueDepth int64 `json:"queue_depth"`
	RSSBytes   int64 `json:"rss_bytes"`
	// BootID identifies the engine process; counters in Traffic restart
	// from zero when it changes.
	BootID  string         `json:"boot_id,omitempty"`
	Traffic []RouteTraffic `json:"traffic,omitempty"`
	// Events is the engine's security event queue; it needs BootID
	// (ADR028).
	Events *EventOutput `json:"events,omitempty"`
}

// EventOutput is the engine's security event queue state: the events
// waiting for the output now and the events lost since the engine
// started, by reason (ADR028).
type EventOutput struct {
	Queued  int64            `json:"queued"`
	Dropped map[string]int64 `json:"dropped"`
}

// EventDropReasons are the loss reasons a heartbeat may report; they match
// the engine's event queue.
var EventDropReasons = []string{"queue_full_pass", "queue_full_priority", "evicted_pass", "encode_error", "build_error", "write_error", "output_stalled"}

// RouteTraffic is the cumulative inspection counters of one route and
// policy version since the engine started, for the canary traffic criteria
// (docs/05 section 7). Only requests judged with a signed policy version
// the engine still runs count.
type RouteTraffic struct {
	RouteID      string `json:"route_id"`
	VersionID    string `json:"version_id"`
	Requests     int64  `json:"requests"`
	EngineErrors int64  `json:"engine_errors"`
	// Blocked, WouldBlock, and Refused split the requests by outcome and
	// never overlap: decision block, a detect-only allow that matched an
	// attack signature, and decision error (fail-closed refusals).
	// Incomplete counts requests whose inspection did not complete. They
	// are optional in a heartbeat and read as zero when absent (ADR027).
	Blocked    int64 `json:"blocked,omitempty"`
	WouldBlock int64 `json:"would_block,omitempty"`
	Refused    int64 `json:"refused,omitempty"`
	Incomplete int64 `json:"incomplete,omitempty"`
	// LatencyBuckets counts requests per LatencyBounds bucket, plus a last
	// bucket for anything slower; it is not cumulative.
	LatencyBuckets []int64 `json:"latency_buckets"`
}

// LatencyBounds are the upper bounds, in seconds, of the latency buckets.
var LatencyBounds = []float64{0.001, 0.0025, 0.005, 0.01, 0.025, 0.05, 0.1, 0.2, 0.5, 1, 2, 5, 10}

// ActiveVersion is one policy a node reports as active.
type ActiveVersion struct {
	PolicyID     string `json:"policy_id"`
	VersionID    string `json:"version_id"`
	BundleDigest string `json:"bundle_digest"`
	ContentHash  string `json:"content_hash"`
}

// Reason codes of a rejected acknowledgement (specs/node-protocol.md
// section 3).
const (
	ReasonCompileFailed          = "compile_failed"
	ReasonInvalidSignature       = "invalid_signature"
	ReasonIncompatibleGeneration = "incompatible_generation"
	ReasonDeadlineExceeded       = "deadline_exceeded"
	ReasonSelfTestFailed         = "self_test_failed"
)
