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

// Reason codes of a rejected acknowledgement (specs/node-protocol.md
// section 3).
const (
	ReasonCompileFailed          = "compile_failed"
	ReasonInvalidSignature       = "invalid_signature"
	ReasonIncompatibleGeneration = "incompatible_generation"
	ReasonDeadlineExceeded       = "deadline_exceeded"
	ReasonSelfTestFailed         = "self_test_failed"
)
