// Package normalset is the approved normal regression set: synthetic
// benign requests (OQ06) that a policy must let through. The integration
// suite sends them through the real proxy (S5-04b), and the node agent
// judges them in its self-test before preparing or activating a policy, so
// a policy that blocks known-good traffic never goes live (S5-04c, docs/05
// section 7).
package normalset

import (
	_ "embed"
	"encoding/json"
	"fmt"
	"sync"
)

// Request is one known-good request. Path includes the query. Body is
// sent as is with ContentType.
type Request struct {
	Name        string            `json:"name"`
	Method      string            `json:"method"`
	Path        string            `json:"path"`
	ContentType string            `json:"content_type,omitempty"`
	Body        string            `json:"body,omitempty"`
	Headers     map[string]string `json:"headers,omitempty"`
}

//go:embed requests.json
var raw []byte

var all = sync.OnceValues(func() ([]Request, error) {
	var doc struct {
		Requests []Request `json:"requests"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, fmt.Errorf("normalset: %w", err)
	}
	return doc.Requests, nil
})

// All returns the set.
func All() ([]Request, error) { return all() }
