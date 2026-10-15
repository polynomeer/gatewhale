// Package normalset is GateWhale's own normal regression set: synthetic
// benign requests (OQ06) the integration suite sends through the real
// proxy under the dev policy (S5-04b). Production policies carry their own
// operator-approved requests in normal_requests (S5-04c), because the same
// request can be fine at one paranoia level and blocked at another.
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
