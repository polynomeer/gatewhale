package normalset

import (
	"strings"
	"testing"
)

func TestSetIsWellFormed(t *testing.T) {
	reqs, err := All()
	if err != nil || len(reqs) < 20 {
		t.Fatalf("%d requests, %v", len(reqs), err)
	}
	seen := map[string]bool{}
	for _, r := range reqs {
		if r.Name == "" || seen[r.Name] || !strings.HasPrefix(r.Path, "/") || (r.Body != "") != (r.ContentType != "") {
			t.Errorf("malformed %+v", r)
		}
		seen[r.Name] = true
	}
}
