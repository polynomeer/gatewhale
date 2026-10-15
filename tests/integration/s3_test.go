//go:build integration

package integration

import (
	"net/http"
	"testing"
)

// T21: the dev root policy has one exception: rule 941100 does not inspect
// the JSON field "content" on POST /api/articles. <isindex> matches only that
// rule at PL1, so exactly that request passes; the same payload on an
// adjacent path, with another method, or in another field is still blocked.
func TestS3T21ExceptionScope(t *testing.T) {
	requireInspector(t, "coraza-crs")
	json := map[string]string{"Content-Type": "application/json"}
	excepted := []byte(`{"content":"<isindex>"}`)
	o := runOnBudget(t, "T21", "excepted field", http1, sendOpts{method: http.MethodPost, path: "/api/articles", body: excepted, headers: json})
	assertDelivered(t, o, excepted)
	assertEngine(t, o, "allow", "complete")

	blocked := map[string]sendOpts{
		"adjacent path":      {method: http.MethodPost, path: "/api/articles/1", body: excepted, headers: json},
		"prefix-like path":   {method: http.MethodPost, path: "/api/articlesx", body: excepted, headers: json},
		"trailing slash":     {method: http.MethodPost, path: "/api/articles/", body: excepted, headers: json},
		"other field":        {method: http.MethodPost, path: "/api/articles", body: []byte(`{"title":"<isindex>"}`), headers: json},
		"other method query": {method: http.MethodGet, path: "/api/articles?json.content=%3Cisindex%3E"},
		"form field":         {method: http.MethodPost, path: "/api/articles", body: []byte("content=%3Cisindex%3E")},
		// Names that flatten to the excepted JSON field never share its
		// exception (ADR014).
		"query named like the JSON field":      {method: http.MethodPost, path: "/api/articles?json.content=%3Cisindex%3E", body: []byte(`{"title":"ok"}`), headers: json},
		"form field named like the JSON field": {method: http.MethodPost, path: "/api/articles", body: []byte("json.content=%3Cisindex%3E")},
	}
	for name, opts := range blocked {
		o := runOnBudget(t, "T21", name, http1, opts)
		assertNotDelivered(t, o, http.StatusForbidden)
	}
	// Events name only fields the policy declares: json.title is declared,
	// the undeclared form field is masked.
	o = runOnBudget(t, "T21", "declared field name", http1, sendOpts{method: http.MethodPost, path: "/api/articles", body: []byte(`{"title":"<isindex>"}`), headers: json})
	assertNotDelivered(t, o, http.StatusForbidden)
	if !hasTarget(eventFor(t, o), "ARGS:json.title") {
		t.Fatal("declared field json.title not named in the event")
	}
	o = runOnBudget(t, "T21", "undeclared field name", http1, sendOpts{method: http.MethodPost, path: "/api/articles", body: []byte("content=%3Cisindex%3E")})
	assertNotDelivered(t, o, http.StatusForbidden)
	ev := eventFor(t, o)
	if hasTarget(ev, "ARGS:content") || !hasTarget(ev, "ARGS:*") {
		t.Fatalf("undeclared field not masked: %v", ev["matched_rules"])
	}
}

func hasTarget(ev map[string]any, name string) bool {
	for _, m := range ev["matched_rules"].([]any) {
		if m.(map[string]any)["target_name"] == name {
			return true
		}
	}
	return false
}
