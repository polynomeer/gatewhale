// Package api serves the management API (docs/07, specs/openapi.yaml): it
// authenticates every request with an OIDC bearer token, checks the
// caller's site role, runs the control use cases, and reports every failure
// as application/problem+json without internal detail.
package api

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"

	"github.com/polynomeer/gatewhale/internal/control"
)

// maxBodyBytes bounds a management request body. Policy documents are far
// smaller.
const maxBodyBytes = 1 << 20

// Authenticator verifies a bearer token and returns its subject.
type Authenticator interface {
	Subject(ctx context.Context, rawToken string) (string, error)
}

// OIDC verifies bearer tokens with go-oidc (ADR016): signature against the
// issuer's keys, issuer, audience, and expiry.
type OIDC struct{ Verifier *oidc.IDTokenVerifier }

// Subject verifies rawToken and returns its non-empty subject.
func (o OIDC) Subject(ctx context.Context, rawToken string) (string, error) {
	tok, err := o.Verifier.Verify(ctx, rawToken)
	if err != nil {
		return "", err
	}
	if tok.Subject == "" {
		return "", errors.New("api: token without subject")
	}
	return tok.Subject, nil
}

// Server is the management API handler.
type Server struct {
	svc    *control.Service
	auth   Authenticator
	owners map[string]bool
	log    *slog.Logger
}

// NewServer returns a server. installOwners are the subjects that may
// create sites (docs/07 section 2).
func NewServer(svc *control.Service, auth Authenticator, installOwners []string, log *slog.Logger) *Server {
	owners := map[string]bool{}
	for _, o := range installOwners {
		if o != "" {
			owners[o] = true
		}
	}
	return &Server{svc: svc, auth: auth, owners: owners, log: log}
}

type ctxKey struct{}

// Handler returns the routed, authenticated handler.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/sites", s.listSites)
	mux.HandleFunc("POST /v1/sites", s.createSite)
	mux.HandleFunc("GET /v1/sites/{site_id}/policies", s.listPolicies)
	mux.HandleFunc("GET /v1/sites/{site_id}/traffic", s.siteTraffic)
	mux.HandleFunc("GET /v1/sites/{site_id}/event-collection", s.siteEventCollection)
	mux.HandleFunc("GET /v1/policies/{policy_id}", s.getPolicy)
	mux.HandleFunc("GET /v1/policies/{policy_id}/versions", s.listVersions)
	mux.HandleFunc("GET /v1/policy-versions/{version_id}", s.getVersion)
	mux.HandleFunc("GET /v1/nodes", s.listNodes)
	mux.HandleFunc("GET /v1/deployments", s.listDeployments)
	mux.HandleFunc("GET /v1/sites/{site_id}", s.getSite)
	mux.HandleFunc("POST /v1/sites/{site_id}/policies", s.createPolicy)
	mux.HandleFunc("POST /v1/policies/{policy_id}/versions", s.createVersion)
	mux.HandleFunc("POST /v1/policy-versions/{version_id}/validations", s.requestValidation)
	mux.HandleFunc("GET /v1/validations/{validation_id}", s.getValidation)
	mux.HandleFunc("POST /v1/deployments", s.createDeployment)
	mux.HandleFunc("GET /v1/deployments/{deployment_id}", s.getDeployment)
	mux.HandleFunc("POST /v1/deployments/{deployment_id}/rollback", s.createRollback)
	mux.HandleFunc("GET /v1/security-events", s.listSecurityEvents)
	mux.HandleFunc("GET /v1/audit-events", s.listAuditEvents)
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		s.problem(w, r, http.StatusNotFound, "not_found", "Not found", "")
	})
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		a := control.Actor{RequestID: newRequestID()}
		r = r.WithContext(context.WithValue(r.Context(), ctxKey{}, &a))
		// The scheme name is case-insensitive (RFC 9110 section 11.1).
		scheme, raw, ok := strings.Cut(r.Header.Get("Authorization"), " ")
		if !ok || !strings.EqualFold(scheme, "Bearer") || raw == "" || strings.ContainsAny(raw, " ,") || len(r.Header.Values("Authorization")) != 1 {
			s.unauthorized(w, r)
			return
		}
		sub, err := s.auth.Subject(r.Context(), raw)
		if err != nil {
			// The reason is not returned: it would help token forgery.
			s.log.LogAttrs(r.Context(), slog.LevelInfo, "bearer token rejected", slog.String("request_id", a.RequestID))
			s.unauthorized(w, r)
			return
		}
		a.Subject = sub
		mux.ServeHTTP(w, r)
	})
}

func actor(r *http.Request) control.Actor { return *r.Context().Value(ctxKey{}).(*control.Actor) }

func (s *Server) createSite(w http.ResponseWriter, r *http.Request) {
	a := actor(r)
	if !s.owners[a.Subject] {
		s.problem(w, r, http.StatusForbidden, "forbidden", "Only installation owners create sites", "")
		return
	}
	var in control.SiteInput
	if !s.decode(w, r, &in) {
		return
	}
	site, err := s.svc.CreateSite(r.Context(), a, r.Header.Get("Idempotency-Key"), in)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	s.created(w, "/v1/sites/"+site.ID, site)
}

func (s *Server) getSite(w http.ResponseWriter, r *http.Request) {
	siteID := r.PathValue("site_id")
	if !s.allowed(w, r, siteID, control.RoleViewer) {
		return
	}
	v, err := s.svc.GetSite(r.Context(), siteID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, v)
}

func (s *Server) createPolicy(w http.ResponseWriter, r *http.Request) {
	siteID := r.PathValue("site_id")
	if !s.allowed(w, r, siteID, control.RoleOperator) {
		return
	}
	var in control.PolicyInput
	if !s.decode(w, r, &in) {
		return
	}
	p, err := s.svc.CreatePolicy(r.Context(), actor(r), r.Header.Get("Idempotency-Key"), siteID, in)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	s.created(w, "/v1/policies/"+p.ID, p)
}

func (s *Server) createVersion(w http.ResponseWriter, r *http.Request) {
	policyID := r.PathValue("policy_id")
	role, err := s.svc.PolicyRole(r.Context(), actor(r), policyID)
	if !s.permit(w, r, role, err, control.RoleOperator) {
		return
	}
	var in control.VersionInput
	if !s.decode(w, r, &in) {
		return
	}
	v, err := s.svc.CreateVersion(r.Context(), actor(r), r.Header.Get("Idempotency-Key"), policyID, in)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	s.created(w, "/v1/policy-versions/"+v.ID, v)
}

func (s *Server) requestValidation(w http.ResponseWriter, r *http.Request) {
	versionID := r.PathValue("version_id")
	role, err := s.svc.ResourceRole(r.Context(), actor(r), "version", versionID)
	if !s.permit(w, r, role, err, control.RoleOperator) {
		return
	}
	var in control.ValidationInput
	if !s.decode(w, r, &in) {
		return
	}
	v, err := s.svc.RequestValidation(r.Context(), actor(r), r.Header.Get("Idempotency-Key"), versionID, in)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	s.accepted(w, "/v1/validations/"+v.ID, v)
}

func (s *Server) getValidation(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("validation_id")
	role, err := s.svc.ResourceRole(r.Context(), actor(r), "validation", id)
	if !s.permit(w, r, role, err, control.RoleViewer) {
		return
	}
	v, err := s.svc.GetValidation(r.Context(), id)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, v)
}

func (s *Server) createDeployment(w http.ResponseWriter, r *http.Request) {
	var in control.DeploymentInput
	if !s.decode(w, r, &in) {
		return
	}
	if !s.allowed(w, r, in.SiteID, control.RoleOperator) {
		return
	}
	d, err := s.svc.CreateDeployment(r.Context(), actor(r), r.Header.Get("Idempotency-Key"), in)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	s.accepted(w, "/v1/deployments/"+d.ID, d)
}

func (s *Server) getDeployment(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("deployment_id")
	role, err := s.svc.ResourceRole(r.Context(), actor(r), "deployment", id)
	if !s.permit(w, r, role, err, control.RoleViewer) {
		return
	}
	d, err := s.svc.GetDeployment(r.Context(), id)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, d)
}

// listQuery reads the shared query parameters of the list endpoints.
func (s *Server) listQuery(w http.ResponseWriter, r *http.Request) (control.ListQuery, bool) {
	v := r.URL.Query()
	q := control.ListQuery{SiteID: v.Get("site_id"), Decision: v.Get("decision"), Cursor: v.Get("cursor")}
	var err error
	if q.From, err = time.Parse(time.RFC3339, v.Get("from")); err != nil {
		s.problem(w, r, http.StatusBadRequest, "malformed_query", "from must be an RFC 3339 time", "")
		return q, false
	}
	if q.To, err = time.Parse(time.RFC3339, v.Get("to")); err != nil {
		s.problem(w, r, http.StatusBadRequest, "malformed_query", "to must be an RFC 3339 time", "")
		return q, false
	}
	if l := v.Get("limit"); l != "" {
		if q.Limit, err = strconv.Atoi(l); err != nil || q.Limit < 1 || q.Limit > control.MaxPageSize {
			s.problem(w, r, http.StatusBadRequest, "malformed_query", "limit must be 1 to 200", "")
			return q, false
		}
	}
	switch q.Decision {
	case "", "allow", "block", "error", "cancelled":
	default:
		s.problem(w, r, http.StatusBadRequest, "malformed_query", "decision must be allow, block, error, or cancelled", "")
		return q, false
	}
	return q, true
}

func (s *Server) listSecurityEvents(w http.ResponseWriter, r *http.Request) {
	q, ok := s.listQuery(w, r)
	if !ok || !s.allowed(w, r, q.SiteID, control.RoleViewer) {
		return
	}
	page, err := s.svc.ListSecurityEvents(r.Context(), q)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, page)
}

func (s *Server) listAuditEvents(w http.ResponseWriter, r *http.Request) {
	q, ok := s.listQuery(w, r)
	if !ok || !s.allowed(w, r, q.SiteID, control.RoleOperator) {
		return
	}
	page, err := s.svc.ListAuditEvents(r.Context(), q)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, page)
}

func (s *Server) createRollback(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("deployment_id")
	role, err := s.svc.ResourceRole(r.Context(), actor(r), "deployment", id)
	if !s.permit(w, r, role, err, control.RoleOperator) {
		return
	}
	var in control.RollbackInput
	if !s.decode(w, r, &in) {
		return
	}
	d, err := s.svc.CreateRollback(r.Context(), actor(r), r.Header.Get("Idempotency-Key"), id, in)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	s.accepted(w, "/v1/deployments/"+d.ID, d)
}

// accepted answers 202: the work was queued, not done (docs/07 section 2).
// pageParams reads limit and cursor; both are optional.
func (s *Server) pageParams(w http.ResponseWriter, r *http.Request) (int, string, bool) {
	v := r.URL.Query()
	limit := 0
	if l := v.Get("limit"); l != "" {
		var err error
		if limit, err = strconv.Atoi(l); err != nil || limit < 1 || limit > control.MaxPageSize {
			s.problem(w, r, http.StatusBadRequest, "malformed_query", "limit must be 1 to 200", "")
			return 0, "", false
		}
	}
	if len(v.Get("cursor")) > 4096 {
		s.problem(w, r, http.StatusBadRequest, "malformed_query", "cursor is too long", "")
		return 0, "", false
	}
	return limit, v.Get("cursor"), true
}

func (s *Server) listSites(w http.ResponseWriter, r *http.Request) {
	limit, cursor, ok := s.pageParams(w, r)
	if !ok {
		return
	}
	// Only sites the caller has a role on are listed.
	p, err := s.svc.ListSites(r.Context(), actor(r), limit, cursor)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, p)
}

func (s *Server) listPolicies(w http.ResponseWriter, r *http.Request) {
	siteID := r.PathValue("site_id")
	limit, cursor, ok := s.pageParams(w, r)
	if !ok || !s.allowed(w, r, siteID, control.RoleViewer) {
		return
	}
	p, err := s.svc.ListPolicies(r.Context(), siteID, limit, cursor)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, p)
}

// siteTraffic returns the site's request outcomes from heartbeat counters
// (ADR027); the bucket defaults to hour.
func (s *Server) siteTraffic(w http.ResponseWriter, r *http.Request) {
	siteID := r.PathValue("site_id")
	v := r.URL.Query()
	from, err := time.Parse(time.RFC3339, v.Get("from"))
	if err != nil {
		s.problem(w, r, http.StatusBadRequest, "malformed_query", "from must be an RFC 3339 time", "")
		return
	}
	to, err := time.Parse(time.RFC3339, v.Get("to"))
	if err != nil {
		s.problem(w, r, http.StatusBadRequest, "malformed_query", "to must be an RFC 3339 time", "")
		return
	}
	bucket := v.Get("bucket")
	if bucket == "" {
		bucket = "hour"
	}
	if bucket != "hour" && bucket != "minute" {
		s.problem(w, r, http.StatusBadRequest, "malformed_query", "bucket must be minute or hour", "")
		return
	}
	if !s.allowed(w, r, siteID, control.RoleViewer) {
		return
	}
	sum, err := s.svc.SiteTraffic(r.Context(), siteID, from, to, bucket)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, sum)
}

func (s *Server) siteEventCollection(w http.ResponseWriter, r *http.Request) {
	siteID := r.PathValue("site_id")
	if !s.allowed(w, r, siteID, control.RoleViewer) {
		return
	}
	c, err := s.svc.SiteEventCollection(r.Context(), siteID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, c)
}

func (s *Server) getPolicy(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("policy_id")
	role, err := s.svc.PolicyRole(r.Context(), actor(r), id)
	if !s.permit(w, r, role, err, control.RoleViewer) {
		return
	}
	p, err := s.svc.GetPolicy(r.Context(), id)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, p)
}

func (s *Server) listVersions(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("policy_id")
	limit, cursor, ok := s.pageParams(w, r)
	if !ok {
		return
	}
	role, err := s.svc.PolicyRole(r.Context(), actor(r), id)
	if !s.permit(w, r, role, err, control.RoleViewer) {
		return
	}
	p, err := s.svc.ListVersions(r.Context(), id, limit, cursor)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, p)
}

func (s *Server) getVersion(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("version_id")
	role, err := s.svc.ResourceRole(r.Context(), actor(r), "version", id)
	if !s.permit(w, r, role, err, control.RoleViewer) {
		return
	}
	v, err := s.svc.GetVersion(r.Context(), id)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, v)
}

func (s *Server) listNodes(w http.ResponseWriter, r *http.Request) {
	limit, cursor, ok := s.pageParams(w, r)
	if !ok {
		return
	}
	// Install owners see every node; others the nodes of sites where they
	// are operators, each node showing only those sites and their
	// policies (docs/07 section 2).
	all := s.owners[actor(r).Subject]
	siteID := r.URL.Query().Get("site_id")
	if siteID != "" && !all && !s.allowed(w, r, siteID, control.RoleOperator) {
		return
	}
	p, err := s.svc.ListNodes(r.Context(), actor(r), siteID, all, limit, cursor)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, p)
}

func (s *Server) listDeployments(w http.ResponseWriter, r *http.Request) {
	limit, cursor, ok := s.pageParams(w, r)
	if !ok {
		return
	}
	v := r.URL.Query()
	siteID, policyID := v.Get("site_id"), v.Get("policy_id")
	if !s.allowed(w, r, siteID, control.RoleViewer) {
		return
	}
	if policyID != "" {
		// A policy of another site is answered like a missing one.
		if ps, err := s.svc.PolicySite(r.Context(), policyID); err != nil || ps != siteID {
			s.problem(w, r, http.StatusNotFound, "not_found", "Not found", "")
			return
		}
	}
	p, err := s.svc.ListDeployments(r.Context(), siteID, policyID, limit, cursor)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, p)
}

func (s *Server) accepted(w http.ResponseWriter, location string, v any) {
	w.Header().Set("Location", location)
	writeJSON(w, http.StatusAccepted, v)
}

// allowed checks the caller's role on a site. Without any role the site is
// reported as missing, so its existence is not revealed (docs/07 section 1);
// with a lower role the request is forbidden.
func (s *Server) allowed(w http.ResponseWriter, r *http.Request, siteID string, need control.Role) bool {
	role, err := s.svc.SiteRole(r.Context(), actor(r), siteID)
	return s.permit(w, r, role, err, need)
}

func (s *Server) permit(w http.ResponseWriter, r *http.Request, role control.Role, err error, need control.Role) bool {
	switch {
	case err != nil:
		s.fail(w, r, err)
		return false
	case role == control.RoleNone:
		s.problem(w, r, http.StatusNotFound, "not_found", "Not found", "")
		return false
	case role < need:
		s.problem(w, r, http.StatusForbidden, "forbidden", "The caller's site role does not allow this", "")
		return false
	}
	return true
}

// decode reads one JSON object with no unknown fields and no trailing data.
func (s *Server) decode(w http.ResponseWriter, r *http.Request, v any) bool {
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxBodyBytes))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		s.problem(w, r, http.StatusBadRequest, "malformed_json", "The request body is not the expected JSON object", "")
		return false
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		s.problem(w, r, http.StatusBadRequest, "malformed_json", "The request body has data after the JSON object", "")
		return false
	}
	return true
}

func (s *Server) created(w http.ResponseWriter, location string, v any) {
	w.Header().Set("Location", location)
	writeJSON(w, http.StatusCreated, v)
}

// fail maps a use case error to a problem. Unknown errors become a generic
// 500; their text stays in the diagnostic log with the request ID.
func (s *Server) fail(w http.ResponseWriter, r *http.Request, err error) {
	var ve *control.ValidationError
	var ce *control.ConflictError
	switch {
	case errors.Is(err, control.ErrNotFound):
		s.problem(w, r, http.StatusNotFound, "not_found", "Not found", "")
	case errors.As(err, &ve):
		s.validationProblem(w, r, ve)
	case errors.Is(err, control.ErrBadCursor):
		s.problem(w, r, http.StatusBadRequest, "invalid_cursor", "The cursor was not issued for this query", "")
	case errors.Is(err, control.ErrIdempotencyConflict):
		s.problem(w, r, http.StatusConflict, "idempotency_conflict", "The Idempotency-Key was used for a different request", "")
	case errors.As(err, &ce):
		s.problem(w, r, http.StatusConflict, "conflict", "The change conflicts with existing data", ce.Reason)
	default:
		s.log.LogAttrs(r.Context(), slog.LevelError, "management request failed",
			slog.String("request_id", actor(r).RequestID), slog.String("error", err.Error()))
		s.problem(w, r, http.StatusInternalServerError, "internal", "The request could not be completed", "")
	}
}

// Problem is the application/problem+json body (specs/openapi.yaml).
type Problem struct {
	Type             string            `json:"type"`
	Title            string            `json:"title"`
	Status           int               `json:"status"`
	Code             string            `json:"code"`
	Detail           string            `json:"detail,omitempty"`
	RequestID        string            `json:"request_id"`
	ValidationErrors []ValidationIssue `json:"validation_errors,omitempty"`
}

// ValidationIssue is one public validation error: a field path and code.
type ValidationIssue struct {
	Path string `json:"path"`
	Code string `json:"code"`
}

func (s *Server) problem(w http.ResponseWriter, r *http.Request, status int, code, title, detail string) {
	writeProblem(w, Problem{Type: "https://gatewhale.example/problems/" + code, Title: title, Status: status, Code: code,
		Detail: detail, RequestID: actor(r).RequestID})
}

func (s *Server) validationProblem(w http.ResponseWriter, r *http.Request, ve *control.ValidationError) {
	p := Problem{Type: "https://gatewhale.example/problems/validation_failed", Title: "The request failed validation",
		Status: http.StatusUnprocessableEntity, Code: "validation_failed", RequestID: actor(r).RequestID}
	// Validation messages name fields and rules only, never submitted
	// values (internal/policy, internal/routing, internal/control). Field
	// paths are not yet itemized; every issue points at the body.
	for i, msg := range ve.Problems {
		if i == 100 {
			break
		}
		p.ValidationErrors = append(p.ValidationErrors, ValidationIssue{Path: "body", Code: "invalid"})
		if i == 0 {
			p.Detail = msg
		}
	}
	writeProblem(w, p)
}

func (s *Server) unauthorized(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("WWW-Authenticate", `Bearer error="invalid_token"`)
	s.problem(w, r, http.StatusUnauthorized, "unauthorized", "A valid bearer token is required", "")
}

func writeProblem(w http.ResponseWriter, p Problem) {
	w.Header().Set("Content-Type", "application/problem+json")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(p.Status)
	json.NewEncoder(w).Encode(p)
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(v)
}

func newRequestID() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic("api: crypto/rand failed: " + err.Error())
	}
	return hex.EncodeToString(b[:])
}

// KeyFetchLimiter lets each URL be fetched at most once per MinInterval.
// go-oidc refetches the issuer's keys whenever a signature does not verify
// against the cached ones, so without a limit every forged token would
// cause a key download (ADR016). A throttled fetch fails, the token is
// refused, and a rotated key is picked up within MinInterval.
type KeyFetchLimiter struct {
	Base        http.RoundTripper
	MinInterval time.Duration

	mu   sync.Mutex
	last map[string]time.Time
}

var errKeyFetchThrottled = errors.New("api: key fetch throttled")

// RoundTrip implements http.RoundTripper.
func (l *KeyFetchLimiter) RoundTrip(req *http.Request) (*http.Response, error) {
	url := req.URL.Scheme + "://" + req.URL.Host + req.URL.Path
	now := time.Now()
	l.mu.Lock()
	if l.last == nil {
		l.last = map[string]time.Time{}
	}
	if t, ok := l.last[url]; ok && now.Sub(t) < l.MinInterval {
		l.mu.Unlock()
		return nil, errKeyFetchThrottled
	}
	l.last[url] = now
	l.mu.Unlock()
	base := l.Base
	if base == nil {
		base = http.DefaultTransport
	}
	return base.RoundTrip(req)
}
