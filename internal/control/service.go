package control

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"time"

	"github.com/polynomeer/gatewhale/internal/bundle"
	"github.com/polynomeer/gatewhale/internal/policy"
	"github.com/polynomeer/gatewhale/internal/routing"
	"github.com/polynomeer/gatewhale/internal/storage"
)

// IdempotencyTTL is how long an Idempotency-Key is remembered (docs/07).
const IdempotencyTTL = 24 * time.Hour

// Errors the API maps to problem responses (docs/07 section 3).
var (
	// ErrNotFound is 404: missing, or not visible to the caller.
	ErrNotFound = errors.New("control: not found")
	// ErrIdempotencyConflict is 409: the key was used for another request.
	ErrIdempotencyConflict = errors.New("control: idempotency key reused with a different request")
	// ErrConflict is 409: the change conflicts with existing state.
	ErrConflict = errors.New("control: conflict")
)

// ConflictError is a 409 with a fixed public reason; database constraint
// names never reach callers.
type ConflictError struct{ Reason string }

func (e *ConflictError) Error() string { return "control: conflict: " + e.Reason }

// Is makes errors.Is(err, ErrConflict) hold for every ConflictError.
func (e *ConflictError) Is(target error) bool { return target == ErrConflict }

var conflictReasons = map[string]string{
	"sites_hostname_key":                      "hostname already registered",
	"routes_site_id_path_type_path_value_key": "route already registered",
	"policies_route_id_key":                   "route already has a policy",
	"one_running_deployment_per_policy":       "a deployment of this policy is in progress",
}

var uuidPattern = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

// idempotencyKey is 16 to 128 printable ASCII characters without spaces
// (specs/openapi.yaml IdempotencyKey); header values reach the database,
// which needs valid UTF-8.
var idempotencyKey = regexp.MustCompile(`^[\x21-\x7e]{16,128}$`)

// ValidationError is 422. Problems carry field paths and codes only.
type ValidationError struct{ Problems []string }

func (e *ValidationError) Error() string {
	return fmt.Sprintf("control: invalid input: %v", e.Problems)
}

// Actor is the authenticated caller. Role checks are added in S3-07.
type Actor struct {
	Subject   string
	RequestID string
}

// Service implements the management use cases. Every use case commits its
// change, its audit record, and its idempotency record in one transaction.
type Service struct {
	store     *storage.Store
	now       func() time.Time
	engine    policy.EngineFactory // compiles policies during validation
	cursorKey []byte               // signs page cursors
	signer    *bundle.Signer       // signs deployment bundles
	rollout   RolloutConfig
}

// NewService returns a service over store.
func NewService(store *storage.Store) *Service {
	return &Service{store: store, now: time.Now, rollout: DefaultRollout}
}

// SiteInput creates a site with its initial routes (POST /v1/sites).
type SiteInput struct {
	Name            string       `json:"name"`
	Hostname        string       `json:"hostname"`
	ProxyGeneration int64        `json:"proxy_generation"`
	Routes          []RouteInput `json:"routes"`
	Reason          string       `json:"reason"`
}

// RouteInput is one route of a new site.
type RouteInput struct {
	PathType  string `json:"path_type"`
	PathValue string `json:"path_value"`
	OriginRef string `json:"origin_ref"`
}

// Site is a created site.
type Site struct {
	ID       string  `json:"id"`
	Hostname string  `json:"hostname"`
	Routes   []Route `json:"routes"`
}

// Route is a created route.
type Route struct {
	ID        string `json:"id"`
	PathType  string `json:"path_type"`
	PathValue string `json:"path_value"`
}

// CreateSite validates the hostname and routes with internal/routing and
// stores them.
func (s *Service) CreateSite(ctx context.Context, a Actor, key string, in SiteInput) (Site, error) {
	var out Site
	if in.Name == "" || len(in.Name) > 100 || in.ProxyGeneration < 1 || len(in.Reason) < 10 || len(in.Reason) > 1000 || len(in.Routes) == 0 || len(in.Routes) > 100 ||
		hasControl(in.Name, in.Reason) {
		return out, &ValidationError{Problems: []string{"name, proxy_generation, routes, or reason out of range"}}
	}
	siteID := storage.NewID()
	routes := make([]routing.Route, len(in.Routes))
	for i, r := range in.Routes {
		if r.OriginRef == "" || len(r.OriginRef) > 128 || hasControl(r.OriginRef) {
			return out, &ValidationError{Problems: []string{fmt.Sprintf("routes[%d].origin_ref out of range", i)}}
		}
		routes[i] = routing.Route{ID: storage.NewID(), Type: routing.PathType(r.PathType), Value: r.PathValue}
	}
	if _, err := routing.NewTable([]routing.Site{{ID: siteID, Hostname: in.Hostname, Routes: routes}}); err != nil {
		return out, &ValidationError{Problems: []string{"hostname or routes: " + err.Error()}}
	}
	err := s.idempotent(ctx, a, key, "POST", "/v1/sites", in, &out, 201, func(tx *storage.Tx) (any, error) {
		if err := tx.InsertSite(ctx, siteID, in.Name, in.Hostname, in.ProxyGeneration); err != nil {
			return nil, conflictOn(err)
		}
		// The creator owns the new site; further roles are operational
		// configuration (docs/07 section 1).
		if err := tx.InsertMembership(ctx, siteID, a.Subject, "owner"); err != nil {
			return nil, err
		}
		site := Site{ID: siteID, Hostname: in.Hostname}
		for i, r := range routes {
			if err := tx.InsertRoute(ctx, r.ID, siteID, string(r.Type), r.Value, in.Routes[i].OriginRef); err != nil {
				return nil, conflictOn(err)
			}
			site.Routes = append(site.Routes, Route{ID: r.ID, PathType: string(r.Type), PathValue: r.Value})
		}
		return site, s.audit(ctx, tx, a, &siteID, "site.create", siteID, map[string]any{"hostname": in.Hostname, "routes": len(routes), "reason": in.Reason})
	})
	return out, err
}

// PolicyInput creates a policy for one route of a site.
type PolicyInput struct {
	RouteID string `json:"route_id"`
	Name    string `json:"name"`
	Reason  string `json:"reason"`
}

// Policy is a created policy.
type Policy struct {
	ID      string `json:"id"`
	SiteID  string `json:"site_id"`
	RouteID string `json:"route_id"`
}

// CreatePolicy stores a policy for a route that belongs to siteID.
func (s *Service) CreatePolicy(ctx context.Context, a Actor, key, siteID string, in PolicyInput) (Policy, error) {
	var out Policy
	if !uuidPattern.MatchString(siteID) || !uuidPattern.MatchString(in.RouteID) {
		// Malformed IDs name nothing; they never reach the database.
		return out, ErrNotFound
	}
	if in.Name == "" || len(in.Name) > 100 || len(in.Reason) < 10 || len(in.Reason) > 1000 || hasControl(in.Name, in.Reason) {
		return out, &ValidationError{Problems: []string{"name or reason out of range"}}
	}
	id := storage.NewID()
	err := s.idempotent(ctx, a, key, "POST", "/v1/sites/"+siteID+"/policies", in, &out, 201, func(tx *storage.Tx) (any, error) {
		owner, err := tx.RouteSite(ctx, in.RouteID)
		if errors.Is(err, storage.ErrNotFound) || (err == nil && owner != siteID) {
			// A route of another site is reported as missing (docs/07).
			return nil, ErrNotFound
		}
		if err != nil {
			return nil, err
		}
		if err := tx.InsertPolicy(ctx, id, siteID, in.RouteID, in.Name); err != nil {
			return nil, conflictOn(err)
		}
		return Policy{ID: id, SiteID: siteID, RouteID: in.RouteID},
			s.audit(ctx, tx, a, &siteID, "policy.create", id, map[string]any{"route_id": in.RouteID, "reason": in.Reason})
	})
	return out, err
}

// VersionInput creates a policy version (POST /v1/policies/{id}/versions).
type VersionInput struct {
	Content json.RawMessage `json:"content"`
	Reason  string          `json:"reason"`
}

// Version is a created, immutable policy version.
type Version struct {
	ID          string `json:"id"`
	PolicyID    string `json:"policy_id"`
	VersionNo   int64  `json:"version_no"`
	ContentHash string `json:"content_hash"`
}

// CreateVersion validates the content completely (schema and semantics at
// the current time), checks that it names the policy's site and route, and
// stores the submitted and canonical bytes with the canonical hash.
func (s *Service) CreateVersion(ctx context.Context, a Actor, key, policyID string, in VersionInput) (Version, error) {
	var out Version
	if !uuidPattern.MatchString(policyID) {
		return out, ErrNotFound
	}
	if len(in.Reason) < 10 || len(in.Reason) > 1000 || hasControl(in.Reason) {
		return out, &ValidationError{Problems: []string{"reason out of range"}}
	}
	id := storage.NewID()
	// Content is validated inside the idempotent call: a replay of a request
	// already accepted returns its stored result even if an exception in the
	// content has expired since (docs/07 section 1).
	err := s.idempotent(ctx, a, key, "POST", "/v1/policies/"+policyID+"/versions", in, &out, 201, func(tx *storage.Tx) (any, error) {
		p, err := policy.Validate(in.Content, s.now())
		if err != nil {
			return nil, &ValidationError{Problems: []string{err.Error()}}
		}
		canonical, hash, err := policy.Canonical(in.Content)
		if err != nil {
			return nil, &ValidationError{Problems: []string{err.Error()}}
		}
		siteID, routeID, err := tx.PolicyScope(ctx, policyID)
		if errors.Is(err, storage.ErrNotFound) {
			return nil, ErrNotFound
		}
		if err != nil {
			return nil, err
		}
		if p.SiteID != siteID || p.RouteID != routeID {
			return nil, &ValidationError{Problems: []string{"content.site_id and content.route_id must name the policy's site and route"}}
		}
		no, err := tx.InsertVersion(ctx, id, policyID, siteID, in.Content, canonical, hash, a.Subject, in.Reason)
		if err != nil {
			return nil, err
		}
		return Version{ID: id, PolicyID: policyID, VersionNo: no, ContentHash: hash},
			s.audit(ctx, tx, a, &siteID, "policy_version.create", id, map[string]any{"policy_id": policyID, "version_no": no, "content_hash": hash, "reason": in.Reason})
	})
	return out, err
}

// idempotent runs do once per Idempotency-Key (docs/07 section 1). The same
// key with the same request returns the first result without running do;
// with a different request it is ErrIdempotencyConflict. The key record,
// the change, and its audit record commit together, so a failed request
// leaves no key behind and can be retried.
func (s *Service) idempotent(ctx context.Context, a Actor, key, method, path string, request any, out any, status int, do func(*storage.Tx) (any, error)) error {
	if !idempotencyKey.MatchString(key) {
		return &ValidationError{Problems: []string{"Idempotency-Key header is required: 16 to 128 printable ASCII characters"}}
	}
	if a.Subject == "" || a.RequestID == "" {
		// Unauthenticated calls must never share one key space.
		return errors.New("control: actor without subject or request id")
	}
	reqJSON, err := json.Marshal(request)
	if err != nil {
		return err
	}
	sum := sha256.Sum256(reqJSON)
	reqHash := hex.EncodeToString(sum[:])
	k := storage.IdemKey{Subject: a.Subject, Method: method, Path: path, Key: key}
	return s.store.InTx(ctx, func(tx *storage.Tx) error {
		prev, err := tx.ClaimIdempotency(ctx, k, reqHash, IdempotencyTTL)
		if err != nil {
			return err
		}
		if prev != nil {
			if prev.RequestHash != reqHash || !prev.Completed {
				return ErrIdempotencyConflict
			}
			return json.Unmarshal(prev.Response, out)
		}
		result, err := do(tx)
		if err != nil {
			return err
		}
		resp, err := json.Marshal(result)
		if err != nil {
			return err
		}
		if err := tx.CompleteIdempotency(ctx, k, status, resp); err != nil {
			return err
		}
		return json.Unmarshal(resp, out)
	})
}

func (s *Service) audit(ctx context.Context, tx *storage.Tx, a Actor, siteID *string, action, resourceID string, detail map[string]any) error {
	b, err := json.Marshal(detail)
	if err != nil {
		return err
	}
	return tx.Audit(ctx, siteID, a.Subject, action, resourceID, a.RequestID, b)
}

// hasControl reports control characters, including NUL, which PostgreSQL
// text columns refuse and which have no place in names and reasons.
func hasControl(values ...string) bool {
	for _, v := range values {
		for _, r := range v {
			if r < 0x20 || r == 0x7f {
				return true
			}
		}
	}
	return false
}

func conflictOn(err error) error {
	var dup *storage.ErrDuplicate
	if errors.As(err, &dup) {
		reason, ok := conflictReasons[dup.Constraint]
		if !ok {
			reason = "conflicts with existing data"
		}
		return &ConflictError{Reason: reason}
	}
	return err
}

// Role is a site role, ordered from least to most privileged (docs/07).
type Role int

const (
	RoleNone Role = iota
	RoleViewer
	RoleAnalyst
	RoleOperator
	RoleOwner
)

var roleNames = map[string]Role{"viewer": RoleViewer, "analyst": RoleAnalyst, "operator": RoleOperator, "owner": RoleOwner}

// SiteRole returns the actor's role on a site. Malformed or unknown sites
// give RoleNone, like a site the actor cannot see.
func (s *Service) SiteRole(ctx context.Context, a Actor, siteID string) (Role, error) {
	if !uuidPattern.MatchString(siteID) || a.Subject == "" {
		return RoleNone, nil
	}
	var r Role
	err := s.store.InTx(ctx, func(tx *storage.Tx) error {
		name, err := tx.SiteRole(ctx, a.Subject, siteID)
		r = roleNames[name]
		return err
	})
	return r, err
}

// PolicyRole returns the actor's role on the site of a policy; a missing or
// malformed policy gives RoleNone, like one the actor cannot see.
func (s *Service) PolicyRole(ctx context.Context, a Actor, policyID string) (Role, error) {
	if !uuidPattern.MatchString(policyID) || a.Subject == "" {
		return RoleNone, nil
	}
	var r Role
	err := s.store.InTx(ctx, func(tx *storage.Tx) error {
		name, err := tx.PolicyRole(ctx, a.Subject, policyID)
		r = roleNames[name]
		return err
	})
	return r, err
}

// PolicySite returns the site a policy belongs to, or ErrNotFound.
func (s *Service) PolicySite(ctx context.Context, policyID string) (string, error) {
	if !uuidPattern.MatchString(policyID) {
		return "", ErrNotFound
	}
	var site string
	err := s.store.InTx(ctx, func(tx *storage.Tx) error {
		var err error
		site, err = tx.PolicySite(ctx, policyID)
		if errors.Is(err, storage.ErrNotFound) {
			return ErrNotFound
		}
		return err
	})
	return site, err
}

// SiteView is a site as GET /v1/sites/{site_id} returns it.
type SiteView struct {
	ID              string      `json:"id"`
	Name            string      `json:"name"`
	Hostname        string      `json:"hostname"`
	ProxyGeneration int64       `json:"proxy_generation"`
	Routes          []RouteView `json:"routes"`
}

// RouteView is one route of a site view.
type RouteView struct {
	ID        string `json:"id"`
	SiteID    string `json:"site_id"`
	PathType  string `json:"path_type"`
	PathValue string `json:"path_value"`
	OriginRef string `json:"origin_ref"`
}

// GetSite returns a site and its routes, or ErrNotFound.
func (s *Service) GetSite(ctx context.Context, siteID string) (SiteView, error) {
	var v SiteView
	if !uuidPattern.MatchString(siteID) {
		return v, ErrNotFound
	}
	err := s.store.InTx(ctx, func(tx *storage.Tx) error {
		row, err := tx.GetSite(ctx, siteID)
		if errors.Is(err, storage.ErrNotFound) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		v = SiteView{ID: row.ID, Name: row.Name, Hostname: row.Hostname, ProxyGeneration: row.ProxyGeneration, Routes: []RouteView{}}
		for _, r := range row.Routes {
			v.Routes = append(v.Routes, RouteView{ID: r.ID, SiteID: row.ID, PathType: r.PathType, PathValue: r.PathValue, OriginRef: r.OriginRef})
		}
		return nil
	})
	return v, err
}
