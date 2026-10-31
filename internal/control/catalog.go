package control

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/polynomeer/gatewhale/internal/storage"
)

// Page is a newest-first page of a resource list.
type Page[T any] struct {
	Items      []T     `json:"items"`
	NextCursor *string `json:"next_cursor"`
}

// keyset turns a page request into a storage position. The cursor is
// signed and bound to the list kind and its scope, like the event cursors
// (docs/06 section 4).
func (s *Service) keyset(kind, scope, cursor string, limit int) (storage.Keyset, ListQuery, error) {
	if s.cursorKey == nil {
		return storage.Keyset{}, ListQuery{}, errors.New("control: no cursor key configured")
	}
	if limit == 0 {
		limit = DefaultPageSize
	}
	if limit < 1 || limit > MaxPageSize {
		return storage.Keyset{}, ListQuery{}, &ValidationError{Problems: []string{"limit must be 1 to 200"}}
	}
	q := ListQuery{SiteID: scope, Cursor: cursor}
	c, err := s.decodeCursor(kind, q)
	if err != nil {
		return storage.Keyset{}, q, err
	}
	k := storage.Keyset{Limit: limit + 1}
	if c != nil {
		k.BeforeTime, k.BeforeID = &c.Time, c.ID
	}
	return k, q, nil
}

// page trims the extra row fetched to detect a next page and signs the
// cursor for it.
func page[R any, T any](s *Service, kind string, q ListQuery, limit int, rows []R, at func(R) (time.Time, string), view func(R) T) (Page[T], error) {
	if limit == 0 {
		limit = DefaultPageSize
	}
	out := Page[T]{Items: []T{}}
	for i, r := range rows {
		if i == limit {
			t, id := at(rows[i-1])
			c, err := s.encodeCursor(kind, q, t, id)
			if err != nil {
				return out, err
			}
			out.NextCursor = &c
			break
		}
		out.Items = append(out.Items, view(r))
	}
	return out, nil
}

func notFound(err error) error {
	if errors.Is(err, storage.ErrNotFound) {
		return ErrNotFound
	}
	return err
}

func siteView(row storage.SiteRow) SiteView {
	v := SiteView{ID: row.ID, Name: row.Name, Hostname: row.Hostname, ProxyGeneration: row.ProxyGeneration, Routes: []RouteView{}, CreatedAt: row.CreatedAt.UTC()}
	for _, r := range row.Routes {
		v.Routes = append(v.Routes, RouteView{ID: r.ID, SiteID: row.ID, PathType: r.PathType, PathValue: r.PathValue, OriginRef: r.OriginRef})
	}
	return v
}

// ListSites returns the sites the actor has a role on.
func (s *Service) ListSites(ctx context.Context, a Actor, limit int, cursor string) (Page[SiteView], error) {
	k, q, err := s.keyset("sites", a.Subject, cursor, limit)
	if err != nil {
		return Page[SiteView]{}, err
	}
	var rows []storage.SiteRow
	if err := s.store.InTx(ctx, func(tx *storage.Tx) error {
		rows, err = tx.SitesFor(ctx, a.Subject, k)
		return err
	}); err != nil {
		return Page[SiteView]{}, err
	}
	return page(s, "sites", q, limit, rows, func(r storage.SiteRow) (time.Time, string) { return r.CreatedAt, r.ID }, siteView)
}

// PolicyView is a policy as the API returns it.
type PolicyView struct {
	ID        string    `json:"id"`
	SiteID    string    `json:"site_id"`
	RouteID   string    `json:"route_id"`
	Name      string    `json:"name"`
	CreatedAt time.Time `json:"created_at"`
}

func policyView(p storage.PolicyRow) PolicyView {
	return PolicyView{ID: p.ID, SiteID: p.SiteID, RouteID: p.RouteID, Name: p.Name, CreatedAt: p.CreatedAt.UTC()}
}

// ListPolicies returns a site's policies; the caller checks the role.
func (s *Service) ListPolicies(ctx context.Context, siteID string, limit int, cursor string) (Page[PolicyView], error) {
	if !uuidPattern.MatchString(siteID) {
		return Page[PolicyView]{}, ErrNotFound
	}
	k, q, err := s.keyset("policies", siteID, cursor, limit)
	if err != nil {
		return Page[PolicyView]{}, err
	}
	var rows []storage.PolicyRow
	if err := s.store.InTx(ctx, func(tx *storage.Tx) error {
		rows, err = tx.Policies(ctx, siteID, k)
		return err
	}); err != nil {
		return Page[PolicyView]{}, err
	}
	return page(s, "policies", q, limit, rows, func(r storage.PolicyRow) (time.Time, string) { return r.CreatedAt, r.ID }, policyView)
}

// GetPolicy returns a policy; the caller checks the role.
func (s *Service) GetPolicy(ctx context.Context, policyID string) (PolicyView, error) {
	if !uuidPattern.MatchString(policyID) {
		return PolicyView{}, ErrNotFound
	}
	var p storage.PolicyRow
	err := s.store.InTx(ctx, func(tx *storage.Tx) error {
		var err error
		p, err = tx.GetPolicy(ctx, policyID)
		return notFound(err)
	})
	return policyView(p), err
}

// VersionView is a stored version as the API returns it. Content is the
// stored JSON document (PostgreSQL may reorder keys and whitespace); the
// hash is over the canonical bytes.
type VersionView struct {
	ID          string          `json:"id"`
	SiteID      string          `json:"site_id"`
	PolicyID    string          `json:"policy_id"`
	VersionNo   int64           `json:"version_no"`
	Content     json.RawMessage `json:"content"`
	ContentHash string          `json:"content_hash"`
	CreatedAt   time.Time       `json:"created_at"`
	CreatedBy   string          `json:"created_by"`
}

func versionView(v storage.VersionDetail) VersionView {
	return VersionView{ID: v.ID, SiteID: v.SiteID, PolicyID: v.PolicyID, VersionNo: v.VersionNo, Content: json.RawMessage(v.Content),
		ContentHash: v.ContentHash, CreatedAt: v.CreatedAt.UTC(), CreatedBy: v.CreatedBy}
}

// ListVersions returns a policy's versions; the caller checks the role.
func (s *Service) ListVersions(ctx context.Context, policyID string, limit int, cursor string) (Page[VersionView], error) {
	if !uuidPattern.MatchString(policyID) {
		return Page[VersionView]{}, ErrNotFound
	}
	k, q, err := s.keyset("versions", policyID, cursor, limit)
	if err != nil {
		return Page[VersionView]{}, err
	}
	var rows []storage.VersionDetail
	if err := s.store.InTx(ctx, func(tx *storage.Tx) error {
		rows, err = tx.Versions(ctx, policyID, k)
		return err
	}); err != nil {
		return Page[VersionView]{}, err
	}
	return page(s, "versions", q, limit, rows, func(r storage.VersionDetail) (time.Time, string) { return r.CreatedAt, r.ID }, versionView)
}

// GetVersion returns a version; the caller checks the role.
func (s *Service) GetVersion(ctx context.Context, versionID string) (VersionView, error) {
	if !uuidPattern.MatchString(versionID) {
		return VersionView{}, ErrNotFound
	}
	var v storage.VersionDetail
	err := s.store.InTx(ctx, func(tx *storage.Tx) error {
		var err error
		v, err = tx.VersionDetailByID(ctx, versionID)
		return notFound(err)
	})
	return versionView(v), err
}

// NodeStatus is a node as the API returns it (Node), limited to the sites
// the actor can see.
type NodeStatus struct {
	ID              string           `json:"id"`
	Name            string           `json:"name"`
	ProxyGeneration int64            `json:"proxy_generation"`
	LastSeenAt      *time.Time       `json:"last_seen_at"`
	Ready           bool             `json:"ready"`
	AssignedSiteIDs []string         `json:"assigned_site_ids"`
	ActiveVersions  []ActiveSnapshot `json:"active_versions"`
	// Report is the node's last heartbeat report, null before the first
	// one. It is for display only.
	Report     *NodeReportView    `json:"report"`
	Deliveries []NodeDeliveryView `json:"deliveries"`
}

// ActiveSnapshot is one policy version a node acknowledged as active.
type ActiveSnapshot struct {
	PolicyID     string  `json:"policy_id"`
	VersionID    string  `json:"version_id"`
	ContentHash  string  `json:"content_hash"`
	BundleDigest *string `json:"bundle_digest"`
}

// NodeReportView is a node's last reported resources and running
// versions. Resources is null when the engine did not measure them.
type NodeReportView struct {
	ReportedAt time.Time                 `json:"reported_at"`
	Resources  *NodeResources            `json:"resources"`
	Versions   []storage.ReportedVersion `json:"versions"`
}

// NodeResources are the inspections running and waiting and the engine's
// memory as its memory limit measures it.
type NodeResources struct {
	ActiveJobs  int64 `json:"active_jobs"`
	QueueDepth  int64 `json:"queue_depth"`
	MemoryBytes int64 `json:"memory_bytes"`
}

// NodeDeliveryView is the node's place in the latest deployment of one
// policy: what it was asked to run, how far it got, and why it refused.
type NodeDeliveryView struct {
	PolicyID         string    `json:"policy_id"`
	SiteID           string    `json:"site_id"`
	DeploymentID     string    `json:"deployment_id"`
	DeploymentState  string    `json:"deployment_state"`
	DesiredVersionID string    `json:"desired_version_id"`
	ActiveVersionID  *string   `json:"active_version_id"`
	Phase            string    `json:"phase"`
	ReasonCode       *string   `json:"reason_code"`
	UpdatedAt        time.Time `json:"updated_at"`
}

// ListNodes returns the nodes of the sites where the actor is an operator
// or owner, or of every site for an install owner (all), optionally of one
// site the caller has checked the role on.
func (s *Service) ListNodes(ctx context.Context, a Actor, siteID string, all bool, limit int, cursor string) (Page[NodeStatus], error) {
	if siteID != "" && !uuidPattern.MatchString(siteID) {
		return Page[NodeStatus]{}, ErrNotFound
	}
	scope := a.Subject + "\x00" + siteID
	if all {
		scope += "\x00all"
	}
	k, q, err := s.keyset("nodes", scope, cursor, limit)
	if err != nil {
		return Page[NodeStatus]{}, err
	}
	var rows []storage.NodeRow
	if err := s.store.InTx(ctx, func(tx *storage.Tx) error {
		rows, err = tx.NodesFor(ctx, a.Subject, siteID, all, k)
		return err
	}); err != nil {
		return Page[NodeStatus]{}, err
	}
	return page(s, "nodes", q, limit, rows, func(r storage.NodeRow) (time.Time, string) { return r.CreatedAt, r.ID }, func(n storage.NodeRow) NodeStatus {
		v := NodeStatus{ID: n.ID, Name: n.Name, ProxyGeneration: n.ProxyGeneration, Ready: n.Ready, AssignedSiteIDs: n.SiteIDs, ActiveVersions: []ActiveSnapshot{},
			Deliveries: []NodeDeliveryView{}}
		if r := n.Report; r != nil {
			v.Report = &NodeReportView{ReportedAt: r.ReportedAt.UTC(), Versions: r.Versions}
			if res := r.Resources; res != nil {
				v.Report.Resources = &NodeResources{ActiveJobs: res.ActiveJobs, QueueDepth: res.QueueDepth, MemoryBytes: res.MemoryBytes}
			}
		}
		for _, d := range n.Deliveries {
			v.Deliveries = append(v.Deliveries, NodeDeliveryView{PolicyID: d.PolicyID, SiteID: d.SiteID, DeploymentID: d.DeploymentID, DeploymentState: d.DeploymentState,
				DesiredVersionID: d.DesiredVersionID, ActiveVersionID: d.ActiveVersionID, Phase: d.Phase, ReasonCode: d.ReasonCode, UpdatedAt: d.UpdatedAt.UTC()})
		}
		if n.LastSeenAt != nil {
			t := n.LastSeenAt.UTC()
			v.LastSeenAt = &t
		}
		for _, p := range n.Active {
			v.ActiveVersions = append(v.ActiveVersions, ActiveSnapshot{PolicyID: p.PolicyID, VersionID: p.VersionID, ContentHash: p.ContentHash, BundleDigest: p.BundleDigest})
		}
		return v
	})
}

// ListDeployments returns a site's deployments, optionally of one policy;
// the caller checks the role on the site.
func (s *Service) ListDeployments(ctx context.Context, siteID, policyID string, limit int, cursor string) (Page[DeploymentView], error) {
	if !uuidPattern.MatchString(siteID) || (policyID != "" && !uuidPattern.MatchString(policyID)) {
		return Page[DeploymentView]{}, ErrNotFound
	}
	k, q, err := s.keyset("deployments", siteID+"\x00"+policyID, cursor, limit)
	if err != nil {
		return Page[DeploymentView]{}, err
	}
	var rows []storage.DeploymentRow
	if err := s.store.InTx(ctx, func(tx *storage.Tx) error {
		rows, err = tx.Deployments(ctx, siteID, policyID, k)
		return err
	}); err != nil {
		return Page[DeploymentView]{}, err
	}
	return page(s, "deployments", q, limit, rows, func(r storage.DeploymentRow) (time.Time, string) { return r.CreatedAt, r.ID }, deploymentView)
}
