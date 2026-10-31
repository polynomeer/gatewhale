package storage

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
)

// Keyset is a newest-first page position: rows strictly before
// (BeforeTime, BeforeID) when BeforeTime is set.
type Keyset struct {
	BeforeTime *time.Time
	BeforeID   string
	Limit      int
}

func (k Keyset) args() (any, any) {
	if k.BeforeTime == nil {
		return nil, nil
	}
	return *k.BeforeTime, k.BeforeID
}

// keysetWhere is the newest-first page condition on created_at and id for
// the two parameters at positions a and b.
func keysetWhere(table, a, b string) string {
	return `($` + a + `::timestamptz IS NULL OR (` + table + `.created_at, ` + table + `.id) < ($` + a + `::timestamptz, $` + b + `::uuid))`
}

// SitesFor returns the sites the subject has any role on, newest first.
func (t *Tx) SitesFor(ctx context.Context, subject string, k Keyset) ([]SiteRow, error) {
	bt, bi := k.args()
	rows, err := t.tx.Query(ctx, `SELECT sites.id FROM sites JOIN site_memberships m ON m.site_id = sites.id AND m.subject = $1
		WHERE `+keysetWhere("sites", "2", "3")+` ORDER BY sites.created_at DESC, sites.id DESC LIMIT $4`, subject, bt, bi, k.Limit)
	if err != nil {
		return nil, mapErr(err)
	}
	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return nil, mapErr(err)
		}
		ids = append(ids, id)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, mapErr(err)
	}
	out := make([]SiteRow, 0, len(ids))
	for _, id := range ids {
		s, err := t.GetSite(ctx, id)
		if err != nil {
			return nil, err
		}
		out = append(out, s)
	}
	return out, nil
}

// PolicyRow is a stored policy.
type PolicyRow struct {
	ID, SiteID, RouteID, Name string
	CreatedAt                 time.Time
}

// Policies returns a site's policies, newest first.
func (t *Tx) Policies(ctx context.Context, siteID string, k Keyset) ([]PolicyRow, error) {
	bt, bi := k.args()
	rows, err := t.tx.Query(ctx, `SELECT id, site_id, route_id, name, created_at FROM policies
		WHERE site_id = $1 AND `+keysetWhere("policies", "2", "3")+` ORDER BY created_at DESC, id DESC LIMIT $4`, siteID, bt, bi, k.Limit)
	if err != nil {
		return nil, mapErr(err)
	}
	defer rows.Close()
	var out []PolicyRow
	for rows.Next() {
		var p PolicyRow
		if err := rows.Scan(&p.ID, &p.SiteID, &p.RouteID, &p.Name, &p.CreatedAt); err != nil {
			return nil, mapErr(err)
		}
		out = append(out, p)
	}
	return out, mapErr(rows.Err())
}

// GetPolicy returns a policy, or ErrNotFound.
func (t *Tx) GetPolicy(ctx context.Context, policyID string) (PolicyRow, error) {
	var p PolicyRow
	err := t.tx.QueryRow(ctx, `SELECT id, site_id, route_id, name, created_at FROM policies WHERE id=$1`, policyID).
		Scan(&p.ID, &p.SiteID, &p.RouteID, &p.Name, &p.CreatedAt)
	return p, mapErr(err)
}

// VersionDetail is a stored version with its submitted content.
type VersionDetail struct {
	ID, PolicyID, SiteID, ContentHash, CreatedBy, Reason string
	VersionNo                                            int64
	Content                                              []byte
	CreatedAt                                            time.Time
}

const versionColumns = `id, policy_id, site_id, version_no, content, content_hash, created_by, reason, created_at`

func scanVersion(row interface{ Scan(...any) error }) (VersionDetail, error) {
	var v VersionDetail
	err := row.Scan(&v.ID, &v.PolicyID, &v.SiteID, &v.VersionNo, &v.Content, &v.ContentHash, &v.CreatedBy, &v.Reason, &v.CreatedAt)
	return v, err
}

// Versions returns a policy's versions, newest first.
func (t *Tx) Versions(ctx context.Context, policyID string, k Keyset) ([]VersionDetail, error) {
	bt, bi := k.args()
	rows, err := t.tx.Query(ctx, `SELECT `+versionColumns+` FROM policy_versions
		WHERE policy_id = $1 AND `+keysetWhere("policy_versions", "2", "3")+` ORDER BY created_at DESC, id DESC LIMIT $4`, policyID, bt, bi, k.Limit)
	if err != nil {
		return nil, mapErr(err)
	}
	defer rows.Close()
	var out []VersionDetail
	for rows.Next() {
		v, err := scanVersion(rows)
		if err != nil {
			return nil, mapErr(err)
		}
		out = append(out, v)
	}
	return out, mapErr(rows.Err())
}

// VersionDetailByID returns a version with its content, or ErrNotFound.
func (t *Tx) VersionDetailByID(ctx context.Context, versionID string) (VersionDetail, error) {
	v, err := scanVersion(t.tx.QueryRow(ctx, `SELECT `+versionColumns+` FROM policy_versions WHERE id=$1`, versionID))
	return v, mapErr(err)
}

// NodeRow is a node as one subject may see it: only the sites the
// subject has a role on and the policies of those sites.
type NodeRow struct {
	ID, Name        string
	ProxyGeneration int64
	Ready           bool
	LastSeenAt      *time.Time
	CreatedAt       time.Time
	SiteIDs         []string
	Active          []ActivePolicy
	// Report is the node's last heartbeat report, nil before the first
	// one; its versions are limited to the listed sites.
	Report *NodeReportRow
	// Deliveries are the node's place in the latest deployment of each
	// policy of the listed sites.
	Deliveries []NodeDelivery
}

// ActivePolicy is a policy version the node acknowledged as active.
type ActivePolicy struct {
	PolicyID, VersionID, ContentHash string
	BundleDigest                     *string
}

// NodeReportRow is a stored node report with its receive time.
type NodeReportRow struct {
	Resources  *Resources
	Versions   []ReportedVersion
	ReportedAt time.Time
}

// NodeDelivery is a node's row in the latest deployment of one policy.
type NodeDelivery struct {
	PolicyID, SiteID, DeploymentID, DeploymentState string
	DesiredVersionID                                string
	ActiveVersionID, ReasonCode                     *string
	Phase                                           string
	UpdatedAt                                       time.Time
}

// NodesFor returns the nodes assigned to sites where the subject is an
// operator or owner, or to every site when all is set (an install owner),
// limited to siteID when it is set, newest first. Sites and policies
// outside that scope are left out of each node (docs/07 section 2).
func (t *Tx) NodesFor(ctx context.Context, subject, siteID string, all bool, k Keyset) ([]NodeRow, error) {
	bt, bi := k.args()
	var site any
	if siteID != "" {
		site = siteID
	}
	rows, err := t.tx.Query(ctx, `SELECT n.id, n.name, n.proxy_generation, n.ready, n.last_seen_at, n.created_at,
			array_agg(ns.site_id::text ORDER BY ns.site_id)
		FROM nodes n JOIN node_sites ns ON ns.node_id = n.id
		WHERE ($6 OR EXISTS (SELECT 1 FROM site_memberships m WHERE m.site_id = ns.site_id AND m.subject = $1 AND m.role IN ('operator','owner')))
		  AND ($2::uuid IS NULL OR ns.site_id = $2::uuid) AND `+keysetWhere("n", "3", "4")+`
		GROUP BY n.id ORDER BY n.created_at DESC, n.id DESC LIMIT $5`, subject, site, bt, bi, k.Limit, all)
	if err != nil {
		return nil, mapErr(err)
	}
	var out []NodeRow
	for rows.Next() {
		var n NodeRow
		if err := rows.Scan(&n.ID, &n.Name, &n.ProxyGeneration, &n.Ready, &n.LastSeenAt, &n.CreatedAt, &n.SiteIDs); err != nil {
			rows.Close()
			return nil, mapErr(err)
		}
		out = append(out, n)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, mapErr(err)
	}
	for i := range out {
		prows, err := t.tx.Query(ctx, `SELECT s.policy_id, s.active_version_id, v.content_hash, s.bundle_digest FROM node_policy_state s
			JOIN policy_versions v ON v.id = s.active_version_id
			WHERE s.node_id = $1 AND s.site_id = ANY($2::uuid[]) ORDER BY s.policy_id`, out[i].ID, out[i].SiteIDs)
		if err != nil {
			return nil, mapErr(err)
		}
		for prows.Next() {
			var a ActivePolicy
			if err := prows.Scan(&a.PolicyID, &a.VersionID, &a.ContentHash, &a.BundleDigest); err != nil {
				prows.Close()
				return nil, mapErr(err)
			}
			out[i].Active = append(out[i].Active, a)
		}
		prows.Close()
		if err := prows.Err(); err != nil {
			return nil, mapErr(err)
		}
		if out[i].Report, err = t.nodeReport(ctx, out[i].ID, out[i].SiteIDs); err != nil {
			return nil, err
		}
		if out[i].Deliveries, err = t.nodeDeliveries(ctx, out[i].ID, out[i].SiteIDs); err != nil {
			return nil, err
		}
	}
	return out, nil
}

// nodeReport reads a node's last report, keeping only versions that belong
// to their policy on one of the given sites, so a version of a site the
// caller cannot see never shows, even under a visible policy ID.
func (t *Tx) nodeReport(ctx context.Context, nodeID string, siteIDs []string) (*NodeReportRow, error) {
	var r NodeReportRow
	var jobs, queue, memory *int64
	var versions []ReportedVersion
	err := t.tx.QueryRow(ctx, `SELECT active_jobs, queue_depth, rss_bytes, versions, reported_at FROM node_reports WHERE node_id=$1`, nodeID).
		Scan(&jobs, &queue, &memory, &versions, &r.ReportedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, mapErr(err)
	}
	if jobs != nil && queue != nil && memory != nil {
		r.Resources = &Resources{ActiveJobs: *jobs, QueueDepth: *queue, MemoryBytes: *memory}
	}
	r.Versions = []ReportedVersion{}
	if len(versions) > 0 {
		ids := make([]string, len(versions))
		for i, v := range versions {
			ids[i] = v.VersionID
		}
		rows, err := t.tx.Query(ctx, `SELECT policy_id::text, id::text FROM policy_versions WHERE id = ANY($1::uuid[]) AND site_id = ANY($2::uuid[])`, ids, siteIDs)
		if err != nil {
			return nil, mapErr(err)
		}
		visible := map[[2]string]bool{}
		for rows.Next() {
			var k [2]string
			if err := rows.Scan(&k[0], &k[1]); err != nil {
				rows.Close()
				return nil, mapErr(err)
			}
			visible[k] = true
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return nil, mapErr(err)
		}
		for _, v := range versions {
			if visible[[2]string{v.PolicyID, v.VersionID}] {
				r.Versions = append(r.Versions, v)
			}
		}
	}
	return &r, nil
}

// nodeDeliveries returns the node's row in the latest deployment of each
// policy of the given sites that ever targeted it.
func (t *Tx) nodeDeliveries(ctx context.Context, nodeID string, siteIDs []string) ([]NodeDelivery, error) {
	rows, err := t.tx.Query(ctx, `SELECT DISTINCT ON (dn.policy_id) dn.policy_id, dn.site_id, d.id, d.state, dn.desired_version_id,
			dn.active_version_id, dn.reason_code, dn.phase, dn.updated_at
		FROM deployment_nodes dn JOIN deployments d ON d.id = dn.deployment_id
		WHERE dn.node_id = $1 AND dn.site_id = ANY($2::uuid[])
		ORDER BY dn.policy_id, d.created_at DESC, d.id DESC`, nodeID, siteIDs)
	if err != nil {
		return nil, mapErr(err)
	}
	defer rows.Close()
	out := []NodeDelivery{}
	for rows.Next() {
		var d NodeDelivery
		if err := rows.Scan(&d.PolicyID, &d.SiteID, &d.DeploymentID, &d.DeploymentState, &d.DesiredVersionID, &d.ActiveVersionID, &d.ReasonCode, &d.Phase, &d.UpdatedAt); err != nil {
			return nil, mapErr(err)
		}
		out = append(out, d)
	}
	return out, mapErr(rows.Err())
}

// Deployments returns a site's deployments, optionally of one policy,
// newest first.
func (t *Tx) Deployments(ctx context.Context, siteID, policyID string, k Keyset) ([]DeploymentRow, error) {
	bt, bi := k.args()
	var policy any
	if policyID != "" {
		policy = policyID
	}
	rows, err := t.tx.Query(ctx, `SELECT id FROM deployments
		WHERE site_id = $1 AND ($2::uuid IS NULL OR policy_id = $2::uuid) AND `+keysetWhere("deployments", "3", "4")+`
		ORDER BY created_at DESC, id DESC LIMIT $5`, siteID, policy, bt, bi, k.Limit)
	if err != nil {
		return nil, mapErr(err)
	}
	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return nil, mapErr(err)
		}
		ids = append(ids, id)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, mapErr(err)
	}
	out := make([]DeploymentRow, 0, len(ids))
	for _, id := range ids {
		d, err := t.GetDeployment(ctx, id)
		if err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, nil
}
