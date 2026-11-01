package storage

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
)

// ErrLocked means another worker holds the row.
var ErrLocked = errors.New("storage: row is locked by another worker")

// RunningDeployments returns up to limit deployments the worker advances
// with IDs after the given one, in ID order, so a caller can page through
// all of them. CREATED deployments are started by their outbox message.
func (t *Tx) RunningDeployments(ctx context.Context, after string, limit int) ([]string, error) {
	rows, err := t.tx.Query(ctx, `SELECT id FROM deployments WHERE state IN ('PREPARING','CANARY','ROLLING_OUT')
		AND id > $1::uuid ORDER BY id LIMIT $2`, after, limit)
	if err != nil {
		return nil, mapErr(err)
	}
	defer rows.Close()
	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, mapErr(err)
		}
		ids = append(ids, id)
	}
	return ids, mapErr(rows.Err())
}

// LockDeployment locks a deployment row for this transaction and returns
// it with its nodes. It returns ErrLocked when another worker holds it, so
// one deployment is advanced by one worker at a time.
func (t *Tx) LockDeployment(ctx context.Context, id string) (DeploymentRow, error) {
	var got string
	err := t.tx.QueryRow(ctx, `SELECT id FROM deployments WHERE id=$1 FOR UPDATE SKIP LOCKED`, id).Scan(&got)
	if errors.Is(err, pgx.ErrNoRows) {
		var exists bool
		if err := t.tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM deployments WHERE id=$1)`, id).Scan(&exists); err != nil {
			return DeploymentRow{}, mapErr(err)
		}
		if exists {
			return DeploymentRow{}, ErrLocked
		}
		return DeploymentRow{}, ErrNotFound
	}
	if err != nil {
		return DeploymentRow{}, mapErr(err)
	}
	return t.GetDeployment(ctx, id)
}

// SetDeploymentState moves a deployment to state; failureReason is set only
// for FAILED. The database refuses transitions docs/05 section 6 does not
// allow (migration 0003).
func (t *Tx) SetDeploymentState(ctx context.Context, id, state string, failureReason *string) error {
	_, err := t.tx.Exec(ctx, `UPDATE deployments SET state=$2, failure_reason=$3 WHERE id=$1`, id, state, failureReason)
	return mapErr(err)
}

// SiteProxyGeneration returns the site's current proxy generation.
func (t *Tx) SiteProxyGeneration(ctx context.Context, siteID string) (int64, error) {
	var g int64
	err := t.tx.QueryRow(ctx, `SELECT proxy_generation FROM sites WHERE id=$1`, siteID).Scan(&g)
	return g, mapErr(err)
}

// VersionCanonical returns the stored canonical bytes of a version.
func (t *Tx) VersionCanonical(ctx context.Context, versionID string) ([]byte, error) {
	var b []byte
	err := t.tx.QueryRow(ctx, `SELECT canonical_content FROM policy_versions WHERE id=$1`, versionID).Scan(&b)
	return b, mapErr(err)
}

// InsertBundle stores signed bundle bytes; storing the same digest again
// does nothing.
func (t *Tx) InsertBundle(ctx context.Context, digest, siteID, policyID, versionID string, content []byte) error {
	_, err := t.tx.Exec(ctx, `INSERT INTO bundles (digest,site_id,policy_id,version_id,content) VALUES ($1,$2,$3,$4,$5)
		ON CONFLICT (digest) DO NOTHING`, digest, siteID, policyID, versionID, content)
	return mapErr(err)
}

// NewDelivery is a command to issue to one node.
type NewDelivery struct {
	DeliveryID, NodeID, DeploymentID, SiteID, PolicyID, VersionID, Phase, BundleDigest string
	ProxyGeneration                                                                    int64
	Deadline                                                                           time.Time
}

// IssueDelivery inserts a command with the node's next generation. The
// node row is locked, so concurrent issuers never hand out the same or a
// lower generation (specs/node-protocol.md section 1).
func (t *Tx) IssueDelivery(ctx context.Context, d NewDelivery) (int64, error) {
	var gen int64
	if err := t.tx.QueryRow(ctx, `SELECT 1 FROM nodes WHERE id=$1 FOR UPDATE`, d.NodeID).Scan(new(int)); err != nil {
		return 0, mapErr(err)
	}
	if err := t.tx.QueryRow(ctx, `SELECT coalesce(max(generation),0)+1 FROM node_deliveries WHERE node_id=$1`, d.NodeID).Scan(&gen); err != nil {
		return 0, mapErr(err)
	}
	_, err := t.tx.Exec(ctx, `INSERT INTO node_deliveries (delivery_id,node_id,deployment_id,site_id,policy_id,version_id,phase,bundle_digest,proxy_generation,generation,deadline_at)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)`, d.DeliveryID, d.NodeID, d.DeploymentID, d.SiteID, d.PolicyID, d.VersionID,
		d.Phase, d.BundleDigest, d.ProxyGeneration, gen, d.Deadline)
	return gen, mapErr(err)
}

// IssuedDelivery is a command already issued for a deployment.
type IssuedDelivery struct {
	NodeID, Phase, BundleDigest string
	ProxyGeneration, Generation int64
	Deadline                    time.Time
	Acked                       bool
}

// DeploymentDeliveries returns the deployment's commands, newest last.
func (t *Tx) DeploymentDeliveries(ctx context.Context, deploymentID string) ([]IssuedDelivery, error) {
	rows, err := t.tx.Query(ctx, `SELECT d.node_id, d.phase, d.bundle_digest, d.proxy_generation, d.generation, d.deadline_at, a.delivery_id IS NOT NULL
		FROM node_deliveries d LEFT JOIN node_acks a ON a.delivery_id = d.delivery_id
		WHERE d.deployment_id=$1 ORDER BY d.generation`, deploymentID)
	if err != nil {
		return nil, mapErr(err)
	}
	defer rows.Close()
	var out []IssuedDelivery
	for rows.Next() {
		var d IssuedDelivery
		if err := rows.Scan(&d.NodeID, &d.Phase, &d.BundleDigest, &d.ProxyGeneration, &d.Generation, &d.Deadline, &d.Acked); err != nil {
			return nil, mapErr(err)
		}
		out = append(out, d)
	}
	return out, mapErr(rows.Err())
}

// DeliveryRecord is one command issued for a deployment and the node's
// acknowledgement of it, if any.
type DeliveryRecord struct {
	NodeID, Command      string
	Generation           int64
	IssuedAt, DeadlineAt time.Time
	AckPhase, AckReason  *string
	AckReceivedAt        *time.Time
}

// DeploymentHistory returns the deployment's commands with their
// acknowledgements, per node in issue order. Times are the server's.
func (t *Tx) DeploymentHistory(ctx context.Context, deploymentID string) ([]DeliveryRecord, error) {
	rows, err := t.tx.Query(ctx, `SELECT d.node_id, d.phase, d.generation, d.created_at, d.deadline_at, a.phase, a.payload->>'reason_code', a.received_at
		FROM node_deliveries d LEFT JOIN node_acks a ON a.delivery_id = d.delivery_id AND a.node_id = d.node_id
		WHERE d.deployment_id=$1 ORDER BY d.node_id, d.generation`, deploymentID)
	if err != nil {
		return nil, mapErr(err)
	}
	defer rows.Close()
	var out []DeliveryRecord
	for rows.Next() {
		var r DeliveryRecord
		if err := rows.Scan(&r.NodeID, &r.Command, &r.Generation, &r.IssuedAt, &r.DeadlineAt, &r.AckPhase, &r.AckReason, &r.AckReceivedAt); err != nil {
			return nil, mapErr(err)
		}
		out = append(out, r)
	}
	return out, mapErr(rows.Err())
}

// NodeStatus is a node's last heartbeat as the server recorded it.
type NodeStatus struct {
	Ready          bool
	ActivePolicies int
	LastSeen       *time.Time
}

// NodeSeen returns the node's last reported status.
func (t *Tx) NodeSeen(ctx context.Context, nodeID string) (NodeStatus, error) {
	var st NodeStatus
	err := t.tx.QueryRow(ctx, `SELECT ready, active_policies, last_seen_at FROM nodes WHERE id=$1`, nodeID).Scan(&st.Ready, &st.ActivePolicies, &st.LastSeen)
	return st, mapErr(err)
}

// RepeatableRead makes the rest of the transaction read one snapshot. It
// must come before the transaction's first query.
func (t *Tx) RepeatableRead(ctx context.Context) error {
	_, err := t.tx.Exec(ctx, `SET TRANSACTION ISOLATION LEVEL REPEATABLE READ`)
	return mapErr(err)
}

// Now returns the database clock, which deadlines and heartbeats use.
func (t *Tx) Now(ctx context.Context) (time.Time, error) {
	var now time.Time
	err := t.tx.QueryRow(ctx, `SELECT now()`).Scan(&now)
	return now, mapErr(err)
}

// LockPolicy locks a policy row, serializing deployment changes of the
// policy (docs/05 section 6).
func (t *Tx) LockPolicy(ctx context.Context, policyID string) error {
	err := t.tx.QueryRow(ctx, `SELECT 1 FROM policies WHERE id=$1 FOR UPDATE`, policyID).Scan(new(int))
	return mapErr(err)
}

// LockDeploymentWait locks a deployment row, waiting for a worker that
// holds it.
func (t *Tx) LockDeploymentWait(ctx context.Context, id string) (DeploymentRow, error) {
	if err := t.tx.QueryRow(ctx, `SELECT 1 FROM deployments WHERE id=$1 FOR UPDATE`, id).Scan(new(int)); err != nil {
		return DeploymentRow{}, mapErr(err)
	}
	return t.GetDeployment(ctx, id)
}

// NodesOffGeneration returns the nodes, of those given, whose proxy
// generation differs from the site's current one. A bundle is built for the
// site's generation, so such nodes could not apply it (docs/07 section 3).
func (t *Tx) NodesOffGeneration(ctx context.Context, siteID string, nodeIDs []string) ([]string, error) {
	rows, err := t.tx.Query(ctx, `SELECT n.id FROM nodes n JOIN sites s ON s.id=$1
		WHERE n.id = ANY($2::uuid[]) AND n.proxy_generation <> s.proxy_generation ORDER BY n.id`, siteID, nodeIDs)
	if err != nil {
		return nil, mapErr(err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, mapErr(err)
		}
		out = append(out, id)
	}
	return out, mapErr(rows.Err())
}
