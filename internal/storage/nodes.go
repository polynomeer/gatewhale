package storage

import (
	"context"
	"time"
)

// NodeBySubject returns the node whose certificate subject is subject.
func (t *Tx) NodeBySubject(ctx context.Context, subject string) (string, error) {
	var id string
	err := t.tx.QueryRow(ctx, `SELECT id FROM nodes WHERE certificate_subject = $1`, subject).Scan(&id)
	return id, mapErr(err)
}

// Delivery is one prepare or activate command for a node.
type Delivery struct {
	DeliveryID, DeploymentID, SiteID, PolicyID, VersionID string
	Phase, BundleDigest                                   string
	ProxyGeneration, Generation                           int64
	DeadlineAt                                            time.Time
}

// PendingDeliveries returns a node's unacknowledged, unexpired commands of
// deployments still in progress (at most limit, oldest first) and the
// node's highest generation. Once a deployment fails, its remaining
// commands are withdrawn, so no node activates a failed rollout.
func (t *Tx) PendingDeliveries(ctx context.Context, nodeID string, limit int) ([]Delivery, int64, error) {
	var gen int64
	if err := t.tx.QueryRow(ctx, `SELECT coalesce(max(generation),0) FROM node_deliveries WHERE node_id=$1`, nodeID).Scan(&gen); err != nil {
		return nil, 0, mapErr(err)
	}
	rows, err := t.tx.Query(ctx, `SELECT d.delivery_id, d.deployment_id, d.site_id, d.policy_id, d.version_id, d.phase, d.bundle_digest,
			d.proxy_generation, d.generation, d.deadline_at
		FROM node_deliveries d
		JOIN deployments dep ON dep.id = d.deployment_id AND dep.state IN ('PREPARING','CANARY','ROLLING_OUT')
		WHERE d.node_id = $1 AND d.deadline_at > now()
		  AND NOT EXISTS (SELECT 1 FROM node_acks a WHERE a.delivery_id = d.delivery_id)
		ORDER BY d.generation, d.created_at LIMIT $2`, nodeID, limit)
	if err != nil {
		return nil, 0, mapErr(err)
	}
	defer rows.Close()
	var out []Delivery
	for rows.Next() {
		var d Delivery
		if err := rows.Scan(&d.DeliveryID, &d.DeploymentID, &d.SiteID, &d.PolicyID, &d.VersionID, &d.Phase, &d.BundleDigest,
			&d.ProxyGeneration, &d.Generation, &d.DeadlineAt); err != nil {
			return nil, 0, mapErr(err)
		}
		out = append(out, d)
	}
	return out, gen, mapErr(rows.Err())
}

// NodeBundle returns a bundle's bytes if some delivery to the node names
// it; any other bundle is ErrNotFound for that node.
func (t *Tx) NodeBundle(ctx context.Context, nodeID, digest string) ([]byte, error) {
	var b []byte
	err := t.tx.QueryRow(ctx, `SELECT b.content FROM bundles b
		WHERE b.digest = $2 AND EXISTS (SELECT 1 FROM node_deliveries d WHERE d.node_id = $1 AND d.bundle_digest = b.digest)`,
		nodeID, digest).Scan(&b)
	return b, mapErr(err)
}

// NodeDelivery returns one of the node's deliveries, or ErrNotFound when it
// does not exist or belongs to another node.
func (t *Tx) NodeDelivery(ctx context.Context, nodeID, deliveryID string) (Delivery, error) {
	var d Delivery
	err := t.tx.QueryRow(ctx, `SELECT delivery_id, deployment_id, site_id, policy_id, version_id, phase, bundle_digest, proxy_generation, generation, deadline_at
		FROM node_deliveries WHERE node_id = $1 AND delivery_id = $2`, nodeID, deliveryID).
		Scan(&d.DeliveryID, &d.DeploymentID, &d.SiteID, &d.PolicyID, &d.VersionID, &d.Phase, &d.BundleDigest, &d.ProxyGeneration, &d.Generation, &d.DeadlineAt)
	return d, mapErr(err)
}

// RecordAck stores an acknowledgement once. It returns the hash of an
// earlier acknowledgement of the same delivery, or "" when this one is new.
func (t *Tx) RecordAck(ctx context.Context, d Delivery, nodeID, phase, requestHash string, payload []byte) (string, error) {
	tag, err := t.tx.Exec(ctx, `INSERT INTO node_acks (delivery_id,deployment_id,node_id,phase,request_hash,payload)
		VALUES ($1,$2,$3,$4,$5,$6::jsonb) ON CONFLICT (delivery_id) DO NOTHING`, d.DeliveryID, d.DeploymentID, nodeID, phase, requestHash, string(payload))
	if err != nil {
		return "", mapErr(err)
	}
	if tag.RowsAffected() == 1 {
		return "", nil
	}
	var prev string
	err = t.tx.QueryRow(ctx, `SELECT request_hash FROM node_acks WHERE delivery_id=$1`, d.DeliveryID).Scan(&prev)
	return prev, mapErr(err)
}

// ApplyAck moves the node's deployment row to the acknowledged phase and,
// for active, records what the node actually runs, in the caller's
// transaction (specs/node-protocol.md section 3). An acknowledgement of a
// delivery past its deadline, or superseded by a newer delivery for the
// same deployment and node, does not move the deployment row, so late or
// reordered acknowledgements cannot move a deployment backwards (docs/05).
// A late active acknowledgement still updates node_policy_state, because
// the node does run that version; the generation guard keeps an older one
// from replacing a newer activation.
func (t *Tx) ApplyAck(ctx context.Context, d Delivery, nodeID, phase string, reason *string) (bool, error) {
	tag, err := t.tx.Exec(ctx, `UPDATE deployment_nodes SET phase=$3, reason_code=$4,
			active_version_id = CASE WHEN $3 = 'active' THEN $5::uuid ELSE active_version_id END, updated_at=now()
		WHERE deployment_id=$1 AND node_id=$2
		  AND EXISTS (SELECT 1 FROM node_deliveries WHERE delivery_id=$6 AND deadline_at > now())
		  AND NOT EXISTS (SELECT 1 FROM node_deliveries WHERE deployment_id=$1 AND node_id=$2 AND generation > $7)`,
		d.DeploymentID, nodeID, phase, reason, d.VersionID, d.DeliveryID, d.Generation)
	if err != nil {
		return false, mapErr(err)
	}
	applied := tag.RowsAffected() == 1
	if phase != "active" {
		return applied, nil
	}
	_, err = t.tx.Exec(ctx, `INSERT INTO node_policy_state (node_id,policy_id,site_id,active_version_id,bundle_digest,generation)
		VALUES ($1,$2,$3,$4,$5,$6)
		ON CONFLICT (node_id,policy_id) DO UPDATE SET active_version_id=EXCLUDED.active_version_id,
			bundle_digest=EXCLUDED.bundle_digest, generation=EXCLUDED.generation, updated_at=now()
		WHERE node_policy_state.generation <= EXCLUDED.generation`,
		nodeID, d.PolicyID, d.SiteID, d.VersionID, d.BundleDigest, d.Generation)
	return applied, mapErr(err)
}

// RecordHeartbeat stores the node's readiness, the proxy generation it
// serves, how many policies it runs, and the server's receive time; the
// node's own clock is not trusted (docs/07 section 4).
func (t *Tx) RecordHeartbeat(ctx context.Context, nodeID string, ready bool, proxyGeneration int64, activePolicies int) error {
	tag, err := t.tx.Exec(ctx, `UPDATE nodes SET ready=$2, proxy_generation=$3, active_policies=$4, last_seen_at=now() WHERE id=$1`,
		nodeID, ready, proxyGeneration, activePolicies)
	if err != nil {
		return mapErr(err)
	}
	if tag.RowsAffected() != 1 {
		return ErrNotFound
	}
	return nil
}

// NodeHeartbeat is a node's last heartbeat for monitoring.
type NodeHeartbeat struct {
	NodeID     string
	Ready      bool
	AgeSeconds float64
}

// NodeHeartbeats returns every node's readiness and the seconds since its
// last heartbeat, or since registration when it never sent one.
func (t *Tx) NodeHeartbeats(ctx context.Context) ([]NodeHeartbeat, error) {
	rows, err := t.tx.Query(ctx, `SELECT id, ready, extract(epoch FROM now() - coalesce(last_seen_at, created_at))::float8 FROM nodes ORDER BY id`)
	if err != nil {
		return nil, mapErr(err)
	}
	defer rows.Close()
	var out []NodeHeartbeat
	for rows.Next() {
		var h NodeHeartbeat
		if err := rows.Scan(&h.NodeID, &h.Ready, &h.AgeSeconds); err != nil {
			return nil, mapErr(err)
		}
		out = append(out, h)
	}
	return out, mapErr(rows.Err())
}
