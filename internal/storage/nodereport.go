package storage

import (
	"context"
	"encoding/json"
	"errors"
)

// ErrNodeReport reports that a heartbeat's resources and versions were not
// stored; the transaction is still usable, so the heartbeat's readiness is
// kept.
var ErrNodeReport = errors.New("storage: node report not recorded")

// NodeReport is a node's last reported resources and the policy versions
// its engine says it runs. Resources is nil when the engine did not
// measure them.
type NodeReport struct {
	Resources *Resources
	Versions  []ReportedVersion
}

// Resources are a node's inspections running and waiting and its engine
// memory in bytes.
type Resources struct {
	ActiveJobs, QueueDepth, MemoryBytes int64
}

// ReportedVersion is one policy version a node reports running.
type ReportedVersion struct {
	PolicyID     string `json:"policy_id"`
	VersionID    string `json:"version_id"`
	BundleDigest string `json:"bundle_digest"`
}

// RecordNodeReport replaces the node's last report. It writes in a
// savepoint: on failure it returns ErrNodeReport and the transaction stays
// usable.
func (t *Tx) RecordNodeReport(ctx context.Context, nodeID string, r NodeReport) error {
	versions := r.Versions
	if versions == nil {
		versions = []ReportedVersion{}
	}
	raw, err := json.Marshal(versions)
	if err != nil {
		return errors.Join(ErrNodeReport, err)
	}
	var jobs, queue, memory *int64
	if res := r.Resources; res != nil {
		jobs, queue, memory = &res.ActiveJobs, &res.QueueDepth, &res.MemoryBytes
	}
	sp, err := t.tx.Begin(ctx)
	if err != nil {
		return mapErr(err)
	}
	_, err = sp.Exec(ctx, `INSERT INTO node_reports (node_id,active_jobs,queue_depth,rss_bytes,versions) VALUES ($1,$2,$3,$4,$5)
		ON CONFLICT (node_id) DO UPDATE SET active_jobs=EXCLUDED.active_jobs, queue_depth=EXCLUDED.queue_depth,
			rss_bytes=EXCLUDED.rss_bytes, versions=EXCLUDED.versions, reported_at=now()`,
		nodeID, jobs, queue, memory, raw)
	if err != nil {
		if rb := sp.Rollback(ctx); rb != nil {
			return mapErr(rb)
		}
		return errors.Join(ErrNodeReport, mapErr(err))
	}
	return mapErr(sp.Commit(ctx))
}
