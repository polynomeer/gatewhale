package storage

import (
	"context"
	"time"
)

// TrafficSample is a node's cumulative counters.
type TrafficSample struct {
	NodeID         string
	BootID         *string
	Requests       int64
	EngineErrors   int64
	LatencyBuckets []int64
	At             time.Time
	// Set on baselines only.
	ObservationStarted time.Time
	CanaryRestarts     int
}

// RouteCounters is one route and version's counters in a heartbeat.
type RouteCounters struct {
	RouteID, VersionID string
	Requests           int64
	EngineErrors       int64
	LatencyBuckets     []int64
	// Outcome counters of ADR027.
	Blocked, WouldBlock, Refused, Incomplete int64
}

// VersionSample is a node's counters for one policy version of a route.
type VersionSample struct {
	VersionID string
	TrafficSample
}

// RecordTraffic replaces the node's counters with the reported ones:
// entries the node no longer reports are removed.
func (t *Tx) RecordTraffic(ctx context.Context, nodeID, bootID string, routes []RouteCounters) error {
	if _, err := t.tx.Exec(ctx, `DELETE FROM node_traffic WHERE node_id=$1`, nodeID); err != nil {
		return mapErr(err)
	}
	for _, r := range routes {
		if _, err := t.tx.Exec(ctx, `INSERT INTO node_traffic (node_id,route_id,version_id,boot_id,requests,engine_errors,latency_buckets,blocked,would_block,refused,incomplete)
			VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)`,
			nodeID, r.RouteID, r.VersionID, bootID, r.Requests, r.EngineErrors, r.LatencyBuckets, r.Blocked, r.WouldBlock, r.Refused, r.Incomplete); err != nil {
			return mapErr(err)
		}
	}
	return nil
}

// PolicyRoute returns the route a policy protects.
func (t *Tx) PolicyRoute(ctx context.Context, policyID string) (string, error) {
	var r string
	err := t.tx.QueryRow(ctx, `SELECT route_id FROM policies WHERE id=$1`, policyID).Scan(&r)
	return r, mapErr(err)
}

// NodeTraffic returns the latest counters of the given nodes for a route,
// per policy version; nodes without any are missing from the map.
func (t *Tx) NodeTraffic(ctx context.Context, routeID string, nodeIDs []string) (map[string][]VersionSample, error) {
	rows, err := t.tx.Query(ctx, `SELECT node_id, version_id, boot_id::text, requests, engine_errors, latency_buckets, updated_at
		FROM node_traffic WHERE route_id=$1 AND node_id = ANY($2::uuid[])`, routeID, nodeIDs)
	if err != nil {
		return nil, mapErr(err)
	}
	defer rows.Close()
	out := map[string][]VersionSample{}
	for rows.Next() {
		var s VersionSample
		if err := rows.Scan(&s.NodeID, &s.VersionID, &s.BootID, &s.Requests, &s.EngineErrors, &s.LatencyBuckets, &s.At); err != nil {
			return nil, mapErr(err)
		}
		out[s.NodeID] = append(out[s.NodeID], s)
	}
	return out, mapErr(rows.Err())
}

// CanaryBaselines returns the counters captured when the deployment's
// canary observation started.
func (t *Tx) CanaryBaselines(ctx context.Context, deploymentID string) (map[string]TrafficSample, error) {
	rows, err := t.tx.Query(ctx, `SELECT node_id, boot_id::text, requests, engine_errors, latency_buckets, captured_at, observation_started_at, canary_restarts
		FROM canary_baselines WHERE deployment_id=$1`, deploymentID)
	if err != nil {
		return nil, mapErr(err)
	}
	defer rows.Close()
	out := map[string]TrafficSample{}
	for rows.Next() {
		var s TrafficSample
		if err := rows.Scan(&s.NodeID, &s.BootID, &s.Requests, &s.EngineErrors, &s.LatencyBuckets, &s.At, &s.ObservationStarted, &s.CanaryRestarts); err != nil {
			return nil, mapErr(err)
		}
		out[s.NodeID] = s
	}
	return out, mapErr(rows.Err())
}

// CaptureCanaryBaselines replaces the deployment's baselines with the
// given samples; a node without a sample gets zero counters. The
// observation start and restart count carry over from earlier captures.
func (t *Tx) CaptureCanaryBaselines(ctx context.Context, deploymentID, routeID string, nodeIDs []string, samples map[string]TrafficSample, buckets int, restart bool) error {
	var started *time.Time
	var restarts int
	if err := t.tx.QueryRow(ctx, `SELECT min(observation_started_at), coalesce(max(canary_restarts),0) FROM canary_baselines WHERE deployment_id=$1`,
		deploymentID).Scan(&started, &restarts); err != nil {
		return mapErr(err)
	}
	if restart {
		restarts++
	}
	if _, err := t.tx.Exec(ctx, `DELETE FROM canary_baselines WHERE deployment_id=$1`, deploymentID); err != nil {
		return mapErr(err)
	}
	for _, n := range nodeIDs {
		s, ok := samples[n]
		if !ok {
			s = TrafficSample{LatencyBuckets: make([]int64, buckets)}
		}
		if _, err := t.tx.Exec(ctx, `INSERT INTO canary_baselines (deployment_id,node_id,route_id,boot_id,requests,engine_errors,latency_buckets,observation_started_at,canary_restarts)
			VALUES ($1,$2,$3,$4,$5,$6,$7,coalesce($8,now()),$9)`, deploymentID, n, routeID, s.BootID, s.Requests, s.EngineErrors, s.LatencyBuckets, started, restarts); err != nil {
			return mapErr(err)
		}
	}
	return nil
}
