package storage

import (
	"context"
	"errors"
	"math"
	"time"
)

// ErrTrafficHistory reports that a heartbeat's counters were stored but
// its history minute was not; the transaction is still usable, so the
// heartbeat's readiness is kept (ADR027).
var ErrTrafficHistory = errors.New("storage: traffic history not recorded")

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

// Outcomes are the request counters of the site traffic summary
// (ADR027).
type Outcomes struct {
	Requests     int64 `json:"requests"`
	Blocked      int64 `json:"blocked"`
	WouldBlock   int64 `json:"would_block"`
	Refused      int64 `json:"refused"`
	Incomplete   int64 `json:"incomplete"`
	EngineErrors int64 `json:"engine_errors"`
}

// valid reports the invariants of the counters: none negative, the
// outcomes within the requests.
func (o Outcomes) valid() bool {
	return o.Requests >= 0 && o.Blocked >= 0 && o.WouldBlock >= 0 && o.Refused >= 0 && o.Incomplete >= 0 && o.EngineErrors >= 0 &&
		o.WouldBlock <= o.Requests && o.Refused <= o.Requests-o.WouldBlock && o.Blocked <= o.Requests-o.WouldBlock-o.Refused &&
		o.Incomplete <= o.Requests && o.EngineErrors <= o.Requests
}

// add sums two valid counters; it reports false when the requests would
// overflow, and then the sum must not be used. Every other counter is at
// most the requests, so it cannot overflow first.
func (o Outcomes) add(b Outcomes) (Outcomes, bool) {
	if o.Requests > math.MaxInt64-b.Requests {
		return o, false
	}
	return Outcomes{o.Requests + b.Requests, o.Blocked + b.Blocked, o.WouldBlock + b.WouldBlock, o.Refused + b.Refused,
		o.Incomplete + b.Incomplete, o.EngineErrors + b.EngineErrors}, true
}

// SaturatingAdd sums counters for a report, keeping each at most
// math.MaxInt64 instead of wrapping.
func (o Outcomes) SaturatingAdd(b Outcomes) Outcomes {
	sat := func(x, y int64) int64 {
		if x > math.MaxInt64-y {
			return math.MaxInt64
		}
		return x + y
	}
	return Outcomes{sat(o.Requests, b.Requests), sat(o.Blocked, b.Blocked), sat(o.WouldBlock, b.WouldBlock), sat(o.Refused, b.Refused),
		sat(o.Incomplete, b.Incomplete), sat(o.EngineErrors, b.EngineErrors)}
}

func (o Outcomes) zero() bool { return o == Outcomes{} }

// TrafficDelta is what a heartbeat adds to the history: the difference
// from the previous counters of the same engine boot, or everything
// reported when there is no such row (a restart, a newly active version)
// or the difference breaks the counters' invariants (a counter went down,
// or an outcome grew faster than the requests), as ADR027 states. The
// reported counters are already validated, so the result is valid.
func TrafficDelta(prev *Outcomes, prevBoot, boot string, cur Outcomes) Outcomes {
	if prev == nil || prevBoot != boot {
		return cur
	}
	d := Outcomes{cur.Requests - prev.Requests, cur.Blocked - prev.Blocked, cur.WouldBlock - prev.WouldBlock, cur.Refused - prev.Refused,
		cur.Incomplete - prev.Incomplete, cur.EngineErrors - prev.EngineErrors}
	if !d.valid() {
		return cur
	}
	return d
}

// RecordTraffic replaces the node's counters with the reported ones
// (entries the node no longer reports are removed) and adds the
// difference to the current minute of the traffic history. Only routes of
// sites assigned to the node enter the history, so a node cannot change
// another site's figures. The history is written in a savepoint: when it
// fails, RecordTraffic returns ErrTrafficHistory with the counters stored
// and the transaction usable. A minute whose requests would overflow keeps
// its earlier value.
func (t *Tx) RecordTraffic(ctx context.Context, nodeID, bootID string, routes []RouteCounters) error {
	type key struct{ route, version string }
	type prevRow struct {
		boot string
		o    Outcomes
	}
	prev := map[key]prevRow{}
	rows, err := t.tx.Query(ctx, `SELECT route_id, version_id, boot_id::text, requests, blocked, would_block, refused, incomplete, engine_errors
		FROM node_traffic WHERE node_id=$1`, nodeID)
	if err != nil {
		return mapErr(err)
	}
	for rows.Next() {
		var k key
		var p prevRow
		if err := rows.Scan(&k.route, &k.version, &p.boot, &p.o.Requests, &p.o.Blocked, &p.o.WouldBlock, &p.o.Refused, &p.o.Incomplete, &p.o.EngineErrors); err != nil {
			rows.Close()
			return mapErr(err)
		}
		prev[k] = p
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return mapErr(err)
	}
	if _, err := t.tx.Exec(ctx, `DELETE FROM node_traffic WHERE node_id=$1`, nodeID); err != nil {
		return mapErr(err)
	}
	perRoute := map[string]Outcomes{}
	var order []string
	for _, r := range routes {
		if _, err := t.tx.Exec(ctx, `INSERT INTO node_traffic (node_id,route_id,version_id,boot_id,requests,engine_errors,latency_buckets,blocked,would_block,refused,incomplete)
			VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)`,
			nodeID, r.RouteID, r.VersionID, bootID, r.Requests, r.EngineErrors, r.LatencyBuckets, r.Blocked, r.WouldBlock, r.Refused, r.Incomplete); err != nil {
			return mapErr(err)
		}
		cur := Outcomes{r.Requests, r.Blocked, r.WouldBlock, r.Refused, r.Incomplete, r.EngineErrors}
		var p *Outcomes
		pr, ok := prev[key{r.RouteID, r.VersionID}]
		if ok {
			p = &pr.o
		}
		d := TrafficDelta(p, pr.boot, bootID, cur)
		if _, seen := perRoute[r.RouteID]; !seen {
			order = append(order, r.RouteID)
		}
		if sum, ok := perRoute[r.RouteID].add(d); ok {
			perRoute[r.RouteID] = sum
		}
	}
	sp, err := t.tx.Begin(ctx)
	if err != nil {
		return mapErr(err)
	}
	for _, route := range order {
		d := perRoute[route]
		if d.zero() {
			continue
		}
		if _, err := sp.Exec(ctx, `INSERT INTO traffic_minutes (site_id,route_id,minute,requests,blocked,would_block,refused,incomplete,engine_errors)
			SELECT r.site_id, r.id, date_trunc('minute', now() AT TIME ZONE 'UTC') AT TIME ZONE 'UTC', $3,$4,$5,$6,$7,$8
			FROM routes r JOIN node_sites ns ON ns.site_id = r.site_id AND ns.node_id = $1 WHERE r.id = $2
			ON CONFLICT (site_id, route_id, minute) DO UPDATE SET
			  requests = traffic_minutes.requests + excluded.requests, blocked = traffic_minutes.blocked + excluded.blocked,
			  would_block = traffic_minutes.would_block + excluded.would_block, refused = traffic_minutes.refused + excluded.refused,
			  incomplete = traffic_minutes.incomplete + excluded.incomplete, engine_errors = traffic_minutes.engine_errors + excluded.engine_errors
			WHERE traffic_minutes.requests::numeric + excluded.requests <= 9223372036854775807`,
			nodeID, route, d.Requests, d.Blocked, d.WouldBlock, d.Refused, d.Incomplete, d.EngineErrors); err != nil {
			if rb := sp.Rollback(ctx); rb != nil {
				return mapErr(rb)
			}
			return errors.Join(ErrTrafficHistory, err)
		}
	}
	return mapErr(sp.Commit(ctx))
}

// TrafficBucket is one bucket of the traffic history.
type TrafficBucket struct {
	Start time.Time
	Outcomes
}

// SiteTraffic sums a site's history in [from, to) into UTC buckets of
// unit "minute" or "hour", returning only buckets with recorded rows, and
// the latest minute ever recorded for the site.
func (t *Tx) SiteTraffic(ctx context.Context, siteID string, from, to time.Time, unit string) ([]TrafficBucket, *time.Time, error) {
	// Sums are numeric in PostgreSQL and capped to bigint here.
	rows, err := t.tx.Query(ctx, `SELECT date_trunc($4, minute AT TIME ZONE 'UTC') AT TIME ZONE 'UTC' AS b,
		  least(sum(requests), 9223372036854775807)::bigint, least(sum(blocked), 9223372036854775807)::bigint,
		  least(sum(would_block), 9223372036854775807)::bigint, least(sum(refused), 9223372036854775807)::bigint,
		  least(sum(incomplete), 9223372036854775807)::bigint, least(sum(engine_errors), 9223372036854775807)::bigint
		FROM traffic_minutes WHERE site_id=$1 AND minute >= $2 AND minute < $3 GROUP BY b ORDER BY b`, siteID, from, to, unit)
	if err != nil {
		return nil, nil, mapErr(err)
	}
	defer rows.Close()
	out := []TrafficBucket{}
	for rows.Next() {
		var b TrafficBucket
		if err := rows.Scan(&b.Start, &b.Requests, &b.Blocked, &b.WouldBlock, &b.Refused, &b.Incomplete, &b.EngineErrors); err != nil {
			return nil, nil, mapErr(err)
		}
		out = append(out, b)
	}
	if err := rows.Err(); err != nil {
		return nil, nil, mapErr(err)
	}
	var last *time.Time
	if err := t.tx.QueryRow(ctx, `SELECT max(minute) FROM traffic_minutes WHERE site_id=$1`, siteID).Scan(&last); err != nil {
		return nil, nil, mapErr(err)
	}
	return out, last, nil
}

// PruneTraffic deletes history minutes before the cutoff and returns how
// many rows went.
func (t *Tx) PruneTraffic(ctx context.Context, before time.Time) (int64, error) {
	tag, err := t.tx.Exec(ctx, `DELETE FROM traffic_minutes WHERE minute < $1`, before)
	if err != nil {
		return 0, mapErr(err)
	}
	return tag.RowsAffected(), nil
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
