package control

import (
	"context"
	"net/http"
	"sync"
	"time"

	"github.com/polynomeer/gatewhale/internal/storage"
	"github.com/polynomeer/gatewhale/internal/telemetry"
)

// ControlMetricNames are the metric families MetricsHandler writes.
var ControlMetricNames = []string{"gatewhale_node_heartbeat_age_seconds", "gatewhale_node_ready"}

// MetricsHandler serves the control plane's node metrics (docs/12
// section 3: a node heartbeat late by 30 s is an alert). Values are read
// from the database at most every two seconds, however often the endpoint
// is called; a database failure answers 503, so the scrape fails and
// GatewhaleControlScrapeDown fires.
func (s *Service) MetricsHandler() http.Handler {
	var mu sync.Mutex
	var cached []storage.NodeHeartbeat
	var cachedAt time.Time
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		nodes, fresh := cached, time.Since(cachedAt) < 2*time.Second
		if !fresh {
			ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
			err := s.store.InTx(ctx, func(tx *storage.Tx) error {
				var err error
				nodes, err = tx.NodeHeartbeats(ctx)
				return err
			})
			cancel()
			if err != nil {
				mu.Unlock()
				http.Error(w, "metrics unavailable", http.StatusServiceUnavailable)
				return
			}
			cached, cachedAt = nodes, time.Now()
		}
		mu.Unlock()
		e := &telemetry.Exposition{}
		e.Header("gatewhale_node_heartbeat_age_seconds", "gauge", "Seconds since the node's last heartbeat, or since registration without one.")
		for _, n := range nodes {
			e.Sample("gatewhale_node_heartbeat_age_seconds", telemetry.Labels{"node_id", n.NodeID}, n.AgeSeconds)
		}
		e.Header("gatewhale_node_ready", "gauge", "Readiness the node last reported (1 ready, 0 not).")
		for _, n := range nodes {
			v := 0.0
			if n.Ready {
				v = 1
			}
			e.Sample("gatewhale_node_ready", telemetry.Labels{"node_id", n.NodeID}, v)
		}
		w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
		w.Write([]byte(e.String()))
	})
}
