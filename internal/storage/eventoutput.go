package storage

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
)

// ErrEventOutput reports that a heartbeat's event queue report was not
// stored; the transaction is still usable, so the heartbeat's readiness
// is kept (ADR028).
var ErrEventOutput = errors.New("storage: event queue report not recorded")

// EventOutput is a node's last report of its security event queue: the
// events waiting now and the losses by reason since the engine started
// (ADR028).
type EventOutput struct {
	BootID  string
	Queued  int64
	Dropped map[string]int64
}

// RecordEventOutput replaces the node's last event queue report. A nil
// report deletes it, so a node that stopped reporting is not shown with
// old counts. It writes in a savepoint: on failure it returns
// ErrEventOutput and the transaction stays usable.
func (t *Tx) RecordEventOutput(ctx context.Context, nodeID string, out *EventOutput) error {
	sp, err := t.tx.Begin(ctx)
	if err != nil {
		return mapErr(err)
	}
	if out == nil {
		_, err = sp.Exec(ctx, `DELETE FROM node_event_output WHERE node_id=$1`, nodeID)
	} else {
		dropped := out.Dropped
		if dropped == nil {
			dropped = map[string]int64{}
		}
		var raw []byte
		if raw, err = json.Marshal(dropped); err == nil {
			_, err = sp.Exec(ctx, `INSERT INTO node_event_output (node_id,boot_id,queued,dropped) VALUES ($1,$2,$3,$4)
				ON CONFLICT (node_id) DO UPDATE SET boot_id=EXCLUDED.boot_id, queued=EXCLUDED.queued, dropped=EXCLUDED.dropped, reported_at=now()`,
				nodeID, out.BootID, out.Queued, raw)
		}
	}
	if err != nil {
		if rb := sp.Rollback(ctx); rb != nil {
			return mapErr(rb)
		}
		return errors.Join(ErrEventOutput, err)
	}
	return mapErr(sp.Commit(ctx))
}

// EventCollection is a site's event collection status: its most recently
// received security event and the last event queue reports of the nodes
// assigned to it (ADR028). A node serving several sites reports one queue
// for all of them.
type EventCollection struct {
	// CheckedAt is the database clock, the same clock as LastReceivedAt
	// and the report times.
	CheckedAt                      time.Time
	LastReceivedAt, LastOccurredAt *time.Time
	NodesAssigned                  int
	// Reports are the reporting nodes' queue states and report times.
	Reports []EventReport
}

// EventReport is one node's last event queue report.
type EventReport struct {
	Queued     int64
	Dropped    map[string]int64
	ReportedAt time.Time
}

// EventCollection reads a site's event collection status. The assigned
// nodes and their reports come from one statement, so the count of
// reporting nodes always matches the reports.
func (t *Tx) EventCollection(ctx context.Context, siteID string) (EventCollection, error) {
	var out EventCollection
	err := t.tx.QueryRow(ctx, `SELECT received_at, occurred_at FROM security_events WHERE site_id=$1
		ORDER BY received_at DESC, occurred_at DESC, event_id DESC LIMIT 1`, siteID).
		Scan(&out.LastReceivedAt, &out.LastOccurredAt)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return out, mapErr(err)
	}
	rows, err := t.tx.Query(ctx, `SELECT now(), o.queued, o.dropped, o.reported_at
		FROM node_sites s LEFT JOIN node_event_output o ON o.node_id = s.node_id WHERE s.site_id=$1`, siteID)
	if err != nil {
		return out, mapErr(err)
	}
	defer rows.Close()
	for rows.Next() {
		var queued *int64
		var dropped map[string]int64
		var at *time.Time
		if err := rows.Scan(&out.CheckedAt, &queued, &dropped, &at); err != nil {
			return out, mapErr(err)
		}
		out.NodesAssigned++
		if queued != nil && at != nil {
			out.Reports = append(out.Reports, EventReport{Queued: *queued, Dropped: dropped, ReportedAt: *at})
		}
	}
	if err := rows.Err(); err != nil {
		return out, mapErr(err)
	}
	if out.NodesAssigned == 0 {
		if err := t.tx.QueryRow(ctx, `SELECT now()`).Scan(&out.CheckedAt); err != nil {
			return out, mapErr(err)
		}
	}
	return out, nil
}
