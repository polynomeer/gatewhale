package storage

import (
	"context"
	"encoding/json"
	"errors"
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
