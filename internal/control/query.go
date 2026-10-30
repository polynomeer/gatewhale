package control

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"math"
	"slices"
	"strings"
	"time"

	"github.com/polynomeer/gatewhale/internal/nodeproto"
	"github.com/polynomeer/gatewhale/internal/storage"
	"github.com/polynomeer/gatewhale/internal/telemetry"
)

// Query bounds from docs/06 section 4.
const (
	DefaultPageSize = 50
	MaxPageSize     = 200
	MaxQueryPeriod  = 7 * 24 * time.Hour
	// EventRetention and AuditRetention are the queryable history of each
	// list (docs/06 sections 4 and 5).
	EventRetention = 14 * 24 * time.Hour
	AuditRetention = 180 * 24 * time.Hour
)

// ErrBadCursor is a cursor that was not issued for this query.
var ErrBadCursor = errors.New("control: cursor not valid for this query")

// SetCursorKey sets the HMAC key that signs page cursors; it must be at
// least 32 bytes and stable across restarts for cursors to survive them.
func (s *Service) SetCursorKey(key []byte) error {
	if len(key) < 32 {
		return errors.New("control: cursor key must be at least 32 bytes")
	}
	s.cursorKey = append([]byte(nil), key...)
	return nil
}

// ListQuery is a time-range page request for one site.
type ListQuery struct {
	SiteID   string
	From, To time.Time
	Decision string // security events only
	Limit    int
	Cursor   string
}

// cursorState is what a cursor carries: the position after the last item
// returned and a hash of the query it belongs to. The HMAC over it binds
// the cursor to that query, so it cannot be moved to another site, period,
// or filter, or edited (docs/06 section 4).
type cursorState struct {
	Query string    `json:"q"`
	Time  time.Time `json:"t"`
	ID    string    `json:"i"`
}

func (s *Service) queryHash(kind string, q ListQuery) string {
	sum := sha256.Sum256([]byte(strings.Join([]string{kind, q.SiteID, q.From.UTC().Format(time.RFC3339Nano), q.To.UTC().Format(time.RFC3339Nano), q.Decision}, "\x00")))
	return hex.EncodeToString(sum[:])
}

func (s *Service) sign(payload []byte) string {
	m := hmac.New(sha256.New, s.cursorKey)
	m.Write(payload)
	return base64.RawURLEncoding.EncodeToString(payload) + "." + base64.RawURLEncoding.EncodeToString(m.Sum(nil))
}

func (s *Service) encodeCursor(kind string, q ListQuery, t time.Time, id string) (string, error) {
	b, err := json.Marshal(cursorState{Query: s.queryHash(kind, q), Time: t.UTC(), ID: id})
	if err != nil {
		return "", err
	}
	return s.sign(b), nil
}

func (s *Service) decodeCursor(kind string, q ListQuery) (*cursorState, error) {
	if q.Cursor == "" {
		return nil, nil
	}
	body, mac, ok := strings.Cut(q.Cursor, ".")
	payload, err1 := base64.RawURLEncoding.DecodeString(body)
	got, err2 := base64.RawURLEncoding.DecodeString(mac)
	if !ok || err1 != nil || err2 != nil || len(q.Cursor) > 4096 {
		return nil, ErrBadCursor
	}
	m := hmac.New(sha256.New, s.cursorKey)
	m.Write(payload)
	if !hmac.Equal(got, m.Sum(nil)) {
		return nil, ErrBadCursor
	}
	var c cursorState
	if json.Unmarshal(payload, &c) != nil || c.Query != s.queryHash(kind, q) || !uuidPattern.MatchString(c.ID) {
		return nil, ErrBadCursor
	}
	return &c, nil
}

// checkRange applies the docs/06 bounds: a period of at most seven days,
// within the retention window, and a page of 1 to 200 items.
func (s *Service) checkRange(q *ListQuery, retention time.Duration) error {
	if s.cursorKey == nil {
		return errors.New("control: no cursor key configured")
	}
	if !uuidPattern.MatchString(q.SiteID) {
		return ErrNotFound
	}
	now := s.now()
	switch {
	case !q.From.Before(q.To):
		return &ValidationError{Problems: []string{"from must be before to"}}
	case q.To.Sub(q.From) > MaxQueryPeriod:
		return &ValidationError{Problems: []string{"the period is longer than 7 days"}}
	case q.From.Before(now.Add(-retention)):
		return &ValidationError{Problems: []string{"from is outside the retention period"}}
	}
	if q.Limit == 0 {
		q.Limit = DefaultPageSize
	}
	if q.Limit < 1 || q.Limit > MaxPageSize {
		return &ValidationError{Problems: []string{"limit must be 1 to 200"}}
	}
	return nil
}

// EventPage is a page of security events (SecurityEventPage).
type EventPage struct {
	Items      []json.RawMessage `json:"items"`
	NextCursor *string           `json:"next_cursor"`
}

// ListSecurityEvents returns one page of a site's security events.
func (s *Service) ListSecurityEvents(ctx context.Context, q ListQuery) (EventPage, error) {
	page := EventPage{Items: []json.RawMessage{}}
	switch q.Decision {
	case "", "allow", "block", "error", "cancelled":
	default:
		return page, &ValidationError{Problems: []string{"decision is not a known decision"}}
	}
	if err := s.checkRange(&q, EventRetention); err != nil {
		return page, err
	}
	cur, err := s.decodeCursor("security", q)
	if err != nil {
		return page, err
	}
	p := storage.Page{From: q.From, To: q.To, Limit: q.Limit + 1}
	if cur != nil {
		p.BeforeTime, p.BeforeID = &cur.Time, cur.ID
	}
	var rows []storage.EventRow
	err = s.store.InTx(ctx, func(tx *storage.Tx) error {
		var err error
		rows, err = tx.ListSecurityEvents(ctx, q.SiteID, q.Decision, p)
		return err
	})
	if err != nil {
		return page, err
	}
	if len(rows) > q.Limit {
		last := rows[q.Limit-1]
		c, err := s.encodeCursor("security", q, last.OccurredAt, last.ID)
		if err != nil {
			return page, err
		}
		page.NextCursor = &c
		rows = rows[:q.Limit]
	}
	for _, r := range rows {
		// Re-encode through the event type, so only fields of the security
		// event schema are ever returned, whatever the stored payload holds.
		var ev telemetry.Event
		if err := json.Unmarshal(r.Payload, &ev); err != nil {
			return page, errors.New("control: stored security event does not decode")
		}
		b, err := json.Marshal(ev)
		if err != nil {
			return page, err
		}
		page.Items = append(page.Items, b)
	}
	return page, nil
}

// AuditView is one audit record (AuditEvent).
type AuditView struct {
	ID         string    `json:"id"`
	SiteID     *string   `json:"site_id"`
	OccurredAt time.Time `json:"occurred_at"`
	Actor      string    `json:"actor"`
	Action     string    `json:"action"`
	ResourceID string    `json:"resource_id"`
	RequestID  string    `json:"request_id"`
	Reason     string    `json:"reason"`
}

// AuditPage is a page of audit records (AuditEventPage).
type AuditPage struct {
	Items      []AuditView `json:"items"`
	NextCursor *string     `json:"next_cursor"`
}

// ListAuditEvents returns one page of a site's audit records.
func (s *Service) ListAuditEvents(ctx context.Context, q ListQuery) (AuditPage, error) {
	page := AuditPage{Items: []AuditView{}}
	q.Decision = ""
	if err := s.checkRange(&q, AuditRetention); err != nil {
		return page, err
	}
	cur, err := s.decodeCursor("audit", q)
	if err != nil {
		return page, err
	}
	p := storage.Page{From: q.From, To: q.To, Limit: q.Limit + 1}
	if cur != nil {
		p.BeforeTime, p.BeforeID = &cur.Time, cur.ID
	}
	var rows []storage.AuditRow
	err = s.store.InTx(ctx, func(tx *storage.Tx) error {
		var err error
		rows, err = tx.ListAuditEvents(ctx, q.SiteID, p)
		return err
	})
	if err != nil {
		return page, err
	}
	if len(rows) > q.Limit {
		last := rows[q.Limit-1]
		c, err := s.encodeCursor("audit", q, last.OccurredAt, last.ID)
		if err != nil {
			return page, err
		}
		page.NextCursor = &c
		rows = rows[:q.Limit]
	}
	for _, r := range rows {
		var detail struct {
			Reason string `json:"reason"`
		}
		json.Unmarshal(r.Detail, &detail)
		page.Items = append(page.Items, AuditView{ID: r.ID, SiteID: r.SiteID, OccurredAt: r.OccurredAt.UTC(), Actor: r.Actor,
			Action: r.Action, ResourceID: r.ResourceID, RequestID: r.RequestID, Reason: detail.Reason})
	}
	return page, nil
}

// Traffic history bounds of ADR027.
const (
	TrafficRetention    = 8 * 24 * time.Hour
	MaxTrafficMinutes   = 6 * time.Hour
	MaxTrafficHours     = 7 * 24 * time.Hour
	TrafficPruneEvery   = 10 * time.Minute
	trafficBucketMinute = "minute"
	trafficBucketHour   = "hour"
)

// TrafficSeries is one bucket of a site traffic summary.
type TrafficSeries struct {
	Start time.Time `json:"start"`
	storage.Outcomes
}

// TrafficSummary is a site's request outcomes over a period (ADR027).
// Series holds only buckets with recorded traffic; a missing bucket is no
// record, not a proven zero.
type TrafficSummary struct {
	SiteID         string           `json:"site_id"`
	From           time.Time        `json:"from"`
	To             time.Time        `json:"to"`
	Bucket         string           `json:"bucket"`
	LastRecordedAt *time.Time       `json:"last_recorded_at"`
	Totals         storage.Outcomes `json:"totals"`
	Series         []TrafficSeries  `json:"series"`
}

// SiteTraffic returns a site's traffic summary in minute buckets (at most
// six hours) or hour buckets (at most seven days) within the retention.
func (s *Service) SiteTraffic(ctx context.Context, siteID string, from, to time.Time, bucket string) (TrafficSummary, error) {
	out := TrafficSummary{SiteID: siteID, From: from.UTC(), To: to.UTC(), Bucket: bucket, Series: []TrafficSeries{}}
	if !uuidPattern.MatchString(siteID) {
		return out, ErrNotFound
	}
	limit := MaxTrafficHours
	switch bucket {
	case trafficBucketHour:
	case trafficBucketMinute:
		limit = MaxTrafficMinutes
	default:
		return out, &ValidationError{Problems: []string{"bucket must be minute or hour"}}
	}
	switch {
	case !from.Before(to):
		return out, &ValidationError{Problems: []string{"from must be before to"}}
	case to.Sub(from) > limit:
		return out, &ValidationError{Problems: []string{"the period is too long for the bucket"}}
	case from.Before(s.now().Add(-TrafficRetention)):
		return out, &ValidationError{Problems: []string{"from is outside the retention period"}}
	}
	// Whole UTC buckets: from rounds down and to up, so no bucket in the
	// series is partial; the response echoes the aligned period.
	unit := time.Hour
	if bucket == trafficBucketMinute {
		unit = time.Minute
	}
	from = from.UTC().Truncate(unit)
	if t := to.UTC().Truncate(unit); t.Before(to) {
		to = t.Add(unit)
	} else {
		to = t
	}
	out.From, out.To = from, to
	var rows []storage.TrafficBucket
	err := s.store.InTx(ctx, func(tx *storage.Tx) error {
		var err error
		rows, out.LastRecordedAt, err = tx.SiteTraffic(ctx, siteID, from, to, bucket)
		return err
	})
	if err != nil {
		return out, err
	}
	for _, r := range rows {
		out.Series = append(out.Series, TrafficSeries{Start: r.Start.UTC(), Outcomes: r.Outcomes})
		out.Totals = out.Totals.SaturatingAdd(r.Outcomes)
	}
	if out.LastRecordedAt != nil {
		t := out.LastRecordedAt.UTC()
		out.LastRecordedAt = &t
	}
	return out, nil
}

// EventLoss sums the last event queue reports of a site's nodes. Each
// node counts from its own engine start, and a node serving several sites
// reports one queue for all of them. Queued and DroppedTotal are null when
// no node reports, which is no report rather than zero losses.
type EventLoss struct {
	NodesAssigned  int              `json:"nodes_assigned"`
	NodesReporting int              `json:"nodes_reporting"`
	OldestReportAt *time.Time       `json:"oldest_report_at"`
	Queued         *int64           `json:"queued"`
	DroppedTotal   *int64           `json:"dropped_total"`
	Dropped        map[string]int64 `json:"dropped"`
}

// EventCollection is a site's event collection status (ADR028). The lag
// is the receive time of the most recently received event minus its
// occurrence time, which is the node's clock, so it includes clock skew
// and may be negative.
type EventCollection struct {
	SiteID         string     `json:"site_id"`
	CheckedAt      time.Time  `json:"checked_at"`
	LastReceivedAt *time.Time `json:"last_received_at"`
	LastOccurredAt *time.Time `json:"last_occurred_at"`
	LagSeconds     *float64   `json:"lag_seconds"`
	EventLoss      EventLoss  `json:"event_loss"`
}

// SiteEventCollection returns a site's event collection status.
func (s *Service) SiteEventCollection(ctx context.Context, siteID string) (EventCollection, error) {
	out := EventCollection{SiteID: siteID, EventLoss: EventLoss{Dropped: map[string]int64{}}}
	if !uuidPattern.MatchString(siteID) {
		return out, ErrNotFound
	}
	var c storage.EventCollection
	err := s.store.InTx(ctx, func(tx *storage.Tx) error {
		var err error
		c, err = tx.EventCollection(ctx, siteID)
		return err
	})
	if err != nil {
		return out, err
	}
	utc := func(t *time.Time) *time.Time {
		if t == nil {
			return nil
		}
		u := t.UTC()
		return &u
	}
	out.CheckedAt = c.CheckedAt.UTC()
	out.LastReceivedAt, out.LastOccurredAt = utc(c.LastReceivedAt), utc(c.LastOccurredAt)
	if c.LastReceivedAt != nil && c.LastOccurredAt != nil {
		lag := c.LastReceivedAt.Sub(*c.LastOccurredAt).Seconds()
		out.LagSeconds = &lag
	}
	l := &out.EventLoss
	l.NodesAssigned = c.NodesAssigned
	var queued, total int64
	for _, r := range c.Reports {
		// A stored reason outside the protocol makes the report unreadable,
		// not smaller; ingest already refuses to store one.
		if !knownLosses(r.Dropped) {
			continue
		}
		l.NodesReporting++
		if l.OldestReportAt == nil || r.ReportedAt.Before(*l.OldestReportAt) {
			l.OldestReportAt = utc(&r.ReportedAt)
		}
		queued = saturatingAdd(queued, r.Queued)
		for reason, n := range r.Dropped {
			l.Dropped[reason] = saturatingAdd(l.Dropped[reason], n)
			total = saturatingAdd(total, n)
		}
	}
	if l.NodesReporting > 0 {
		l.Queued, l.DroppedTotal = &queued, &total
	}
	return out, nil
}

func knownLosses(d map[string]int64) bool {
	for reason, n := range d {
		if n < 0 || !slices.Contains(nodeproto.EventDropReasons, reason) {
			return false
		}
	}
	return true
}

// saturatingAdd adds two non-negative counts, stopping at the int64
// maximum.
func saturatingAdd(a, b int64) int64 {
	if a > math.MaxInt64-b {
		return math.MaxInt64
	}
	return a + b
}

// PruneTraffic deletes traffic history older than the retention.
func (s *Service) PruneTraffic(ctx context.Context) (int64, error) {
	var n int64
	err := s.store.InTx(ctx, func(tx *storage.Tx) error {
		var err error
		n, err = tx.PruneTraffic(ctx, s.now().Add(-TrafficRetention))
		return err
	})
	return n, err
}
