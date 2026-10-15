//go:build postgres

package control

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"
)

func TestSecurityEventPages(t *testing.T) {
	svc, pool := newService(t)
	a, _ := svc.CreateSite(ctx, alice, idem("a"), siteInput("a.example"))
	b, _ := svc.CreateSite(ctx, alice, idem("b"), siteInput("b.example"))
	base := time.Date(2026, 10, 14, 0, 0, 0, 0, time.UTC)
	for i := 0; i < 5; i++ {
		decision := "block"
		if i%2 == 0 {
			decision = "allow"
		}
		id := fmt.Sprintf("00000000-0000-4000-8000-%012d", i+1)
		payload := fmt.Sprintf(`{"event_id":%q,"decision":%q,"body_bytes_seen":%d,"secret_field":"must not be returned"}`, id, decision, i)
		pool.Exec(ctx, `INSERT INTO security_events (event_id,occurred_at,site_id,request_id,decision,inspection,payload) VALUES ($1,$2,$3,'r',$4,'complete',$5::jsonb)`,
			id, base.Add(time.Duration(i)*time.Minute), a.ID, decision, payload)
	}
	pool.Exec(ctx, `INSERT INTO security_events (event_id,occurred_at,site_id,request_id,decision,inspection,payload) VALUES (gen_random_uuid(),$1,$2,'r','block','complete','{"event_id":"00000000-0000-4000-8000-0000000000bb"}')`, base, b.ID)

	q := ListQuery{SiteID: a.ID, From: base, To: base.Add(time.Hour), Limit: 2}
	var seen []float64
	for page := 0; ; page++ {
		p, err := svc.ListSecurityEvents(ctx, q)
		if err != nil {
			t.Fatal(err)
		}
		for _, it := range p.Items {
			var e map[string]any
			json.Unmarshal(it, &e)
			if e["event_id"] == "" || e["secret_field"] != nil {
				t.Fatalf("item %s: another site's event or a field outside the schema", it)
			}
			seen = append(seen, e["body_bytes_seen"].(float64))
		}
		if p.NextCursor == nil {
			break
		}
		q.Cursor = *p.NextCursor
		if page > 5 {
			t.Fatal("pagination does not end")
		}
	}
	if fmt.Sprint(seen) != "[4 3 2 1 0]" {
		t.Fatalf("pages returned %v, want newest first without gaps or repeats", seen)
	}

	blocks, _ := svc.ListSecurityEvents(ctx, ListQuery{SiteID: a.ID, From: base, To: base.Add(time.Hour), Decision: "block"})
	if len(blocks.Items) != 2 {
		t.Fatalf("decision filter returned %d items", len(blocks.Items))
	}

	first, _ := svc.ListSecurityEvents(ctx, ListQuery{SiteID: a.ID, From: base, To: base.Add(time.Hour), Limit: 1})
	cur := *first.NextCursor
	misuse := map[string]ListQuery{
		"other site":   {SiteID: b.ID, From: base, To: base.Add(time.Hour), Limit: 1, Cursor: cur},
		"other period": {SiteID: a.ID, From: base, To: base.Add(2 * time.Hour), Limit: 1, Cursor: cur},
		"other filter": {SiteID: a.ID, From: base, To: base.Add(time.Hour), Decision: "allow", Limit: 1, Cursor: cur},
		"tampered":     {SiteID: a.ID, From: base, To: base.Add(time.Hour), Limit: 1, Cursor: "x" + cur[1:]},
		"not a cursor": {SiteID: a.ID, From: base, To: base.Add(time.Hour), Limit: 1, Cursor: "abc"},
		"forged mac":   {SiteID: a.ID, From: base, To: base.Add(time.Hour), Limit: 1, Cursor: strings.Split(cur, ".")[0] + ".AAAA"},
	}
	for name, mq := range misuse {
		if _, err := svc.ListSecurityEvents(ctx, mq); !errors.Is(err, ErrBadCursor) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := svc.ListAuditEvents(ctx, ListQuery{SiteID: a.ID, From: base, To: base.Add(time.Hour), Limit: 1, Cursor: cur}); !errors.Is(err, ErrBadCursor) {
		t.Errorf("security cursor accepted by the audit list: %v", err)
	}

	var ve *ValidationError
	for name, bad := range map[string]ListQuery{
		"reversed":        {SiteID: a.ID, From: base.Add(time.Hour), To: base},
		"over 7 days":     {SiteID: a.ID, From: base.Add(-8 * 24 * time.Hour), To: base},
		"past retention":  {SiteID: a.ID, From: base.Add(-15 * 24 * time.Hour), To: base.Add(-15*24*time.Hour + time.Hour)},
		"limit too large": {SiteID: a.ID, From: base, To: base.Add(time.Hour), Limit: 201},
		"bad decision":    {SiteID: a.ID, From: base, To: base.Add(time.Hour), Decision: "maybe"},
	} {
		if _, err := svc.ListSecurityEvents(ctx, bad); !errors.As(err, &ve) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestAuditEventPages(t *testing.T) {
	svc, _ := newService(t)
	a, _ := svc.CreateSite(ctx, alice, idem("a"), siteInput("a.example"))
	svc.CreatePolicy(ctx, alice, idem("p"), a.ID, PolicyInput{RouteID: a.Routes[0].ID, Name: "root", Reason: "protect the root route"})
	now := time.Now().UTC()
	svc.now = func() time.Time { return now }
	page, err := svc.ListAuditEvents(ctx, ListQuery{SiteID: a.ID, From: now.Add(-time.Hour), To: now.Add(time.Hour), Limit: 1})
	if err != nil || len(page.Items) != 1 || page.NextCursor == nil {
		t.Fatalf("first page: %+v, %v", page, err)
	}
	if page.Items[0].Action != "policy.create" || page.Items[0].Reason != "protect the root route" || page.Items[0].Actor != "alice" {
		t.Fatalf("newest record = %+v", page.Items[0])
	}
	next, err := svc.ListAuditEvents(ctx, ListQuery{SiteID: a.ID, From: now.Add(-time.Hour), To: now.Add(time.Hour), Limit: 1, Cursor: *page.NextCursor})
	if err != nil || len(next.Items) != 1 || next.Items[0].Action != "site.create" || next.NextCursor != nil {
		t.Fatalf("second page: %+v, %v", next, err)
	}
}

// Rows with the same timestamp page by event_id without gaps or repeats.
func TestPagesAcrossEqualTimestamps(t *testing.T) {
	svc, pool := newService(t)
	a, _ := svc.CreateSite(ctx, alice, idem("a"), siteInput("a.example"))
	at := time.Date(2026, 10, 14, 12, 0, 0, 0, time.UTC)
	for i := 0; i < 4; i++ {
		id := fmt.Sprintf("00000000-0000-4000-8000-%012d", 10+i)
		pool.Exec(ctx, `INSERT INTO security_events (event_id,occurred_at,site_id,request_id,decision,inspection,payload) VALUES ($1,$2,$3,'r','block','complete',$4::jsonb)`,
			id, at, a.ID, fmt.Sprintf(`{"event_id":%q}`, id))
	}
	q := ListQuery{SiteID: a.ID, From: at.Add(-time.Minute), To: at.Add(time.Minute), Limit: 1}
	var ids []string
	for i := 0; i < 10; i++ {
		p, err := svc.ListSecurityEvents(ctx, q)
		if err != nil {
			t.Fatal(err)
		}
		for _, it := range p.Items {
			var e map[string]any
			json.Unmarshal(it, &e)
			ids = append(ids, e["event_id"].(string)[30:])
		}
		if p.NextCursor == nil {
			break
		}
		q.Cursor = *p.NextCursor
	}
	if fmt.Sprint(ids) != "[000013 000012 000011 000010]" {
		t.Fatalf("pages = %v", ids)
	}
}

// Audit history reaches back 180 days, beyond the 14 days of events.
func TestAuditRetentionIsLonger(t *testing.T) {
	svc, _ := newService(t)
	a, _ := svc.CreateSite(ctx, alice, idem("a"), siteInput("a.example"))
	old := time.Date(2026, 9, 20, 0, 0, 0, 0, time.UTC) // 25 days before svc.now
	if _, err := svc.ListAuditEvents(ctx, ListQuery{SiteID: a.ID, From: old, To: old.Add(24 * time.Hour)}); err != nil {
		t.Fatalf("audit 25 days back: %v", err)
	}
	var ve *ValidationError
	if _, err := svc.ListSecurityEvents(ctx, ListQuery{SiteID: a.ID, From: old, To: old.Add(24 * time.Hour)}); !errors.As(err, &ve) {
		t.Fatalf("events 25 days back: %v", err)
	}
}
