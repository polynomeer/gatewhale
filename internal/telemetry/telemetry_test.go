package telemetry

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/polynomeer/gatewhale/internal/inspection"
	"github.com/polynomeer/gatewhale/internal/nodeproto"
)

const (
	node  = "00000000-0000-4000-8000-0000000000aa"
	site  = "00000000-0000-4000-8000-000000000001"
	route = "00000000-0000-4000-8000-000000000101"
	hash  = "b531dec013047f1df6f2d9cbe6a47fbeca2dc76829ca67d900faedf4932b1e8c"
)

var t0 = time.Date(2026, 10, 13, 6, 0, 0, 0, time.UTC)

func allowInput() EventInput {
	return EventInput{RequestID: "f60dd21304cbde6422daab3309cba25d", NodeID: node, SiteID: site, RouteID: route, PolicyHash: hash,
		Verdict: inspection.Verdict{Decision: inspection.DecisionAllow, Inspection: inspection.CoverageComplete,
			Reason: inspection.ReasonPassed, Mode: inspection.ModeBlock, BodyBytesSeen: 12},
		Started: t0, Finished: t0.Add(2800 * time.Microsecond)}
}

func schemaKeys(t *testing.T) (props []string, required []string) {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "..", "specs", "security-event.schema.json"))
	if err != nil {
		t.Fatal(err)
	}
	var s struct {
		Required   []string                   `json:"required"`
		Properties map[string]json.RawMessage `json:"properties"`
	}
	if err := json.Unmarshal(b, &s); err != nil {
		t.Fatal(err)
	}
	for k := range s.Properties {
		props = append(props, k)
	}
	sort.Strings(props)
	return props, s.Required
}

// Every serialized event has exactly the schema's properties, so the field
// allow-list is the schema itself (additionalProperties is false).
func TestEventMatchesSchemaShape(t *testing.T) {
	props, required := schemaKeys(t)
	ev, err := NewEvent(allowInput())
	if err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(ev)
	var m map[string]any
	json.Unmarshal(b, &m)
	var keys []string
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	if strings.Join(keys, ",") != strings.Join(props, ",") {
		t.Fatalf("event keys %v\nschema props %v", keys, props)
	}
	for _, r := range required {
		if _, ok := m[r]; !ok {
			t.Errorf("required %s missing", r)
		}
	}
	if m["inspection_ms"].(float64) != 2.8 || m["policy_version_id"] != LocalPolicyVersionID(hash) {
		t.Fatalf("event = %s", b)
	}
}

func TestEarlyRejectionHasNullIdentity(t *testing.T) {
	ev, err := NewEvent(EventInput{RequestID: "r1", NodeID: node, Started: t0, Finished: t0,
		Verdict: inspection.Verdict{Decision: inspection.DecisionError, Inspection: inspection.CoverageIncomplete,
			Reason: inspection.ReasonPolicyUnavailable, HTTPStatus: 503}})
	if err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(ev)
	for _, k := range []string{`"site_id":null`, `"route_id":null`, `"policy_version_id":null`, `"policy_hash":null`, `"mode":null`, `"matched_rules":[]`} {
		if !bytes.Contains(b, []byte(k)) {
			t.Errorf("missing %s in %s", k, b)
		}
	}
}

func TestNewEventRejectsInvalidInput(t *testing.T) {
	cases := map[string]func(*EventInput){
		"invalid verdict":      func(in *EventInput) { in.Verdict.Inspection = inspection.CoverageIncomplete },
		"allow without policy": func(in *EventInput) { in.PolicyHash = "" },
		"bad node id":          func(in *EventInput) { in.NodeID = "node-1" },
		"empty request id":     func(in *EventInput) { in.RequestID = "" },
		"long request id":      func(in *EventInput) { in.RequestID = strings.Repeat("a", 129) },
		"uppercase site":       func(in *EventInput) { in.SiteID = "0000000A-0000-4000-8000-000000000001" },
		"malformed hash":       func(in *EventInput) { in.PolicyHash = "abc" },
	}
	for name, mutate := range cases {
		in := allowInput()
		mutate(&in)
		if _, err := NewEvent(in); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestLocalPolicyVersionIDIsStableAndMarked(t *testing.T) {
	a, b := LocalPolicyVersionID(hash), LocalPolicyVersionID(hash)
	if a != b || !uuidPattern.MatchString(a) || a[14] != '8' {
		t.Fatalf("id = %s", a)
	}
	if LocalPolicyVersionID(strings.Repeat("0", 64)) == a {
		t.Fatal("different hashes gave the same id")
	}
}

func eventWith(reason inspection.ReasonCode) Event {
	in := allowInput()
	if reason != inspection.ReasonPassed {
		in.Verdict = inspection.Verdict{Decision: inspection.DecisionBlock, Inspection: inspection.CoverageIncomplete,
			Reason: reason, Mode: inspection.ModeBlock, HTTPStatus: 400}
	}
	ev, err := NewEvent(in)
	if err != nil {
		panic(err)
	}
	return ev
}

func TestQueueKeepsPriorityEventsWhenFull(t *testing.T) {
	q := NewQueue(3, 0)
	for i := 0; i < 3; i++ {
		if !q.Enqueue(eventWith(inspection.ReasonPassed)) {
			t.Fatal("pass event refused below capacity")
		}
	}
	if q.Enqueue(eventWith(inspection.ReasonPassed)) {
		t.Fatal("pass event accepted over capacity")
	}
	for i := 0; i < 3; i++ {
		if !q.Enqueue(eventWith(inspection.ReasonInvalidInput)) {
			t.Fatalf("priority event %d refused while pass events could be evicted", i)
		}
	}
	if q.Enqueue(eventWith(inspection.ReasonInvalidInput)) {
		t.Fatal("priority event accepted with only priority events queued")
	}
	d := q.Dropped()
	if d[DropQueueFullPass] != 1 || d[DropEvictedPass] != 3 || d[DropQueueFullPriority] != 1 || q.Len() != 3 {
		t.Fatalf("dropped = %v len = %d", d, q.Len())
	}
}

// The heartbeat carries the queue's loss counters and length, and every
// reason the queue counts is one the control plane accepts (ADR028).
func TestQueueOutput(t *testing.T) {
	q := NewQueue(1, 0)
	q.Enqueue(eventWith(inspection.ReasonInvalidInput))
	q.Enqueue(eventWith(inspection.ReasonInvalidInput))
	q.Count(DropBuild)
	out := q.Output()
	if out.Queued != 1 || out.Dropped[DropQueueFullPriority] != 1 || out.Dropped[DropBuild] != 1 || len(out.Dropped) != 2 {
		t.Fatalf("output = %+v", out)
	}
	for _, reason := range []string{DropQueueFullPass, DropQueueFullPriority, DropEvictedPass, DropEncode, DropBuild, DropWrite, DropOutputStalled} {
		if !slices.Contains(nodeproto.EventDropReasons, reason) {
			t.Errorf("%s is not a heartbeat loss reason", reason)
		}
	}
	if len(nodeproto.EventDropReasons) != 7 {
		t.Errorf("heartbeat loss reasons = %v", nodeproto.EventDropReasons)
	}
}

func TestQueueByteLimit(t *testing.T) {
	ev := eventWith(inspection.ReasonPassed)
	line, _ := json.Marshal(ev)
	q := NewQueue(100, 2*(len(line)+1))
	q.Enqueue(ev)
	q.Enqueue(ev)
	if q.Enqueue(ev) || q.Len() != 2 {
		t.Fatalf("byte limit not enforced: len %d", q.Len())
	}
}

type failWriter struct{}

func (failWriter) Write([]byte) (int, error) { return 0, errors.New("disk full") }

type lockedBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lockedBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *lockedBuffer) lines() []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return strings.Split(strings.TrimSpace(l.b.String()), "\n")
}

// Producers never block, even while the writer is stuck, and the drainer
// writes priority events first and empties the queue completely.
func TestQueueDrain(t *testing.T) {
	q := NewQueue(1000, 0)
	for i := 0; i < 600; i++ {
		q.Enqueue(eventWith(inspection.ReasonPassed))
	}
	q.Enqueue(eventWith(inspection.ReasonInvalidInput))
	var out lockedBuffer
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { q.Drain(ctx, &out); close(done) }()

	deadline := time.Now().Add(3 * time.Second)
	for q.Len() != 0 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	cancel()
	<-done
	lines := out.lines()
	if len(lines) != 601 || !strings.Contains(lines[0], `"reason_code":"invalid_input"`) {
		t.Fatalf("drained %d lines, first %.80s", len(lines), lines[0])
	}

	q2 := NewQueue(10, 0)
	q2.Enqueue(eventWith(inspection.ReasonPassed))
	ctx2, cancel2 := context.WithCancel(context.Background())
	cancel2()
	q2.Drain(ctx2, failWriter{})
	if q2.Dropped()[DropWrite] != 1 {
		t.Fatalf("write failure not counted: %v", q2.Dropped())
	}
}

func TestEnqueueNeverBlocks(t *testing.T) {
	q := NewQueue(10, 0)
	done := make(chan struct{})
	ev := eventWith(inspection.ReasonPassed)
	go func() {
		// The queue is full after 10 events; the rest must return at once.
		for i := 0; i < 1000; i++ {
			q.Enqueue(ev)
		}
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Enqueue blocked with no consumer")
	}
}

// Drained and evicted lines must not stay reachable from the queue.
func TestQueueReleasesDrainedLines(t *testing.T) {
	q := NewQueue(4, 0)
	for i := 0; i < 4; i++ {
		q.Enqueue(eventWith(inspection.ReasonPassed))
	}
	q.Enqueue(eventWith(inspection.ReasonInvalidInput)) // evicts one pass line
	backing := q.pass[:cap(q.pass)]
	q.take(10)
	for i, l := range backing {
		if l != nil {
			t.Fatalf("slot %d still holds a %d-byte line after drain", i, len(l))
		}
	}
	if q.pass != nil || q.priority != nil || q.bytes != 0 {
		t.Fatalf("queue not empty: pass=%d priority=%d bytes=%d", len(q.pass), len(q.priority), q.bytes)
	}
}

// Masking happens before an event can be queued, whatever inspector produced
// the matches: unsafe field names and categories never reach the queue
// (docs/09 section 6, INV08).
func TestEventMasksClientNamesBeforeQueueing(t *testing.T) {
	const secret = "tk_fake_51H8xY2eZvKYlo2C"
	in := allowInput()
	in.Verdict.WouldBlock = true
	in.Verdict.Mode = inspection.ModeDetectOnly
	in.Verdict.Reason = inspection.ReasonSignatureMatch
	in.Verdict.Matches = []inspection.RuleMatch{
		{RuleID: 942100, Category: "sqli", TargetName: "ARGS:" + secret},
		{RuleID: 941100, Category: "<" + secret + ">", TargetName: "ARGS:q"},
		{RuleID: 932100, Category: "rce", TargetName: secret},
	}
	in.FieldNames = map[string]bool{"q": true, strings.ToLower(secret): true}
	ev, err := NewEvent(in)
	if err != nil {
		t.Fatal(err)
	}
	q := NewQueue(0, 0)
	q.Enqueue(ev)
	var out bytes.Buffer
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	q.Drain(ctx, &out)
	if strings.Contains(out.String(), secret) {
		t.Fatalf("queued event contains the secret: %s", out.String())
	}
	got := ev.MatchedRules
	if got[0].TargetName != "ARGS:*" || got[1].Category != "unknown" || got[1].TargetName != "ARGS:q" || got[2].TargetName != "*" {
		t.Fatalf("matched rules = %+v", got)
	}
	b, err := os.ReadFile(filepath.Join("..", "..", "specs", "security-event.schema.json"))
	if err != nil {
		t.Fatal(err)
	}
	var schema struct {
		Properties struct {
			MatchedRules struct {
				Items struct {
					Properties map[string]struct {
						Pattern string `json:"pattern"`
					} `json:"properties"`
				} `json:"items"`
			} `json:"matched_rules"`
		} `json:"properties"`
	}
	if err := json.Unmarshal(b, &schema); err != nil {
		t.Fatal(err)
	}
	props := schema.Properties.MatchedRules.Items.Properties
	target, cat := regexp.MustCompile(props["target_name"].Pattern), regexp.MustCompile(props["category"].Pattern)
	for _, m := range got {
		if !target.MatchString(m.TargetName) || !cat.MatchString(m.Category) {
			t.Fatalf("%+v violates the schema patterns", m)
		}
	}
}

// Only names the policy declares are recorded; an undeclared ordinary name
// is masked too (S3-04).
func TestEventRecordsOnlyDeclaredFieldNames(t *testing.T) {
	in := allowInput()
	in.Verdict.WouldBlock = true
	in.Verdict.Mode = inspection.ModeDetectOnly
	in.Verdict.Reason = inspection.ReasonSignatureMatch
	in.Verdict.Matches = []inspection.RuleMatch{
		{RuleID: 942100, Category: "sqli", TargetName: "ARGS:Q"},
		{RuleID: 941100, Category: "xss", TargetName: "ARGS:note"},
		{RuleID: 920100, Category: "protocol", TargetName: "REQUEST_FILENAME"},
	}
	in.FieldNames = map[string]bool{"q": true}
	ev, err := NewEvent(in)
	if err != nil {
		t.Fatal(err)
	}
	if got := ev.MatchedRules; got[0].TargetName != "ARGS:Q" || got[1].TargetName != "ARGS:*" || got[2].TargetName != "REQUEST_FILENAME" {
		t.Fatalf("matched rules = %+v", got)
	}
	in.FieldNames = nil
	ev, _ = NewEvent(in)
	if ev.MatchedRules[0].TargetName != "ARGS:*" {
		t.Fatalf("nil allowlist kept %s", ev.MatchedRules[0].TargetName)
	}
}

// A policy from a signed bundle reports its real version; a malformed one
// is refused rather than written.
func TestBundleVersionIDIsUsed(t *testing.T) {
	in := allowInput()
	in.PolicyVersionID = "00000000-0000-4000-8000-0000000000a3"
	ev, err := NewEvent(in)
	if err != nil || ev.PolicyVersionID == nil || *ev.PolicyVersionID != in.PolicyVersionID {
		t.Fatalf("event version %v, %v", ev.PolicyVersionID, err)
	}
	in.PolicyVersionID = "not-a-uuid"
	if _, err := NewEvent(in); err == nil {
		t.Fatal("malformed policy_version_id accepted")
	}
}

// T26: events a stuck writer has taken are not in the queue; giving up on
// the writer counts them as output_stalled, so no loss goes uncounted.
func TestStalledWriterLossIsCounted(t *testing.T) {
	q := NewQueue(10, 1<<20)
	for i := 0; i < 3; i++ {
		q.Enqueue(Event{EventID: "e", ReasonCode: "blocked"})
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	release := make(chan struct{})
	defer close(release)
	go q.Drain(ctx, writerFunc(func(p []byte) (int, error) { <-release; return len(p), nil }))
	deadline := time.Now().Add(2 * time.Second)
	for q.InFlight() != 3 {
		if time.Now().After(deadline) {
			t.Fatalf("in flight %d, queued %d", q.InFlight(), q.Len())
		}
		time.Sleep(time.Millisecond)
	}
	if n := q.AbandonInFlight(); n != 3 || q.Dropped()[DropOutputStalled] != 3 || q.InFlight() != 0 {
		t.Fatalf("abandoned %d, dropped %v", n, q.Dropped())
	}
	if q.AbandonInFlight() != 0 || q.Dropped()[DropOutputStalled] != 3 {
		t.Fatal("a second call counted again")
	}
}

type writerFunc func([]byte) (int, error)

func (f writerFunc) Write(p []byte) (int, error) { return f(p) }
