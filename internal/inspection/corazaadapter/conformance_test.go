package corazaadapter

import (
	"bufio"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/corazawaf/coraza/v3"
	"github.com/corazawaf/coraza/v3/experimental/plugins/plugintypes"
	"github.com/corazawaf/coraza/v3/types"

	"github.com/polynomeer/gatewhale/third_party/coreruleset"
)

// These tests pin behavior of Coraza v3.8.1 with CRS v4.25.2 that later
// stages build on (docs/04 section 3, docs/05 section 3). They observe the
// engine directly; they are not GateWhale verdict tests.

func lockValue(t *testing.T, key string) string {
	t.Helper()
	f, err := os.Open(filepath.Join("..", "..", "..", "deploy", "versions.lock.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		if k, v, ok := strings.Cut(sc.Text(), ":"); ok && k == key {
			return strings.TrimSpace(v)
		}
	}
	t.Fatalf("lock key %s not found", key)
	return ""
}

func TestCRSTreeMatchesLock(t *testing.T) {
	got, err := coreruleset.TreeSHA256(coreruleset.FS)
	if err != nil {
		t.Fatal(err)
	}
	if want := lockValue(t, "crs_tree_sha256"); got != want {
		t.Fatalf("embedded CRS tree sha256 = %s, lock says %s", got, want)
	}
}

func newWAF(t *testing.T, engineMode string) coraza.WAF {
	t.Helper()
	waf, err := coraza.NewWAF(coraza.NewWAFConfig().
		WithRootFS(coreruleset.FS).
		WithDirectives(strings.Join([]string{
			"SecRuleEngine " + engineMode,
			"SecRequestBodyAccess On",
			"Include crs-setup.conf.example",
			"Include rules/*.conf",
		}, "\n")))
	if err != nil {
		t.Fatalf("CRS does not load in the pinned Coraza: %v", err)
	}
	return waf
}

func vars(t *testing.T, tx types.Transaction) plugintypes.TransactionVariables {
	t.Helper()
	st, ok := tx.(plugintypes.TransactionState)
	if !ok {
		t.Fatal("transaction does not expose plugintypes.TransactionState; anomaly score and parser state are unreadable")
	}
	return st.Variables()
}

func testInboundScore(t *testing.T, tx types.Transaction) int {
	t.Helper()
	v := vars(t, tx).TX().Get("blocking_inbound_anomaly_score")
	if len(v) != 1 {
		t.Fatalf("TX:blocking_inbound_anomaly_score has %d values", len(v))
	}
	n, err := strconv.Atoi(v[0])
	if err != nil {
		t.Fatal(err)
	}
	return n
}

func begin(waf coraza.WAF, method, uri string, headers ...string) types.Transaction {
	tx := waf.NewTransaction()
	tx.ProcessConnection("192.0.2.10", 40000, "10.0.0.2", 10000)
	tx.ProcessURI(uri, method, "HTTP/1.1")
	tx.AddRequestHeader("Host", "app.gatewhale.test")
	for i := 0; i+1 < len(headers); i += 2 {
		tx.AddRequestHeader(headers[i], headers[i+1])
	}
	return tx
}

func finish(t *testing.T, tx types.Transaction) {
	t.Helper()
	tx.ProcessLogging()
	if err := tx.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
}

// Phase 1 does not interrupt for a query-string attack with CRS defaults; the
// blocking evaluation (rule 949110) runs in phase 2, so ProcessRequestBody
// must run even for body-less requests (FR02).
func TestBodylessAttackBlocksInPhase2(t *testing.T) {
	waf := newWAF(t, "On")
	tx := begin(waf, "GET", "/search?q=1%27%20OR%20%271%27%3D%271")
	defer finish(t, tx)

	if it := tx.ProcessRequestHeaders(); it != nil {
		t.Fatalf("phase 1 interruption = %+v, want none with CRS defaults", it)
	}
	it, err := tx.ProcessRequestBody()
	if err != nil {
		t.Fatal(err)
	}
	if it == nil || it.RuleID != 949110 || it.Action != "deny" || it.Status != 403 {
		t.Fatalf("phase 2 interruption = %+v, want rule 949110 deny 403", it)
	}
	if s := testInboundScore(t, tx); s < 5 {
		t.Fatalf("inbound anomaly score = %d, want >= 5", s)
	}
}

func TestCleanRequestPasses(t *testing.T) {
	waf := newWAF(t, "On")
	tx := begin(waf, "GET", "/search?q=whale")
	defer finish(t, tx)
	if it := tx.ProcessRequestHeaders(); it != nil {
		t.Fatalf("phase 1 interruption = %+v", it)
	}
	if it, err := tx.ProcessRequestBody(); it != nil || err != nil {
		t.Fatalf("phase 2 = %+v, %v", it, err)
	}
	if s := testInboundScore(t, tx); s != 0 {
		t.Fatalf("inbound anomaly score = %d, want 0", s)
	}
}

// jsonSelector is the explicit body processor selection GateWhale must
// generate. CRS v4.25.2 does not select the JSON processor for
// application/json under Coraza (that rule lives in Coraza's recommended
// config, which GateWhale does not load), so without it JSON bodies are parsed
// as URL-encoded (docs/04 section 3).
const jsonSelector = `SecRule REQUEST_HEADERS:Content-Type "@rx (?i)^application/json" "id:10001,phase:1,pass,nolog,ctl:requestBodyProcessor=JSON"`

func newWAFWith(t *testing.T, engineMode string, extra ...string) coraza.WAF {
	t.Helper()
	directives := append([]string{
		"SecRuleEngine " + engineMode,
		"SecRequestBodyAccess On",
	}, extra...)
	directives = append(directives, "Include crs-setup.conf.example", "Include rules/*.conf")
	waf, err := coraza.NewWAF(coraza.NewWAFConfig().WithRootFS(coreruleset.FS).WithDirectives(strings.Join(directives, "\n")))
	if err != nil {
		t.Fatalf("CRS does not load in the pinned Coraza: %v", err)
	}
	return waf
}

func jsonTx(waf coraza.WAF, body []byte) types.Transaction {
	return begin(waf, "POST", "/api", "Content-Type", "application/json", "Content-Length", strconv.Itoa(len(body)))
}

// Guards the docs/04 warning: CRS alone leaves application/json on the
// URL-encoded processor, so a JSON attack is not parsed as JSON fields.
func TestCRSAloneDoesNotSelectJSONProcessor(t *testing.T) {
	waf := newWAF(t, "On")
	body := []byte(`{"q":"whale"}`)
	tx := jsonTx(waf, body)
	defer finish(t, tx)
	tx.ProcessRequestHeaders()
	tx.WriteRequestBody(body)
	tx.ProcessRequestBody()
	if p := vars(t, tx).RequestBodyProcessor().Get(); p != "URLENCODED" {
		t.Fatalf("REQBODY_PROCESSOR = %q; CRS now selects a processor itself, revisit the generated selector", p)
	}
}

// WriteRequestBody reports interruption, bytes written, and error separately
// (docs/04 section 3). With the explicit selector, JSON fields appear in
// ARGS_POST as json.<key> and the attack is scored and blocked in phase 2.
func TestJSONBodyWithExplicitProcessor(t *testing.T) {
	waf := newWAFWith(t, "On", jsonSelector)
	body := []byte(`{"q":"1' OR '1'='1"}`)
	tx := jsonTx(waf, body)
	defer finish(t, tx)

	if it := tx.ProcessRequestHeaders(); it != nil {
		t.Fatalf("phase 1 interruption = %+v", it)
	}
	it, n, err := tx.WriteRequestBody(body)
	if it != nil || err != nil || n != len(body) {
		t.Fatalf("WriteRequestBody = %+v, %d, %v; want nil, %d, nil", it, n, err, len(body))
	}
	it, err = tx.ProcessRequestBody()
	if err != nil {
		t.Fatal(err)
	}
	v := vars(t, tx)
	if p := v.RequestBodyProcessor().Get(); p != "JSON" {
		t.Fatalf("REQBODY_PROCESSOR = %q, want JSON", p)
	}
	if e := v.RequestBodyError().Get(); e != "0" {
		t.Fatalf("REQBODY_ERROR = %q, want 0", e)
	}
	if got := v.ArgsPost().Get("json.q"); len(got) != 1 {
		t.Fatalf("ARGS_POST json.q = %v; JSON field naming differs from json.<key>", got)
	}
	if it == nil || it.RuleID != 949110 {
		t.Fatalf("phase 2 interruption = %+v, want rule 949110", it)
	}
}

// A malformed JSON body sets REQBODY_ERROR, but nothing in CRS interrupts on
// it, in either mode: ProcessRequestBody returns no error and no interruption.
// The adapter must turn parser errors into invalid_input itself (INV02,
// INV07); an absent interruption is never proof of complete inspection.
func TestMalformedJSONIsNotRejectedByCRS(t *testing.T) {
	for _, mode := range []string{"On", "DetectionOnly"} {
		t.Run(mode, func(t *testing.T) {
			waf := newWAFWith(t, mode, jsonSelector)
			body := []byte(`{"q":`)
			tx := jsonTx(waf, body)
			defer finish(t, tx)
			tx.ProcessRequestHeaders()
			if _, _, err := tx.WriteRequestBody(body); err != nil {
				t.Fatal(err)
			}
			it, err := tx.ProcessRequestBody()
			if e := vars(t, tx).RequestBodyError().Get(); e != "1" {
				t.Fatalf("REQBODY_ERROR = %q (err=%v), want 1", e, err)
			}
			if it != nil || err != nil {
				t.Fatalf("ProcessRequestBody = %+v, %v; CRS now rejects parser errors itself, revisit the adapter", it, err)
			}
		})
	}
}

// DetectionOnly computes the same score but never interrupts, so would_block
// must come from the score, not from the interruption (docs/05 section 3).
func TestDetectionOnlyScoresWithoutInterrupting(t *testing.T) {
	waf := newWAF(t, "DetectionOnly")
	tx := begin(waf, "GET", "/search?q=1%27%20OR%20%271%27%3D%271")
	defer finish(t, tx)
	if it := tx.ProcessRequestHeaders(); it != nil {
		t.Fatalf("phase 1 interruption = %+v", it)
	}
	it, err := tx.ProcessRequestBody()
	if it != nil || err != nil || tx.IsInterrupted() {
		t.Fatalf("DetectionOnly interrupted: %+v %v", it, err)
	}
	if s := testInboundScore(t, tx); s < 5 {
		t.Fatalf("inbound anomaly score = %d, want >= 5", s)
	}
}
