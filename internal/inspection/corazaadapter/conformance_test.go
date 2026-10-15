package corazaadapter

import (
	"bufio"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"testing"

	"github.com/corazawaf/coraza/v3"
	"github.com/corazawaf/coraza/v3/experimental/plugins/plugintypes"
	"github.com/corazawaf/coraza/v3/types"

	"github.com/polynomeer/gatewhale/internal/inspection"
	"github.com/polynomeer/gatewhale/internal/inspection/formcheck"
	"github.com/polynomeer/gatewhale/internal/inspection/jsoncheck"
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

// OQ04: how the pinned Coraza JSON processor maps a body onto ARGS_POST.
// CRS inspects ARGS and ARGS_NAMES, so every string, number, and key of an
// accepted body must appear there, decoded, under a predictable name. The
// expected collection is computed independently from encoding/json:
//   - object members: <parent>.<key> (the root parent is "json");
//   - array elements: <parent>.<index>, and <parent> itself holds the
//     element count;
//   - a top-level scalar is treated as a one-element array;
//   - numbers keep their source text, booleans are "true"/"false", null is "";
//   - empty objects and arrays add nothing.
//
// Names are not unique: {"a.b":1,"a":{"b":2}} yields json.a.b twice. Both
// values stay in the collection, so neither escapes inspection.
func TestJSONFieldMappingToArgsPost(t *testing.T) {
	waf := newWAFWith(t, "DetectionOnly", jsonSelector)
	bodies := []string{
		`{"a":{"b":{"c":"v"}}}`,
		`{"arr":["x","y",{"k":"z"}],"n":[[1,2],[3]]}`,
		`{"a.b":"dot","a":{"b":"nested"}}`,
		`{"q":"\u0027 OR 1=1","k\u0065y":"esc"}`,
		`{"a":1,"A":2}`,
		`{"n":1.5e3,"t":true,"f":false,"z":null,"s":""}`,
		`{"e":{},"ea":[],"after":"x"}`,
		`["top","level"]`,
		`"scalar"`,
		`{"x[0]":"bracket","x":["arr"]}`,
		`{"big":12345678901234567890123,"neg":-0.0,"exp":1E400}`,
		`{"s":"\ud83d\udc0b whale \"q\" \\ \/"}`,
		`{"l":"` + strings.Repeat("a", 60000) + `"}`,
	}
	for _, body := range bodies {
		name := body
		if len(name) > 40 {
			name = name[:40]
		}
		t.Run(name, func(t *testing.T) {
			tx := jsonTx(waf, []byte(body))
			defer finish(t, tx)
			tx.ProcessRequestHeaders()
			tx.WriteRequestBody([]byte(body))
			if _, err := tx.ProcessRequestBody(); err != nil {
				t.Fatal(err)
			}
			v := vars(t, tx)
			if e := v.RequestBodyError().Get(); e != "0" {
				t.Fatalf("REQBODY_ERROR = %q", e)
			}
			got := map[string]int{}
			for _, m := range v.ArgsPost().FindAll() {
				got[m.Key()+"\x00"+m.Value()]++
			}
			want := map[string]int{}
			expectedArgs(t, body, want)
			if !reflect.DeepEqual(got, want) {
				t.Fatalf("ARGS_POST differs from the documented mapping\n got  %q\n want %q", got, want)
			}
			names := map[string]bool{}
			for _, m := range v.ArgsPostNames().FindAll() {
				names[m.Value()] = true
			}
			for k := range want {
				if n, _, _ := strings.Cut(k, "\x00"); !names[n] {
					t.Fatalf("ARGS_POST_NAMES lacks %q", n)
				}
			}
		})
	}
}

// expectedArgs walks body with encoding/json and records the name and value
// pairs the mapping above predicts.
func expectedArgs(t *testing.T, body string, out map[string]int) {
	t.Helper()
	dec := json.NewDecoder(strings.NewReader(body))
	dec.UseNumber()
	var root any
	if err := dec.Decode(&root); err != nil {
		t.Fatal(err)
	}
	var walk func(prefix string, v any)
	walk = func(prefix string, v any) {
		switch x := v.(type) {
		case map[string]any:
			for k, c := range x {
				walk(prefix+"."+k, c)
			}
		case []any:
			if len(x) == 0 {
				return
			}
			out[prefix+"\x00"+strconv.Itoa(len(x))]++
			for i, c := range x {
				walk(prefix+"."+strconv.Itoa(i), c)
			}
		case json.Number:
			out[prefix+"\x00"+x.String()]++
		case string:
			out[prefix+"\x00"+x]++
		case bool:
			out[prefix+"\x00"+strconv.FormatBool(x)]++
		case nil:
			out[prefix+"\x00"]++
		}
	}
	switch root.(type) {
	case map[string]any, []any:
		walk("json", root)
	default:
		walk("json", []any{root})
	}
}

// Attacks reach CRS wherever they sit in a JSON body: in a deeply nested
// array value, behind \u escapes, or in a key name (ARGS_NAMES). The verdict
// is a signature through the GateWhale adapter, not just a score.
func TestJSONAttacksFoundAnywhere(t *testing.T) {
	e := newEngine(t, 1<<20)
	for name, body := range map[string]string{
		"nested array value":   `{"order":{"items":[{"sku":"a"},{"note":["ok","1' OR '1'='1"]}]}}`,
		"escaped value":        `{"q":"\u0031\u0027 OR \u00271\u0027=\u00271"}`,
		"key name":             `{"1' OR '1'='1":"v"}`,
		"top-level array":      `["<script>alert(1)</script>"]`,
		"dotted key collision": `{"a.b":"x","a":{"b":"<script>alert(1)</script>"}}`,
	} {
		t.Run(name, func(t *testing.T) {
			res, err := inspect(t, e, httpReq("POST", "/api", "content-type", "application/json"), []byte(body))
			if err != nil || res.Outcome != inspection.OutcomeSignature {
				t.Fatalf("result = %+v, %v; want a signature", res, err)
			}
		})
	}
}

// FuzzJSONMapping checks the OQ04 mapping on every body the strict JSON
// validator accepts: Coraza must expose exactly the predicted names and
// values, so no accepted field is hidden from CRS.
func FuzzJSONMapping(f *testing.F) {
	for _, seed := range []string{`{"a":{"b":["x",1,null]}}`, `["a",{"b":true}]`, `"s"`, `{"a.b":1,"a":{"b":2}}`, `{"k\u0065":"\ud83d\udc0b"}`} {
		f.Add([]byte(seed))
	}
	waf, err := coraza.NewWAF(coraza.NewWAFConfig().WithRootFS(coreruleset.FS).WithDirectives(
		"SecRuleEngine DetectionOnly\nSecRequestBodyAccess On\n" + jsonSelector))
	if err != nil {
		f.Fatal(err)
	}
	limits := jsoncheck.Limits{MaxDepth: 32, MaxKeys: 1000, MaxKeyBytes: 256, MaxStringBytes: 65536}
	f.Fuzz(func(t *testing.T, body []byte) {
		if jsoncheck.Validate(body, limits) != nil {
			return
		}
		tx := jsonTx(waf, body)
		defer finish(t, tx)
		tx.ProcessRequestHeaders()
		tx.WriteRequestBody(body)
		if _, err := tx.ProcessRequestBody(); err != nil {
			t.Fatal(err)
		}
		v := vars(t, tx)
		if e := v.RequestBodyError().Get(); e != "0" {
			t.Fatalf("Coraza rejects a body jsoncheck accepts: %q", body)
		}
		got := map[string]int{}
		for _, m := range v.ArgsPost().FindAll() {
			got[m.Key()+"\x00"+m.Value()]++
		}
		want := map[string]int{}
		expectedArgs(t, string(body), want)
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("mapping differs for %q\n got  %q\n want %q", body, got, want)
		}
	})
}

// Coraza v3.8.1 interrupts when the buffered body length reaches
// SecRequestBodyLimit, so its limit is exclusive; the adapter configures one
// byte more than the inclusive policy limit.
func TestCorazaBodyLimitIsExclusive(t *testing.T) {
	waf := newWAFWith(t, "On", "SecRequestBodyLimit 8", "SecRequestBodyLimitAction Reject")
	tx := begin(waf, "POST", "/api", "Content-Type", "application/x-www-form-urlencoded")
	defer finish(t, tx)
	tx.ProcessRequestHeaders()
	it, _, err := tx.WriteRequestBody([]byte("a=123456"))
	if err != nil || it == nil || it.Status != 413 {
		t.Fatalf("8-byte body at limit 8: %+v, %v; Coraza's limit is no longer exclusive, revisit NewEngine", it, err)
	}
}

// FuzzFormMapping pins the strict form parser to Coraza's URLENCODED body
// processor: for every body formcheck accepts, ARGS_POST holds exactly the
// same name and value pairs, so the backend comparison in tests/differential
// (which compares backends with formcheck) carries over to what CRS sees.
func FuzzFormMapping(f *testing.F) {
	for _, seed := range []string{"a=1&b=2&a=3", "q=hello+world", "x=%E2%9C%93", "a=%00b", "a.b=1&a+b=2", "flag&e="} {
		f.Add([]byte(seed))
	}
	waf, err := coraza.NewWAF(coraza.NewWAFConfig().WithRootFS(coreruleset.FS).WithDirectives(
		"SecRuleEngine DetectionOnly\nSecRequestBodyAccess On\nSecArgumentsLimit 1000"))
	if err != nil {
		f.Fatal(err)
	}
	limits := formcheck.Limits{MaxFields: 1000, MaxNameBytes: 256, MaxValueBytes: 65536}
	f.Fuzz(func(t *testing.T, body []byte) {
		fields, err := formcheck.Parse(body, limits)
		if err != nil {
			return
		}
		tx := begin(waf, "POST", "/api", "Content-Type", "application/x-www-form-urlencoded", "Content-Length", strconv.Itoa(len(body)))
		defer finish(t, tx)
		tx.ProcessRequestHeaders()
		tx.WriteRequestBody(body)
		if _, err := tx.ProcessRequestBody(); err != nil {
			t.Fatal(err)
		}
		got := map[string]int{}
		for _, m := range vars(t, tx).ArgsPost().FindAll() {
			got[m.Key()+"\x00"+m.Value()]++
		}
		want := map[string]int{}
		for _, fl := range fields {
			want[fl.Name+"\x00"+fl.Value]++
		}
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("Coraza reads %q differently\n coraza    %q\n formcheck %q", body, got, want)
		}
	})
}

// Exceptions are applied through Coraza's per-transaction target removal,
// the method its ctl:ruleRemoveTargetById action uses. It is not part of the
// public Transaction interface, so its presence in the pinned version is
// checked here.
func TestTargetRemovalAPI(t *testing.T) {
	waf := newWAF(t, "On")
	tx := waf.NewTransaction()
	defer finish(t, tx)
	if _, ok := tx.(targetRemover); !ok {
		t.Fatal("Coraza transactions no longer offer RemoveRuleTargetByID; exceptions cannot be applied")
	}
}
