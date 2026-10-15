//go:build integration

package integration

import (
	"bufio"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// policyCopy is the writable copy of the dev policies the stack mounts
// (make integration-suite); tests change it and send SIGHUP to reload.
var policyCopy = filepath.Join("out", "policies", "dev-app-root.json")

func engineDebugState(t *testing.T) engineState {
	t.Helper()
	var st engineState
	resp, err := http.Get(engineDebugURL + "/debug/state")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	json.NewDecoder(resp.Body).Decode(&st)
	return st
}

// reloadEngine sends SIGHUP and waits for the engine to log the outcome.
func reloadEngine(t *testing.T, wantReloaded bool) {
	t.Helper()
	count := func(msg string) int {
		n := 0
		for _, l := range serviceJSONLines(t, "engine") {
			if strings.Contains(string(l), msg) {
				n++
			}
		}
		return n
	}
	okBefore, refusedBefore := count(`"policies reloaded"`), count(`"policy reload refused`)
	compose(t, "kill", "-s", "HUP", "engine")
	for i := 0; i < 50; i++ {
		ok, refused := count(`"policies reloaded"`), count(`"policy reload refused`)
		if ok > okBefore || refused > refusedBefore {
			if (ok > okBefore) != wantReloaded {
				t.Fatalf("reload outcome: reloaded=%v, want %v", ok > okBefore, wantReloaded)
			}
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatal("the engine did not report a reload")
}

func verdictHash(t *testing.T, testID string) string {
	t.Helper()
	a := accessLogFor(t, testID)
	if a == nil {
		t.Fatalf("%s: no access log", testID)
	}
	v := waitEngineVerdict(t, a.RequestID, 10*time.Second)
	return v.PolicyHash
}

// T17: a request that starts before a policy swap is judged entirely with
// the policy it started with, and finishes normally; requests after the
// swap use the new policy (INV03, INV06).
func TestS3T17LongRequestKeepsItsPolicy(t *testing.T) {
	requireInspector(t, "s0-marker")
	original, err := os.ReadFile(policyCopy)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		os.WriteFile(policyCopy, original, 0o644)
		waitIdle(t)
		reloadEngine(t, true)
	})

	before := run(t, "T17", "before swap", http1, sendOpts{method: http.MethodGet, path: "/t17"})
	oldHash := verdictHash(t, before.access.TestID)

	// Start a chunked request and leave its body unfinished: the engine has
	// opened the stream and pinned the snapshot.
	id := fmt.Sprintf("T17-long-%d", time.Now().UnixNano())
	started := engineDebugState(t).StreamsStarted
	conn, err := net.DialTimeout("tcp", proxyAddr(t), 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(15 * time.Second))
	fmt.Fprintf(conn, "POST /t17 HTTP/1.1\r\nHost: %s\r\nX-Gatewhale-Test-Id: %s\r\nContent-Type: application/x-www-form-urlencoded\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n3\r\na=1\r\n", siteHost, id)
	// Wait until the request holds its lease on the current snapshot.
	for i := 0; ; i++ {
		st := engineDebugState(t)
		if st.StreamsStarted > started && st.PolicyRefsActive == 1 {
			break
		}
		if i > 50 {
			t.Fatal("the engine did not pin a policy for the long request")
		}
		time.Sleep(50 * time.Millisecond)
	}

	// Change the policy (one more declared event field: a new hash, same
	// behavior) and reload while the request is in flight.
	changed := strings.Replace(string(original), `"q",`, `"q", "json.t17",`, 1)
	if changed == string(original) {
		t.Fatal("could not change the policy copy")
	}
	if err := os.WriteFile(policyCopy, []byte(changed), 0o644); err != nil {
		t.Fatal(err)
	}
	reloadEngine(t, true)
	if st := engineDebugState(t); st.PolicyRefsDraining != 1 {
		t.Fatalf("debug state %+v: the old snapshot should be draining for the long request", st)
	}

	// A reload while the old snapshot still drains waits for it; requests
	// keep being served meanwhile.
	reloadsBefore := countEngineLog(t, `"policies reloaded"`)
	compose(t, "kill", "-s", "HUP", "engine")
	time.Sleep(500 * time.Millisecond)
	if countEngineLog(t, `"policies reloaded"`) != reloadsBefore {
		t.Fatal("a reload during draining did not wait")
	}

	after := run(t, "T17", "after swap", http1, sendOpts{method: http.MethodGet, path: "/t17"})
	newHash := verdictHash(t, after.access.TestID)
	if newHash == oldHash || newHash == "" {
		t.Fatalf("new request hash %q, old %q; the swap did not reach new requests", newHash, oldHash)
	}

	// Finish the long request: it completes and keeps the old policy.
	fmt.Fprint(conn, "0\r\n\r\n")
	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("long request status %d", resp.StatusCode)
	}
	if got := verdictHash(t, id); got != oldHash {
		t.Fatalf("long request judged with %q, want the policy it started with %q", got, oldHash)
	}
	// The deferred reload runs once the long request released the old
	// snapshot.
	for i := 0; countEngineLog(t, `"policies reloaded"`) == reloadsBefore; i++ {
		if i > 50 {
			t.Fatal("the deferred reload did not run after draining")
		}
		time.Sleep(100 * time.Millisecond)
	}
	if st := waitIdle(t); st.PolicyRefsDraining != 0 {
		t.Fatalf("old snapshot still draining after the request ended: %+v", st)
	}
}

func countEngineLog(t *testing.T, msg string) int {
	t.Helper()
	n := 0
	for _, l := range serviceJSONLines(t, "engine") {
		if strings.Contains(string(l), msg) {
			n++
		}
	}
	return n
}
