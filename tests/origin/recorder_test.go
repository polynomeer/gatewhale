package origin

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func startOrigin(t *testing.T) (*Recorder, string) {
	t.Helper()
	rec := New()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: rec.OriginHandler(), ReadHeaderTimeout: 5 * time.Second}
	go srv.Serve(rec.Listener(l))
	t.Cleanup(func() { srv.Close() })
	return rec, l.Addr().String()
}

func TestCompletedRequestRecordsHashAndCounts(t *testing.T) {
	rec, addr := startOrigin(t)
	body := []byte(`{"q":"hello"}`)

	req, _ := http.NewRequest(http.MethodPost, "http://"+addr+"/api/orders", bytes.NewReader(body))
	req.Header.Set(TestIDHeader, "t01")
	req.Header.Set(ProxyRequestIDHeader, "proxy-1")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()

	got, ok := rec.Get("t01")
	if !ok {
		t.Fatal("no record for t01")
	}
	sum := sha256.Sum256(body)
	if got.HeadersReceived != 1 || got.HandlerCompleted != 1 {
		t.Fatalf("headers=%d completed=%d, want 1 and 1", got.HeadersReceived, got.HandlerCompleted)
	}
	if got.BodyBytes != int64(len(body)) || got.BodySHA256 != hex.EncodeToString(sum[:]) {
		t.Fatalf("body bytes=%d hash=%s", got.BodyBytes, got.BodySHA256)
	}
	if len(got.ProxyRequestIDs) != 1 || got.ProxyRequestIDs[0] != "proxy-1" {
		t.Fatalf("proxy ids = %v", got.ProxyRequestIDs)
	}
	if got.LastMethod != http.MethodPost || got.LastPath != "/api/orders" {
		t.Fatalf("method/path = %s %s", got.LastMethod, got.LastPath)
	}
}

// TestHeadersWithoutBodyAreRecordedSeparately sends complete headers and
// half a body, then drops the connection. This is the failure the origin
// exists to catch: headers forwarded before the final verdict.
func TestHeadersWithoutBodyAreRecordedSeparately(t *testing.T) {
	rec, addr := startOrigin(t)

	conn, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	fmt.Fprintf(conn, "POST /api HTTP/1.1\r\nHost: origin\r\n%s: t03\r\nContent-Length: 100\r\n\r\npartial", TestIDHeader)
	waitFor(t, func() bool { r, ok := rec.Get("t03"); return ok && r.HeadersReceived == 1 })
	conn.Close()
	waitFor(t, func() bool { r, _ := rec.Get("t03"); return r.BodyReadErrors == 1 })

	got, _ := rec.Get("t03")
	if got.HandlerCompleted != 0 {
		t.Fatalf("handler completed %d times for a truncated body", got.HandlerCompleted)
	}
	if got.BodyBytes != int64(len("partial")) {
		t.Fatalf("body bytes = %d, want %d", got.BodyBytes, len("partial"))
	}
}

func TestRawBytesCountedWithoutParsedRequest(t *testing.T) {
	rec, addr := startOrigin(t)

	conn, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	fmt.Fprint(conn, "POST /api HTTP/1.1\r\nHost: or") // incomplete header block
	waitFor(t, func() bool { return rec.Stats().RawBytesRead > 0 })
	conn.Close()

	st := rec.Stats()
	if st.ConnectionsAccepted != 1 || st.RequestsParsed != 0 {
		t.Fatalf("stats = %+v, want 1 connection and 0 parsed requests", st)
	}
	if len(rec.All()) != 0 {
		t.Fatalf("records = %v, want none", rec.All())
	}
}

func TestRequestsWithoutTestIDAreUnattributed(t *testing.T) {
	rec, addr := startOrigin(t)
	resp, err := http.Get("http://" + addr + "/")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if rec.Stats().Unattributed != 1 {
		t.Fatalf("unattributed = %d, want 1", rec.Stats().Unattributed)
	}
	if _, ok := rec.Get(unattributed); !ok {
		t.Fatal("missing unattributed record")
	}
}

func TestTrailerKeysRecorded(t *testing.T) {
	rec, addr := startOrigin(t)
	conn, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	fmt.Fprintf(conn, "POST / HTTP/1.1\r\nHost: o\r\n%s: t13\r\nTransfer-Encoding: chunked\r\nTrailer: X-Sig\r\n\r\n3\r\nabc\r\n0\r\nX-Sig: v\r\n\r\n", TestIDHeader)
	if _, err := http.ReadResponse(bufio.NewReader(conn), nil); err != nil {
		t.Fatal(err)
	}
	got, _ := rec.Get("t13")
	if len(got.TrailerKeysSeen) != 1 || got.TrailerKeysSeen[0] != "X-Sig" {
		t.Fatalf("trailers = %v", got.TrailerKeysSeen)
	}
}

func TestControlAPI(t *testing.T) {
	rec, addr := startOrigin(t)
	ctl := httptest.NewServer(rec.ControlHandler())
	defer ctl.Close()

	req, _ := http.NewRequest(http.MethodGet, "http://"+addr+"/", nil)
	req.Header.Set(TestIDHeader, "c1")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()

	resp, err = http.Get(ctl.URL + "/records/c1")
	if err != nil {
		t.Fatal(err)
	}
	var r Record
	if err := json.NewDecoder(resp.Body).Decode(&r); err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if r.HandlerCompleted != 1 {
		t.Fatalf("control record = %+v", r)
	}

	resp, _ = http.Get(ctl.URL + "/records/missing")
	resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("missing record status = %d, want 404", resp.StatusCode)
	}

	resp, _ = http.Post(ctl.URL+"/reset", "", strings.NewReader(""))
	resp.Body.Close()
	if st := rec.Stats(); st != (Stats{}) || len(rec.All()) != 0 {
		t.Fatalf("after reset stats=%+v records=%d", st, len(rec.All()))
	}
}

func waitFor(t *testing.T, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("condition not met before deadline")
}
