//go:build integration

package integration

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os/exec"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"
)

// proxyAddr is the host:port of the proxy listener.
func proxyAddr(t *testing.T) string {
	t.Helper()
	u, err := url.Parse(proxyURL)
	if err != nil {
		t.Fatal(err)
	}
	return u.Host
}

// rawHTTP1 writes a hand-built HTTP/1.1 request so framing the Go client
// would normalize (undeclared trailers) reaches the proxy as written. head
// holds extra header lines, each ending in CRLF; payload follows the blank
// line verbatim.
func rawHTTP1(t *testing.T, testID, head, payload string) int {
	t.Helper()
	conn, err := net.DialTimeout("tcp", proxyAddr(t), 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(15 * time.Second))
	// Raw requests carry a body, so they declare a media type the dev policy
	// allows.
	fmt.Fprintf(conn, "POST /raw HTTP/1.1\r\nHost: %s\r\nX-Gatewhale-Test-Id: %s\r\nContent-Type: application/x-www-form-urlencoded\r\nConnection: close\r\n%s\r\n%s", siteHost, testID, head, payload)

	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		return resetOrFail(t, err)
	}
	resp.Body.Close()
	return resp.StatusCode
}

// h2Frame is one step of a raw HTTP/2 request on stream 1.
type h2Frame struct {
	headers   [][2]string // HEADERS (request headers or trailers)
	data      []byte      // DATA, used when headers is nil
	endStream bool
}

// rawH2C sends an HTTP/2 prior-knowledge request frame by frame, so request
// trailers can be sent without any declaration.
func rawH2C(t *testing.T, testID string, frames []h2Frame) int {
	t.Helper()
	conn, err := net.DialTimeout("tcp", proxyAddr(t), 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(15 * time.Second))

	if _, err := conn.Write([]byte(http2.ClientPreface)); err != nil {
		t.Fatal(err)
	}
	fr := http2.NewFramer(conn, conn)
	if err := fr.WriteSettings(); err != nil {
		t.Fatal(err)
	}

	var hbuf bytes.Buffer
	enc := hpack.NewEncoder(&hbuf)
	encode := func(fields [][2]string) []byte {
		hbuf.Reset()
		for _, f := range fields {
			enc.WriteField(hpack.HeaderField{Name: f[0], Value: f[1]})
		}
		return append([]byte(nil), hbuf.Bytes()...)
	}

	for i, f := range frames {
		var err error
		if f.headers != nil {
			fields := f.headers
			if i == 0 {
				fields = append([][2]string{
					{":method", "POST"}, {":scheme", "http"}, {":path", "/raw"}, {":authority", siteHost},
					{"x-gatewhale-test-id", testID}, {"content-type", "application/x-www-form-urlencoded"},
				}, fields...)
			}
			err = fr.WriteHeaders(http2.HeadersFrameParam{StreamID: 1, BlockFragment: encode(fields), EndHeaders: true, EndStream: f.endStream})
		} else {
			err = fr.WriteData(1, f.endStream, f.data)
		}
		if err != nil {
			return resetOrFail(t, err)
		}
	}

	dec := hpack.NewDecoder(4096, nil)
	for {
		frame, err := fr.ReadFrame()
		if err != nil {
			return resetOrFail(t, err)
		}
		switch f := frame.(type) {
		case *http2.SettingsFrame:
			if !f.IsAck() {
				fr.WriteSettingsAck()
			}
		case *http2.HeadersFrame:
			if f.StreamID != 1 {
				continue
			}
			fields, err := dec.DecodeFull(f.HeaderBlockFragment())
			if err != nil {
				t.Fatal(err)
			}
			for _, hf := range fields {
				if hf.Name == ":status" {
					code, _ := strconv.Atoi(hf.Value)
					return code
				}
			}
		case *http2.RSTStreamFrame:
			if f.StreamID == 1 {
				return statusReset
			}
		case *http2.GoAwayFrame:
			// A graceful GOAWAY that still covers stream 1 is not an answer;
			// keep reading until the stream resolves.
			if f.LastStreamID < 1 || f.ErrCode != http2.ErrCodeNo {
				return statusReset
			}
		}
	}
}

// --- compose control ---------------------------------------------------

func compose(t *testing.T, args ...string) {
	t.Helper()
	cmd := exec.Command("docker", append([]string{"compose", "-f", composeFile}, args...)...)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("docker compose %s: %v\n%s", strings.Join(args, " "), err, out)
	}
}

// waitEngineDown waits until the engine container is no longer running.
func waitEngineDown(t *testing.T) {
	t.Helper()
	for i := 0; i < 50; i++ {
		out, _ := exec.Command("docker", "compose", "-f", composeFile, "ps", "--status", "running", "-q", "engine").Output()
		if len(bytes.TrimSpace(out)) == 0 {
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatal("engine still running")
}

func requireReady(t *testing.T) {
	t.Helper()
	if err := waitReady(60 * time.Second); err != nil {
		t.Fatalf("stack did not recover: %v", err)
	}
}

// resetOrFail classifies a transport error. A closed connection or reset is a
// rejection the proxy chose; a client timeout means the proxy never answered,
// which is a test failure, not a rejection.
func resetOrFail(t *testing.T, err error) int {
	t.Helper()
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		t.Fatalf("proxy did not answer before the client deadline: %v", err)
	}
	return statusReset
}

// engineRestartCount returns how many times Docker restarted the engine
// container after it exited.
func engineRestartCount(t *testing.T) int {
	t.Helper()
	id, err := exec.Command("docker", "compose", "-f", composeFile, "ps", "-a", "-q", "engine").Output()
	if err != nil || len(bytes.TrimSpace(id)) == 0 {
		t.Fatalf("engine container id: %v", err)
	}
	out, err := exec.Command("docker", "inspect", "-f", "{{.RestartCount}}", string(bytes.TrimSpace(id))).Output()
	if err != nil {
		t.Fatalf("docker inspect: %v", err)
	}
	n, err := strconv.Atoi(strings.TrimSpace(string(out)))
	if err != nil {
		t.Fatal(err)
	}
	return n
}

// engineAnsweredHeaders reports whether the engine answered the request
// headers message for the proxy request before anything else happened.
func engineAnsweredHeaders(t *testing.T, proxyRequestID string) bool {
	t.Helper()
	var engineID string
	lines := serviceJSONLines(t, "engine")
	for _, l := range lines {
		var e struct {
			Msg            string `json:"msg"`
			RequestID      string `json:"request_id"`
			ProxyRequestID string `json:"proxy_request_id"`
		}
		if json.Unmarshal(l, &e) == nil && e.Msg == "ext_proc stream opened" && e.ProxyRequestID == proxyRequestID {
			engineID = e.RequestID
		}
	}
	if engineID == "" {
		return false
	}
	for _, l := range lines {
		var e struct {
			Msg       string `json:"msg"`
			RequestID string `json:"request_id"`
			Stage     string `json:"stage"`
		}
		if json.Unmarshal(l, &e) == nil && e.Msg == "ext_proc message" && e.RequestID == engineID && e.Stage == "request_headers" {
			return true
		}
	}
	return false
}
