//go:build integration

package integration

import (
	"bufio"
	"fmt"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"
)

// The dev root route is devRouteID (s0_identity_test.go).
const detectRouteID = "00000000-0000-4000-8000-000000000102"

// rawGet sends "GET target HTTP/1.1" exactly as written, with the given
// Host and extra header lines, and returns the status.
func rawGet(t *testing.T, testID, target, host, head string) int {
	t.Helper()
	conn, err := net.DialTimeout("tcp", proxyAddr(t), 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(15 * time.Second))
	fmt.Fprintf(conn, "GET %s HTTP/1.1\r\nHost: %s\r\nX-Gatewhale-Test-Id: %s\r\nConnection: close\r\n%s\r\n", target, host, testID, head)
	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		return resetOrFail(t, err)
	}
	resp.Body.Close()
	return resp.StatusCode
}

// routeFor is the route the dev Envoy configuration selects for a path the
// origin received: path_separated_prefix "/detect", case-sensitive.
func routeFor(path string) string {
	if path == "/detect" || strings.HasPrefix(path, "/detect/") {
		return detectRouteID
	}
	return devRouteID
}

// T28 (S6-06, ADR024): the listed path, host, scheme, port, and method
// override headers and path parameters are refused in both modes, and for
// every path and Host variant that is delivered, the route and site the
// engine judged with are the ones the path and host the origin received
// select under the dev Envoy's case-sensitive matching. The origin's path
// is Go's once-decoded URL path. Framework overrides in the query or body
// (such as _method) and case-insensitive or multiply decoding origins are
// outside this test and the v0.1 scope (ADR024).
func TestS6T28RouteCannotChangeAfterInspection(t *testing.T) {
	stamp := time.Now().UnixNano()
	id := func(c string) string { return fmt.Sprintf("T28-%s-%d", c, stamp) }

	t.Run("override headers", func(t *testing.T) {
		for _, h := range []string{"X-Original-URL: /t28", "X-Rewrite-URL: /t28", "X-Original-URI: /t28",
			"X-Forwarded-Prefix: /detect", "X-Forwarded-Path: /t28", "X-Forwarded-Uri: /t28",
			"Forwarded: host=other.test;proto=https", "X-Forwarded-Host: other.test", "X-Forwarded-Server: other.test",
			"X-Original-Host: other.test", "X-Host: other.test", "X-Forwarded-Port: 8443", "X-Forwarded-Scheme: https", "X-Forwarded-Ssl: on",
			"X-HTTP-Method-Override: DELETE", "X-HTTP-Method: DELETE", "X-Method-Override: DELETE"} {
			for _, target := range []string{"/t28", "/detect/t28"} {
				tid := id(strings.Map(func(r rune) rune {
					if r == ':' || r == ' ' || r == '/' {
						return -1
					}
					return r
				}, h+target))
				status := rawGet(t, tid, target, siteHost, h+"\r\n")
				if status != http.StatusBadRequest || record(t, tid) != nil {
					t.Errorf("%s on %s: status %d, delivered %v", h, target, status, record(t, tid) != nil)
				}
			}
		}
	})

	t.Run("path parameters", func(t *testing.T) {
		for i, target := range []string{"/detect/..;/t28", "/t28;jsessionid=1", "/detect%3Bx/t28", "/detect/..%3b/t28"} {
			tid := id(fmt.Sprintf("param%d", i))
			status := rawGet(t, tid, target, siteHost, "")
			rec := record(t, tid)
			if rec == nil {
				if status < 400 || status >= 500 {
					t.Errorf("%s: status %d without delivery", target, status)
				}
				t.Logf("%s: refused with %d", target, status)
				continue
			}
			// Envoy's normalization may already have removed the parameter
			// (it resolves "..;" as a dot segment); then the origin path and
			// the judged route must still agree and carry no parameter.
			e := verdictFor(t, tid)
			if strings.ContainsAny(rec.LastPath, ";") || strings.Contains(strings.ToLower(rec.LastPath), "%3b") || e.RouteID != routeFor(rec.LastPath) {
				t.Fatalf("%s: delivered as %q with engine verdict %+v", target, rec.LastPath, e)
			}
			t.Logf("%s: normalized by the proxy to %q, route %s", target, rec.LastPath, e.RouteID)
		}
	})

	t.Run("normalized paths agree", func(t *testing.T) {
		for i, target := range []string{"/detect/../t28", "/detect/./t28", "/t28/../detect/t28", "/DETECT/t28",
			"/detect//t28", "/%64etect/t28", "/detect/%2e%2e/t28", "/detect%2Ft28", "/./t28"} {
			tid := id(fmt.Sprintf("norm%d", i))
			status := rawGet(t, tid, target, siteHost, "")
			rec := record(t, tid)
			if rec == nil {
				if status < 400 {
					t.Errorf("%s: status %d without delivery", target, status)
				}
				t.Logf("%s: refused with %d", target, status)
				continue
			}
			e := verdictFor(t, tid)
			if e.RouteID != routeFor(rec.LastPath) || e.SiteID != devSiteID {
				t.Errorf("%s: origin path %q selects route %s, engine judged route %s site %s", target, rec.LastPath, routeFor(rec.LastPath), e.RouteID, e.SiteID)
			}
			t.Logf("%s: origin path %q, route %s", target, rec.LastPath, e.RouteID)
		}
	})

	t.Run("host variants", func(t *testing.T) {
		for i, c := range []struct {
			host    string
			deliver bool
		}{{"APP.GATEWHALE.TEST", true}, {"app.gatewhale.test:10000", true}, {"app.gatewhale.test:1", true},
			{"app.gatewhale.test.", false}, {"other.gatewhale.test", false}} {
			tid := id(fmt.Sprintf("host%d", i))
			status := rawGet(t, tid, "/t28", c.host, "")
			rec := record(t, tid)
			if !c.deliver {
				if status != http.StatusMisdirectedRequest || rec != nil {
					t.Fatalf("%s: status %d, delivered %v; want 421 unknown site", c.host, status, rec != nil)
				}
				continue
			}
			if rec == nil {
				t.Fatalf("%s: status %d, not delivered", c.host, status)
			}
			e := verdictFor(t, tid)
			// The port is stripped before routing; the origin gets the same
			// host name the site was selected by.
			if e.SiteID != devSiteID || e.RouteID != devRouteID || !strings.EqualFold(rec.LastHost, siteHost) {
				t.Fatalf("%s: origin host %q, engine verdict %+v", c.host, rec.LastHost, e)
			}
			t.Logf("%s: origin host %q, site %s", c.host, rec.LastHost, e.SiteID)
		}
	})
}

// verdictFor returns the engine's verdict for a delivered test request.
func verdictFor(t *testing.T, testID string) *engineLine {
	t.Helper()
	a := accessLogFor(t, testID)
	if a == nil {
		t.Fatalf("%s: no access log line", testID)
	}
	e := engineVerdict(t, a.RequestID)
	if e == nil {
		t.Fatalf("%s: delivered without an engine verdict", testID)
	}
	return e
}
