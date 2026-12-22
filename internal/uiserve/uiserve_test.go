package uiserve

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/fstest"
)

var files = fstest.MapFS{
	"index.html":        {Data: []byte("<html>index</html>")},
	"assets/app-123.js": {Data: []byte("console.log(1)")},
	"assets/sub/x.txt":  {Data: []byte("x")},
	"assets/f-1.woff2":  {Data: []byte("wOF2font")},
	"assets/i-1.svg":    {Data: []byte("<svg/>")},
}

var cfg = Config{Issuer: "https://idp.example/realm", ClientID: "gatewhale-ui", Scope: "openid"}

func get(t *testing.T, h http.Handler, method, target string) (*http.Response, string) {
	t.Helper()
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest(method, target, nil))
	resp := w.Result()
	b, _ := io.ReadAll(resp.Body)
	return resp, string(b)
}

func TestServesUIWithStrictHeaders(t *testing.T) {
	h, err := Handler(files, cfg)
	if err != nil {
		t.Fatal(err)
	}
	resp, body := get(t, h, "GET", "/ui/assets/app-123.js")
	if resp.StatusCode != 200 || body != "console.log(1)" || !strings.Contains(resp.Header.Get("Cache-Control"), "immutable") {
		t.Fatalf("asset: %d %q %v", resp.StatusCode, body, resp.Header)
	}
	csp := resp.Header.Get("Content-Security-Policy")
	for _, want := range []string{"default-src 'none'", "script-src 'self'", "font-src 'self';", "connect-src 'self' https://idp.example;", "frame-ancestors 'none'"} {
		if !strings.Contains(csp, want) {
			t.Errorf("CSP %q lacks %q", csp, want)
		}
	}
	if resp.Header.Get("X-Content-Type-Options") != "nosniff" || resp.Header.Get("Referrer-Policy") != "no-referrer" {
		t.Errorf("headers %v", resp.Header)
	}
	if resp, _ := get(t, h, "GET", "/ui/assets/f-1.woff2"); resp.StatusCode != 200 || resp.Header.Get("Content-Type") != "font/woff2" {
		t.Fatalf("font: %d %v", resp.StatusCode, resp.Header)
	}
	// nosniff makes browsers drop the tab icon unless its type is right.
	if resp, _ := get(t, h, "GET", "/ui/assets/i-1.svg"); resp.StatusCode != 200 || resp.Header.Get("Content-Type") != "image/svg+xml" {
		t.Fatalf("icon: %d %v", resp.StatusCode, resp.Header)
	}
	resp, body = get(t, h, "GET", "/ui/config.json")
	if resp.StatusCode != 200 || body != `{"issuer":"https://idp.example/realm","client_id":"gatewhale-ui","scope":"openid"}` {
		t.Fatalf("config: %d %s", resp.StatusCode, body)
	}
	// Client-side routes, directories, and escapes all get index.html.
	for _, target := range []string{"/ui/", "/ui/deployments/123", "/ui/assets/", "/ui/assets/sub"} {
		resp, body = get(t, h, "GET", target)
		if resp.StatusCode != 200 || body != "<html>index</html>" || resp.Header.Get("Cache-Control") != "no-store" {
			t.Errorf("%s: %d %q", target, resp.StatusCode, body)
		}
	}
	// Escapes are refused outright, never served.
	for _, target := range []string{"/ui/../../etc/passwd", "/ui/%2e%2e/secret"} {
		if resp, body = get(t, h, "GET", target); resp.StatusCode != http.StatusBadRequest || strings.Contains(body, "html") {
			t.Errorf("%s: %d %q", target, resp.StatusCode, body)
		}
	}
	if resp, _ := get(t, h, "POST", "/ui/config.json"); resp.StatusCode != http.StatusMethodNotAllowed {
		t.Errorf("POST: %d", resp.StatusCode)
	}
}

func TestRefusesUnsafeConfiguration(t *testing.T) {
	for _, c := range []Config{{Issuer: "http://idp.example", ClientID: "c", Scope: "openid"}, {Issuer: "https://idp.example", Scope: "openid"}} {
		if _, err := Handler(files, c); err == nil {
			t.Errorf("accepted %+v", c)
		}
	}
	if _, err := Handler(fstest.MapFS{}, cfg); err == nil {
		t.Error("accepted a UI without index.html")
	}
}
