// Package uiserve serves the built management UI under /ui/ on the
// management API's origin (ADR019). The UI signs in with OIDC
// authorization code and PKCE and calls the same /v1 API as the CLI; this
// handler only delivers static files and the UI's public configuration.
package uiserve

import (
	"encoding/json"
	"errors"
	"io/fs"
	"net/http"
	"net/url"
	"path"
	"strings"
)

// Config is what the browser needs to sign in; none of it is secret.
type Config struct {
	Issuer   string `json:"issuer"`
	ClientID string `json:"client_id"`
	Scope    string `json:"scope"`
}

// Handler serves files from files (the UI's dist directory) under /ui/.
// Unknown paths get index.html so client-side routes load; directories are
// never listed.
func Handler(files fs.FS, cfg Config) (http.Handler, error) {
	issuer, err := url.Parse(cfg.Issuer)
	if err != nil || issuer.Scheme != "https" || issuer.Host == "" || cfg.ClientID == "" || cfg.Scope == "" {
		return nil, errors.New("uiserve: an https issuer, a client ID, and a scope are required")
	}
	if _, err := fs.Stat(files, "index.html"); err != nil {
		return nil, errors.New("uiserve: index.html missing; build the UI first (make ui-check)")
	}
	configJSON, _ := json.Marshal(cfg)
	// The UI talks only to this origin and to the identity provider's
	// origin (discovery and token endpoints).
	// Fonts are the self-hosted Plex files of ADR029.
	csp := "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; font-src 'self'; " +
		"connect-src 'self' " + issuer.Scheme + "://" + issuer.Host + "; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", csp)
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Cross-Origin-Opener-Policy", "same-origin")
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		name := strings.TrimPrefix(path.Clean(r.URL.Path), "/ui")
		name = strings.TrimPrefix(name, "/")
		if name == "config.json" {
			h.Set("Content-Type", "application/json")
			h.Set("Cache-Control", "no-store")
			w.Write(configJSON)
			return
		}
		if name != "" && fs.ValidPath(name) {
			if st, err := fs.Stat(files, name); err == nil && st.Mode().IsRegular() {
				if strings.HasPrefix(name, "assets/") {
					// Vite names assets by content hash.
					h.Set("Cache-Control", "public, max-age=31536000, immutable")
				} else {
					h.Set("Cache-Control", "no-cache")
				}
				// Go's built-in types lack WOFF2, and a minimal image has no
				// system mime table (ADR029).
				if path.Ext(name) == ".woff2" {
					h.Set("Content-Type", "font/woff2")
				}
				http.ServeFileFS(w, r, files, name)
				return
			}
		}
		h.Set("Cache-Control", "no-store")
		http.ServeFileFS(w, r, files, "index.html")
	}), nil
}
