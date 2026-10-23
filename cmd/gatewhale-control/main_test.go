package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// S6-08: -oidc-ca-file trusts exactly the given CAs for the issuer, and a
// file without certificates is refused rather than ignored.
func TestOIDCTransport(t *testing.T) {
	if tr, err := oidcTransport(""); tr != nil || err != nil {
		t.Fatalf("no file: %v %v", tr, err)
	}
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {}))
	defer srv.Close()
	dir := t.TempDir()
	ca := filepath.Join(dir, "ca.pem")
	os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}), 0o600)
	tr, err := oidcTransport(ca)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := (&http.Client{Transport: tr}).Get(srv.URL)
	if err != nil {
		t.Fatalf("trusted issuer refused: %v", err)
	}
	resp.Body.Close()
	if cfg := tr.(*http.Transport).TLSClientConfig; cfg.MinVersion != tls.VersionTLS12 {
		t.Fatalf("min TLS %x", cfg.MinVersion)
	}
	// httptest servers share one built-in certificate, so the other issuer
	// gets its own self-signed one.
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(7), NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour),
		IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, _ := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	other := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {}))
	other.TLS = &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}}
	other.StartTLS()
	defer other.Close()
	if _, err := (&http.Client{Transport: tr}).Get(other.URL); err == nil {
		t.Fatal("an issuer outside the CA file was trusted")
	}
	empty := filepath.Join(dir, "empty.pem")
	os.WriteFile(empty, []byte("not a certificate"), 0o600)
	if _, err := oidcTransport(empty); err == nil {
		t.Fatal("a file without certificates was accepted")
	}
	if _, err := oidcTransport(filepath.Join(dir, "missing.pem")); err == nil {
		t.Fatal("a missing file was accepted")
	}
}
