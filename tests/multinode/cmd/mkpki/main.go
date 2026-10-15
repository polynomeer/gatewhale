// Command mkpki writes the throwaway credentials of the two-node test
// stack: a CA, the control plane's node API certificate, one client
// certificate per node, a bundle signing key with its trust store, and the
// control plane's environment. Everything is generated per run and never
// committed (ADR017).
package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"time"

	"github.com/polynomeer/gatewhale/internal/bundle"
)

func main() {
	if len(os.Args) != 2 {
		fmt.Fprintln(os.Stderr, "usage: mkpki <empty output dir>")
		os.Exit(2)
	}
	if err := run(os.Args[1]); err != nil {
		fmt.Fprintln(os.Stderr, "mkpki:", err)
		os.Exit(1)
	}
}

func run(dir string) error {
	for _, d := range []string{dir, filepath.Join(dir, "signing"), filepath.Join(dir, "trust")} {
		if err := os.Mkdir(d, 0o700); err != nil {
			return err
		}
	}
	caKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	caTmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "gatewhale-test-node-ca"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour), IsCA: true,
		KeyUsage: x509.KeyUsageCertSign, BasicConstraintsValid: true}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		return err
	}
	ca, _ := x509.ParseCertificate(caDER)
	if err := write(filepath.Join(dir, "ca.pem"), "CERTIFICATE", caDER); err != nil {
		return err
	}
	issue := func(name string, server bool) error {
		key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		serial, _ := rand.Int(rand.Reader, big.NewInt(1<<62))
		tmpl := &x509.Certificate{SerialNumber: serial, Subject: pkix.Name{CommonName: name}, NotBefore: time.Now().Add(-time.Hour),
			NotAfter: time.Now().Add(24 * time.Hour), KeyUsage: x509.KeyUsageDigitalSignature,
			ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
		if server {
			tmpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
			tmpl.DNSNames = []string{name}
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, ca, &key.PublicKey, caKey)
		if err != nil {
			return err
		}
		keyDER, _ := x509.MarshalPKCS8PrivateKey(key)
		if err := write(filepath.Join(dir, name+".crt"), "CERTIFICATE", der); err != nil {
			return err
		}
		return write(filepath.Join(dir, name+".key"), "PRIVATE KEY", keyDER)
	}
	for _, n := range []struct {
		name   string
		server bool
	}{{"control", true}, {"node-a", false}, {"node-b", false}} {
		if err := issue(n.name, n.server); err != nil {
			return err
		}
	}
	if err := bundle.GenerateKeyFiles(filepath.Join(dir, "signing"), "test-release-1"); err != nil {
		return err
	}
	pub, err := os.ReadFile(filepath.Join(dir, "signing", "test-release-1.pub"))
	if err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(dir, "trust", "test-release-1.pub"), pub, 0o600); err != nil {
		return err
	}
	os.Remove(filepath.Join(dir, "signing", "test-release-1.pub"))
	cursor := make([]byte, 32)
	rand.Read(cursor)
	env := "GW_DATABASE_URL=postgres://postgres@postgres:5432/postgres?sslmode=disable\nGW_CURSOR_KEY=" + hex.EncodeToString(cursor) + "\n"
	return os.WriteFile(filepath.Join(dir, "control.env"), []byte(env), 0o600)
}

func write(path, kind string, der []byte) error {
	return os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: kind, Bytes: der}), 0o600)
}
