package bundle

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"math"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

var testPolicy = func() []byte {
	b, err := os.ReadFile(filepath.Join("..", "..", "examples", "policy.detect-only.json"))
	if err != nil {
		panic(err)
	}
	c, _, err := policyCanonical(b)
	if err != nil {
		panic(err)
	}
	return c
}()

func newSigner(t testing.TB, id string) (Signer, ed25519.PublicKey) {
	t.Helper()
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	return Signer{KeyID: id, Key: priv}, pub
}

func baseManifest() Manifest {
	return Manifest{SiteID: "00000000-0000-4000-8000-000000000001", PolicyID: "00000000-0000-4000-8000-000000000a02",
		PolicyVersionID: "00000000-0000-4000-8000-000000000a01", EngineVersion: "coraza v3.8.1", CRSCommit: "b9818c37", ProxyGeneration: 1}
}

func expectFor(b []byte) Expect {
	sum := sha256.Sum256(b)
	m := baseManifest()
	return Expect{SiteID: m.SiteID, PolicyID: m.PolicyID, VersionID: m.PolicyVersionID,
		Digest: hex.EncodeToString(sum[:]), EngineVersion: "coraza v3.8.1", CRSCommit: "b9818c37", ProxyGeneration: 1}
}

func reason(t *testing.T, err error) string {
	t.Helper()
	var e *Error
	if !errors.As(err, &e) {
		t.Fatalf("error %v is not a bundle error", err)
	}
	return e.Reason
}

func TestBuildAndVerify(t *testing.T) {
	s, pub := newSigner(t, "dev-1")
	b, digest, err := Build(s, baseManifest(), testPolicy)
	if err != nil {
		t.Fatal(err)
	}
	v, err := Verify(b, map[string]ed25519.PublicKey{"dev-1": pub}, expectFor(b), DefaultLimits)
	if err != nil {
		t.Fatal(err)
	}
	if digest != expectFor(b).Digest || !bytes.Equal(v.Files[PolicyName], testPolicy) || v.Manifest.KeyID != "dev-1" {
		t.Fatalf("verified = %+v", v.Manifest)
	}
}

// entry is one raw archive member for crafting hostile bundles.
type entry struct {
	name string
	typ  byte
	data []byte
	link string
}

func archive(entries ...entry) []byte {
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for _, e := range entries {
		typ := e.typ
		if typ == 0 {
			typ = tar.TypeReg
		}
		tw.WriteHeader(&tar.Header{Name: e.name, Typeflag: typ, Mode: 0o644, Size: int64(len(e.data)), Linkname: e.link})
		tw.Write(e.data)
	}
	tw.Close()
	gz.Close()
	return buf.Bytes()
}

// signed returns manifest and signature members for the given files.
func signed(t *testing.T, s Signer, m Manifest, files map[string][]byte) []entry {
	t.Helper()
	m.SchemaVersion, m.KeyID = SchemaVersion, s.KeyID
	if m.ContentHash == "" {
		_, m.ContentHash, _ = policyCanonical(testPolicy)
	}
	var names []string
	for n := range files {
		names = append(names, n)
	}
	sortStrings(names)
	m.Files = nil
	for _, n := range names {
		sum := sha256.Sum256(files[n])
		m.Files = append(m.Files, File{Path: n, SizeBytes: int64(len(files[n])), SHA256: hex.EncodeToString(sum[:])})
	}
	mb, _ := json.Marshal(m)
	return []entry{{name: ManifestName, data: mb}, {name: SignatureName, data: ed25519.Sign(s.Key, mb)}}
}

func TestVerifyRefuses(t *testing.T) {
	s, pub := newSigner(t, "dev-1")
	other, _ := newSigner(t, "dev-1")
	trusted := map[string]ed25519.PublicKey{"dev-1": pub}
	files := map[string][]byte{PolicyName: testPolicy}
	good := signed(t, s, baseManifest(), files)
	policyEntry := entry{name: PolicyName, data: testPolicy}

	cases := map[string]struct {
		bundle []byte
		want   string
	}{
		"untrusted key":      {archive(append(signed(t, other, baseManifest(), files), policyEntry)...), ReasonInvalidSignature},
		"tampered policy":    {archive(append(good, entry{name: PolicyName, data: append([]byte(" "), testPolicy...)})...), ReasonInvalidSignature},
		"extra member":       {archive(append(good, policyEntry, entry{name: "extra.conf", data: []byte("SecRuleEngine Off")})...), ReasonInvalidSignature},
		"missing signature":  {archive(good[0], policyEntry), ReasonInvalidSignature},
		"symlink member":     {archive(append(good, entry{name: PolicyName, typ: tar.TypeSymlink, link: "/etc/passwd"})...), ReasonInvalidSignature},
		"hard link member":   {archive(append(good, entry{name: PolicyName, typ: tar.TypeLink, link: ManifestName})...), ReasonInvalidSignature},
		"directory member":   {archive(append(good, policyEntry, entry{name: "dir/", typ: tar.TypeDir})...), ReasonInvalidSignature},
		"parent path":        {archive(append(good, policyEntry, entry{name: "../escape", data: []byte("x")})...), ReasonInvalidSignature},
		"absolute path":      {archive(append(good, policyEntry, entry{name: "/etc/cron.d/x", data: []byte("x")})...), ReasonInvalidSignature},
		"nested parent path": {archive(append(good, policyEntry, entry{name: "a/../../b", data: []byte("x")})...), ReasonInvalidSignature},
		"backslash path":     {archive(append(good, policyEntry, entry{name: "a\\b", data: []byte("x")})...), ReasonInvalidSignature},
		"duplicate member":   {archive(append(good, policyEntry, policyEntry)...), ReasonInvalidSignature},
		"wrong content hash": {archive(append(signed(t, s, func() Manifest { m := baseManifest(); m.ContentHash = strings.Repeat("0", 64); return m }(), files), policyEntry)...), ReasonInvalidSignature},
		"other engine":       {archive(append(signed(t, s, func() Manifest { m := baseManifest(); m.EngineVersion = "coraza v9"; return m }(), files), policyEntry)...), ReasonIncompatibleGeneration},
		"other generation":   {archive(append(signed(t, s, func() Manifest { m := baseManifest(); m.ProxyGeneration = 2; return m }(), files), policyEntry)...), ReasonIncompatibleGeneration},
		"not gzip":           {[]byte("plain text"), ReasonInvalidSignature},
	}
	for name, c := range cases {
		_, err := Verify(c.bundle, trusted, expectFor(c.bundle), DefaultLimits)
		if err == nil {
			t.Errorf("%s: accepted", name)
			continue
		}
		if got := reason(t, err); got != c.want {
			t.Errorf("%s: reason %s, want %s (%v)", name, got, c.want, err)
		}
	}

	// The digest the node asked for must match.
	b, _, _ := Build(s, baseManifest(), testPolicy)
	exp := expectFor(b)
	exp.Digest = strings.Repeat("a", 64)
	if _, err := Verify(b, trusted, exp, DefaultLimits); err == nil {
		t.Error("a bundle with another digest was accepted")
	}
	// Flipping one manifest byte breaks the signature.
	tampered := append(good[:0:0], good...)
	tampered[0].data = bytes.Replace(tampered[0].data, []byte(`"proxy_generation":1`), []byte(`"proxy_generation":2`), 1)
	tb := archive(append(tampered, policyEntry)...)
	if _, err := Verify(tb, trusted, expectFor(tb), DefaultLimits); err == nil || reason(t, err) != ReasonInvalidSignature {
		t.Errorf("tampered manifest: %v", err)
	}
	// Bytes after the archive are refused.
	tail := append(append([]byte(nil), b...), []byte("trailing")...)
	if _, err := Verify(tail, trusted, expectFor(tail), DefaultLimits); err == nil {
		t.Error("trailing data accepted")
	}
}

func TestVerifyLimits(t *testing.T) {
	s, pub := newSigner(t, "dev-1")
	trusted := map[string]ed25519.PublicKey{"dev-1": pub}
	b, _, _ := Build(s, baseManifest(), testPolicy)
	small := DefaultLimits
	small.MaxBundleBytes = int64(len(b)) - 1
	if _, err := Verify(b, trusted, expectFor(b), small); err == nil {
		t.Error("oversized bundle accepted")
	}
	// A member that expands far beyond the limit is refused without
	// reading it all: 64 MiB of zeros compresses to a few kilobytes.
	bomb := archive(entry{name: "zeros", data: make([]byte, 64<<20)})
	tight := DefaultLimits
	tight.MaxExpandedBytes = 1 << 20
	if _, err := Verify(bomb, trusted, expectFor(bomb), tight); err == nil {
		t.Error("expansion beyond the limit accepted")
	}
	var many []entry
	for i := 0; i < 20; i++ {
		many = append(many, entry{name: "f" + strings.Repeat("x", i), data: []byte("x")})
	}
	few := DefaultLimits
	few.MaxFiles = 10
	mb := archive(many...)
	if _, err := Verify(mb, trusted, expectFor(mb), few); err == nil {
		t.Error("too many members accepted")
	}
}

func TestKeyFiles(t *testing.T) {
	dir := t.TempDir()
	if err := GenerateKeyFiles(dir, "dev-1"); err != nil {
		t.Fatal(err)
	}
	s, err := LoadSigner(filepath.Join(dir, "dev-1.key"))
	if err != nil {
		t.Fatal(err)
	}
	trusted, err := LoadTrusted(dir)
	if err != nil || trusted["dev-1"] == nil {
		t.Fatalf("trusted: %v %v", trusted, err)
	}
	b, _, _ := Build(s, baseManifest(), testPolicy)
	if _, err := Verify(b, trusted, expectFor(b), DefaultLimits); err != nil {
		t.Fatal(err)
	}
	os.Chmod(filepath.Join(dir, "dev-1.key"), 0o644)
	if _, err := LoadSigner(filepath.Join(dir, "dev-1.key")); err == nil {
		t.Error("a world-readable signing key was accepted")
	}
	if _, err := LoadTrusted(t.TempDir()); err == nil {
		t.Error("an empty trust store was accepted")
	}
}

// FuzzVerify checks that arbitrary bytes never panic and never verify
// without the trusted key's signature.
func FuzzVerify(f *testing.F) {
	s, pub := newSigner(f, "dev-1")
	b, _, _ := Build(s, baseManifest(), testPolicy)
	f.Add(b)
	f.Add(archive(entry{name: "../x", data: []byte("x")}))
	trusted := map[string]ed25519.PublicKey{"dev-1": pub}
	f.Fuzz(func(t *testing.T, data []byte) {
		v, err := Verify(data, trusted, expectFor(data), Limits{MaxBundleBytes: 1 << 20, MaxExpandedBytes: 4 << 20, MaxFiles: 64})
		// Anything that verifies carries exactly the signed content: a
		// re-encoded archive may verify, altered content may not.
		if err == nil && (len(v.Files) != 1 || !bytes.Equal(v.Files[PolicyName], testPolicy)) {
			t.Fatalf("verified a bundle whose content differs from the signed one")
		}
	})
}

func TestVerifyReviewRegressions(t *testing.T) {
	s, pub := newSigner(t, "dev-1")
	trusted := map[string]ed25519.PublicKey{"dev-1": pub}

	// A header size near MaxInt64 after a non-empty member must not wrap
	// the expansion check.
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	tw.WriteHeader(&tar.Header{Name: "a", Typeflag: tar.TypeReg, Size: 2, Mode: 0o644})
	tw.Write([]byte("ab"))
	tw.WriteHeader(&tar.Header{Name: "b", Typeflag: tar.TypeReg, Size: math.MaxInt64 - 1, Mode: 0o644, Format: tar.FormatPAX})
	tw.Write(make([]byte, 1<<20))
	gz.Close()
	if _, err := Verify(buf.Bytes(), trusted, expectFor(buf.Bytes()), DefaultLimits); err == nil {
		t.Error("a member with a huge declared size was accepted")
	}

	// Non-zero bytes after the end-of-archive inside the gzip stream.
	b, _, _ := Build(s, baseManifest(), testPolicy)
	zr, _ := gzip.NewReader(bytes.NewReader(b))
	raw, _ := io.ReadAll(zr)
	var hidden bytes.Buffer
	zw := gzip.NewWriter(&hidden)
	zw.Write(append(raw, []byte("HIDDEN-UNSIGNED-DATA")...))
	zw.Close()
	if _, err := Verify(hidden.Bytes(), trusted, expectFor(hidden.Bytes()), DefaultLimits); err == nil {
		t.Error("unsigned bytes after the archive were accepted")
	}

	// The manifest must name what the command delivers.
	for name, mutate := range map[string]func(*Expect){
		"other version": func(e *Expect) { e.VersionID = "00000000-0000-4000-8000-000000000bbb" },
		"other policy":  func(e *Expect) { e.PolicyID = "00000000-0000-4000-8000-000000000bbb" },
		"other site":    func(e *Expect) { e.SiteID = "00000000-0000-4000-8000-000000000bbb" },
	} {
		exp := expectFor(b)
		mutate(&exp)
		if _, err := Verify(b, trusted, exp, DefaultLimits); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}

	// Names that collide on case-insensitive file systems or as a file and
	// a directory prefix are refused even when signed.
	for name, files := range map[string]map[string][]byte{
		"case collision": {PolicyName: testPolicy, "Policy.json": []byte("x")},
		"file and dir":   {PolicyName: testPolicy, "conf": []byte("x"), "conf/a": []byte("y")},
	} {
		var entries []entry
		for n, d := range files {
			entries = append(entries, entry{name: n, data: d})
		}
		bb := archive(append(signed(t, s, baseManifest(), files), entries...)...)
		if _, err := Verify(bb, trusted, expectFor(bb), DefaultLimits); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestTrustStorePermissions(t *testing.T) {
	dir := t.TempDir()
	if err := GenerateKeyFiles(dir, "dev-1"); err != nil {
		t.Fatal(err)
	}
	if err := GenerateKeyFiles(dir, "dev-1"); err == nil {
		t.Error("an existing key was overwritten")
	}
	os.Chmod(filepath.Join(dir, "dev-1.pub"), 0o666)
	if _, err := LoadTrusted(dir); err == nil {
		t.Error("a world-writable public key was trusted")
	}
	os.Chmod(filepath.Join(dir, "dev-1.pub"), 0o644)
	os.Chmod(dir, 0o777)
	if _, err := LoadTrusted(dir); err == nil {
		t.Error("a world-writable trust store was trusted")
	}
	os.Chmod(dir, 0o700)
	os.Symlink(filepath.Join(dir, "dev-1.pub"), filepath.Join(dir, "link.pub"))
	if _, err := LoadTrusted(dir); err == nil {
		t.Error("a symbolic link in the trust store was trusted")
	}
}
