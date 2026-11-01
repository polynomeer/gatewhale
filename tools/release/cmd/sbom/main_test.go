package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestParseGoListKeepsDependencyModules(t *testing.T) {
	out := []byte(`{"ImportPath":"fmt","Standard":true}
{"ImportPath":"example.com/a/x","Module":{"Path":"example.com/a","Version":"v1.0.0","Sum":"h1:a"}}
{"ImportPath":"example.com/a/y","Module":{"Path":"example.com/a","Version":"v1.0.0","Sum":"h1:a"}}
{"ImportPath":"github.com/polynomeer/gatewhale/cmd/x","Module":{"Path":"github.com/polynomeer/gatewhale","Main":true}}
{"ImportPath":"example.com/0/z","Module":{"Path":"example.com/0","Version":"v0.1.0","Sum":"h1:z"}}
`)
	mods, std, err := parseGoList(out)
	if err != nil {
		t.Fatal(err)
	}
	if !std {
		t.Error("standard library use not detected")
	}
	if len(mods) != 2 || mods[0].Path != "example.com/0" || mods[1].Path != "example.com/a" {
		t.Fatalf("modules = %+v, want example.com/0 and example.com/a sorted, main excluded", mods)
	}
}

func TestParseGoListRefusesReplacements(t *testing.T) {
	out := []byte(`{"ImportPath":"example.com/a","Module":{"Path":"example.com/a","Version":"v1.0.0","Replace":{"Path":"../a"}}}`)
	if _, _, err := parseGoList(out); err == nil {
		t.Fatal("a replaced module was accepted")
	}
}

func TestIntegrityHash(t *testing.T) {
	// sha512 of the empty string.
	h, err := integrityHash("sha512-z4PhNX7vuL3xVChQ1m2AB9Yg5AULVxXcg/SpIdNs6c5H0NE8XYXysP+DGNKHfuwvY7kxvUdBeoGlODJ6+SfaPg==")
	if err != nil {
		t.Fatal(err)
	}
	if h.Alg != "SHA-512" || !strings.HasPrefix(h.Content, "cf83e1357eefb8bd") {
		t.Fatalf("hash = %+v", h)
	}
	for _, bad := range []string{"", "md5-abc", "sha512-!!"} {
		if _, err := integrityHash(bad); err == nil {
			t.Errorf("integrityHash(%q) accepted", bad)
		}
	}
}

func TestNPMPURLEncodesScope(t *testing.T) {
	if got := npmPURL("react", "19.3.0"); got != "pkg:npm/react@19.3.0" {
		t.Errorf("got %s", got)
	}
	if got := npmPURL("@types/react", "19.3.0"); got != "pkg:npm/%40types/react@19.3.0" {
		t.Errorf("got %s", got)
	}
}

func TestImageComponentRequiresDigest(t *testing.T) {
	c, err := imageComponent("image:envoy", "docker.io/envoyproxy/envoy@sha256:abcd", "v1.39.4")
	if err != nil {
		t.Fatal(err)
	}
	if c.PURL != "pkg:docker/envoyproxy/envoy@sha256%3Aabcd" || c.Hashes[0].Content != "abcd" || c.Version != "v1.39.4" {
		t.Fatalf("component = %+v", c)
	}
	for _, bad := range []string{"docker.io/envoyproxy/envoy:v1.39.4", "envoy@sha256:abcd"} {
		if _, err := imageComponent("image:x", bad, ""); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

// The font hash covers every WOFF2 file by name and content, so a changed,
// added, or removed font fails the lock check (ADR029).
func TestFontFilesHashSeesEveryFile(t *testing.T) {
	dir := t.TempDir()
	if _, err := fontFilesHash(dir); err == nil {
		t.Fatal("a directory without fonts was accepted")
	}
	write := func(name, body string) {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("A-Regular.woff2", "a")
	write("LICENSE.txt", "OFL")
	first, err := fontFilesHash(dir)
	if err != nil {
		t.Fatal(err)
	}
	write("LICENSE.txt", "changed")
	if h, _ := fontFilesHash(dir); h != first {
		t.Fatal("the license text changed the font hash; it is reviewed separately")
	}
	write("A-Regular.woff", "x")
	if _, err := fontFilesHash(dir); err == nil {
		t.Fatal("an unexpected font file was accepted")
	}
	os.Remove(filepath.Join(dir, "A-Regular.woff"))
	write("A-Regular.woff2", "b")
	changed, _ := fontFilesHash(dir)
	write("A-Regular.woff2", "a")
	write("B-Medium.woff2", "c")
	added, _ := fontFilesHash(dir)
	if changed == first || added == first || added == changed {
		t.Fatalf("hashes %s %s %s", first, changed, added)
	}
}

// The vendored UI fonts match deploy/versions.lock.yaml, so make check
// fails when a font file changes without its lock (ADR029).
func TestVendoredFontsMatchTheLock(t *testing.T) {
	root := filepath.Join("..", "..", "..", "..")
	lock, err := readLock(filepath.Join(root, "deploy", "versions.lock.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	for dir, key := range map[string]string{"ibm-plex-sans-kr": "ibm_plex_sans_kr_files_sha256", "ibm-plex-mono": "ibm_plex_mono_files_sha256"} {
		got, err := fontFilesHash(filepath.Join(root, "ui", "src", "fonts", dir))
		if err != nil {
			t.Fatal(err)
		}
		if got != lock[key] {
			t.Errorf("%s: files sha256 %s, locked %s", dir, got, lock[key])
		}
	}
}

func writeLicense(t *testing.T, dir, text string) string {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, "LICENSE"), []byte(text), 0o644); err != nil {
		t.Fatal(err)
	}
	s := sha256.Sum256([]byte(text))
	return hex.EncodeToString(s[:])
}

func TestVerifyLicensesDemandsReview(t *testing.T) {
	dir := t.TempDir()
	sum := writeLicense(t, dir, "MIT License\n")
	comps := []component{{Key: "go:example.com/a", Name: "example.com/a", Version: "v1", Dir: dir}}
	ok := map[string]reviewedLicense{"go:example.com/a": {License: "MIT", Files: []licenseFile{{Name: "LICENSE", SHA256: sum}}}}
	texts, err := verifyLicenses(comps, ok)
	if err != nil {
		t.Fatal(err)
	}
	if texts["go:example.com/a"]["LICENSE"] != "MIT License\n" {
		t.Fatalf("texts = %v", texts)
	}

	cases := map[string]map[string]reviewedLicense{
		"missing entry": {},
		"changed text":  {"go:example.com/a": {License: "MIT", Files: []licenseFile{{Name: "LICENSE", SHA256: strings.Repeat("0", 64)}}}},
		"no identifier": {"go:example.com/a": {Files: []licenseFile{{Name: "LICENSE", SHA256: sum}}}},
		"no file":       {"go:example.com/a": {License: "MIT"}},
		"stale entry": {
			"go:example.com/a":   {License: "MIT", Files: []licenseFile{{Name: "LICENSE", SHA256: sum}}},
			"go:example.com/old": {License: "MIT"},
		},
	}
	for name, reviewed := range cases {
		if _, err := verifyLicenses(comps, reviewed); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestOutputIsDeterministicAndSharesTexts(t *testing.T) {
	dir := t.TempDir()
	sum := writeLicense(t, dir, "BSD text\r\n")
	comps := []component{
		{Key: "go:a", Type: "library", Name: "a", Version: "v1", PURL: "pkg:golang/a@v1", Dir: dir},
		{Key: "go:b", Type: "library", Name: "b", Version: "v2", PURL: "pkg:golang/b@v2", Dir: dir},
	}
	reviewed := map[string]reviewedLicense{
		"go:a": {License: "BSD-3-Clause", Files: []licenseFile{{Name: "LICENSE", SHA256: sum}}},
		"go:b": {License: "BSD-3-Clause", Files: []licenseFile{{Name: "LICENSE", SHA256: sum}}},
	}
	texts, err := verifyLicenses(comps, reviewed)
	if err != nil {
		t.Fatal(err)
	}
	n := string(renderNotices(comps, reviewed, texts))
	if strings.Contains(n, "\r") {
		t.Fatal("notices keep CR line endings")
	}
	if strings.Count(n, "BSD text") != 1 || !strings.Contains(n, "a v1 (LICENSE)") || !strings.Contains(n, "b v2 (LICENSE)") {
		t.Fatalf("identical texts not shared:\n%s", n)
	}
	s1, err := renderSBOM(comps, reviewed, "abc", "2026-10-16T00:00:00Z")
	if err != nil {
		t.Fatal(err)
	}
	s2, _ := renderSBOM(comps, reviewed, "abc", "2026-10-16T00:00:00Z")
	if string(s1) != string(s2) {
		t.Fatal("SBOM differs between identical runs")
	}
	var doc struct {
		BOMFormat    string `json:"bomFormat"`
		SpecVersion  string `json:"specVersion"`
		SerialNumber string `json:"serialNumber"`
		Components   []struct {
			PURL     string `json:"purl"`
			Licenses []struct {
				License struct {
					ID string `json:"id"`
				} `json:"license"`
			} `json:"licenses"`
		} `json:"components"`
	}
	if err := json.Unmarshal(s1, &doc); err != nil {
		t.Fatal(err)
	}
	if doc.BOMFormat != "CycloneDX" || doc.SpecVersion != "1.6" || len(doc.Components) != 2 ||
		doc.Components[0].Licenses[0].License.ID != "BSD-3-Clause" || !strings.HasPrefix(doc.SerialNumber, "urn:uuid:") {
		t.Fatalf("doc = %+v", doc)
	}
	other, _ := renderSBOM(comps, reviewed, "def", "2026-10-16T00:00:00Z")
	if string(other) == string(s1) {
		t.Fatal("serial number does not depend on the version")
	}
}
