// Command sbom writes the release software bill of materials (CycloneDX 1.6
// JSON) and the third-party notices file for GateWhale (S5-06, docs/09
// section 4, docs/12).
//
// Components are what a release ships or pins: every Go module linked into
// the cmd/ binaries (go list -deps with the release build tag), the Go
// standard library, the vendored CRS, the production npm packages bundled
// into the management UI, and the Envoy and PostgreSQL images that the
// deployment references by digest. Each license comes from a reviewed map
// (tools/release/licenses.json) and the tool refuses to run when a
// component has no entry or its license file no longer matches the
// reviewed hash, so a dependency change forces a fresh license review
// instead of a guessed identifier.
//
// Output is deterministic for the same inputs and -timestamp, so the
// committed notices file can be checked for drift.
package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
)

// licenseFile is one reviewed license or notice file of a component.
type licenseFile struct {
	Name   string `json:"name"`
	SHA256 string `json:"sha256"`
}

// reviewedLicense is the reviewed license of one component key.
type reviewedLicense struct {
	License string        `json:"license"`
	Files   []licenseFile `json:"files"`
}

// component is the tool's view of one SBOM entry before serialization.
type component struct {
	Key        string // license map key, e.g. "go:golang.org/x/net"
	Type       string // CycloneDX component type
	Name       string
	Version    string
	PURL       string
	Hashes     []hash
	Properties []property
	Dir        string // where the license files live
}

type hash struct {
	Alg     string `json:"alg"`
	Content string `json:"content"`
}

type property struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

func main() {
	root := flag.String("root", ".", "repository root")
	licensesPath := flag.String("licenses", "tools/release/licenses.json", "reviewed license map, relative to -root")
	tags := flag.String("tags", "no_fs_access", "build tags of the release binaries")
	version := flag.String("version", "", "GateWhale version or commit recorded as the SBOM subject (required)")
	timestamp := flag.String("timestamp", "", "RFC 3339 time recorded in the SBOM, e.g. the commit time (required)")
	sbomOut := flag.String("sbom", "", "write the CycloneDX JSON here")
	noticesOut := flag.String("notices", "", "write the third-party notices here")
	flag.Parse()
	if *version == "" || *timestamp == "" || (*sbomOut == "" && *noticesOut == "") {
		fmt.Fprintln(os.Stderr, "sbom: -version, -timestamp, and at least one of -sbom or -notices are required")
		os.Exit(2)
	}
	if err := run(*root, *licensesPath, *tags, *version, *timestamp, *sbomOut, *noticesOut); err != nil {
		fmt.Fprintln(os.Stderr, "sbom:", err)
		os.Exit(1)
	}
}

func run(root, licensesPath, tags, version, timestamp, sbomOut, noticesOut string) error {
	reviewed, err := loadReviewed(filepath.Join(root, licensesPath))
	if err != nil {
		return err
	}
	var comps []component
	goComps, err := goComponents(root, tags)
	if err != nil {
		return err
	}
	comps = append(comps, goComps...)
	npmComps, err := npmComponents(filepath.Join(root, "ui"))
	if err != nil {
		return err
	}
	comps = append(comps, npmComps...)
	pinned, err := pinnedComponents(root)
	if err != nil {
		return err
	}
	comps = append(comps, pinned...)

	texts, err := verifyLicenses(comps, reviewed)
	if err != nil {
		return err
	}
	if sbomOut != "" {
		b, err := renderSBOM(comps, reviewed, version, timestamp)
		if err != nil {
			return err
		}
		if err := os.WriteFile(sbomOut, b, 0o644); err != nil {
			return err
		}
	}
	if noticesOut != "" {
		if err := os.WriteFile(noticesOut, renderNotices(comps, reviewed, texts), 0o644); err != nil {
			return err
		}
	}
	return nil
}

func loadReviewed(path string) (map[string]reviewedLicense, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var m map[string]reviewedLicense
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&m); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return m, nil
}

type goModule struct {
	Path    string
	Version string
	Dir     string
	Sum     string
	Main    bool
	Replace *goModule
}

type goPackage struct {
	Module   *goModule
	Standard bool
}

// goComponents lists the modules linked into the release binaries and the
// standard library they were built with.
func goComponents(root, tags string) ([]component, error) {
	cmd := exec.Command("go", "list", "-tags", tags, "-deps", "-json", "./cmd/...")
	cmd.Dir = root
	cmd.Stderr = os.Stderr
	out, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("go list: %w", err)
	}
	mods, usesStd, err := parseGoList(out)
	if err != nil {
		return nil, err
	}
	var comps []component
	for _, m := range mods {
		comps = append(comps, component{
			Key:        "go:" + m.Path,
			Type:       "library",
			Name:       m.Path,
			Version:    m.Version,
			PURL:       "pkg:golang/" + m.Path + "@" + m.Version,
			Properties: []property{{Name: "gatewhale:go_sum", Value: m.Sum}},
			Dir:        m.Dir,
		})
	}
	if usesStd {
		env := exec.Command("go", "env", "GOVERSION", "GOROOT")
		env.Dir = root
		b, err := env.Output()
		if err != nil {
			return nil, fmt.Errorf("go env: %w", err)
		}
		f := strings.Fields(string(b))
		if len(f) != 2 {
			return nil, fmt.Errorf("go env: unexpected output %q", b)
		}
		comps = append(comps, component{
			Key:     "stdlib",
			Type:    "library",
			Name:    "stdlib",
			Version: f[0],
			PURL:    "pkg:golang/stdlib@" + f[0],
			Dir:     goRootLicenseDir(f[1]),
		})
	}
	return comps, nil
}

// goRootLicenseDir returns the directory holding the Go LICENSE: GOROOT for
// official distributions, its parent for package-manager installs that move
// the tree under libexec.
func goRootLicenseDir(goroot string) string {
	if _, err := os.Stat(filepath.Join(goroot, "LICENSE")); err == nil {
		return goroot
	}
	return filepath.Dir(goroot)
}

// parseGoList reads the concatenated JSON objects of go list -json and
// returns the non-main modules, sorted by path, and whether any standard
// library package is linked.
func parseGoList(out []byte) ([]goModule, bool, error) {
	dec := json.NewDecoder(bytes.NewReader(out))
	seen := map[string]goModule{}
	usesStd := false
	for {
		var p goPackage
		if err := dec.Decode(&p); errors.Is(err, io.EOF) {
			break
		} else if err != nil {
			return nil, false, fmt.Errorf("go list output: %w", err)
		}
		if p.Standard {
			usesStd = true
			continue
		}
		if p.Module == nil || p.Module.Main {
			continue
		}
		m := *p.Module
		if m.Replace != nil {
			return nil, false, fmt.Errorf("module %s is replaced; the SBOM does not describe replacements", m.Path)
		}
		seen[m.Path] = m
	}
	mods := make([]goModule, 0, len(seen))
	for _, m := range seen {
		mods = append(mods, m)
	}
	sort.Slice(mods, func(i, j int) bool { return mods[i].Path < mods[j].Path })
	return mods, usesStd, nil
}

type npmLock struct {
	LockfileVersion int `json:"lockfileVersion"`
	Packages        map[string]struct {
		Version     string `json:"version"`
		Integrity   string `json:"integrity"`
		Dev         bool   `json:"dev"`
		DevOptional bool   `json:"devOptional"`
	} `json:"packages"`
}

// npmComponents lists the production packages of the UI lock file, which
// are the only ones bundled into ui/dist.
func npmComponents(uiDir string) ([]component, error) {
	b, err := os.ReadFile(filepath.Join(uiDir, "package-lock.json"))
	if err != nil {
		return nil, err
	}
	var lock npmLock
	if err := json.Unmarshal(b, &lock); err != nil {
		return nil, fmt.Errorf("package-lock.json: %w", err)
	}
	if lock.LockfileVersion != 3 {
		return nil, fmt.Errorf("package-lock.json: lockfileVersion %d, want 3", lock.LockfileVersion)
	}
	var comps []component
	for key, p := range lock.Packages {
		if key == "" || p.Dev || p.DevOptional {
			continue
		}
		name, ok := strings.CutPrefix(key, "node_modules/")
		if !ok || strings.Contains(name, "/node_modules/") {
			return nil, fmt.Errorf("package-lock.json: unsupported production entry %q", key)
		}
		h, err := integrityHash(p.Integrity)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", name, err)
		}
		comps = append(comps, component{
			Key:     "npm:" + name,
			Type:    "library",
			Name:    name,
			Version: p.Version,
			PURL:    npmPURL(name, p.Version),
			Hashes:  []hash{h},
			Dir:     filepath.Join(uiDir, "node_modules", name),
		})
	}
	sort.Slice(comps, func(i, j int) bool { return comps[i].Name < comps[j].Name })
	return comps, nil
}

// npmPURL encodes the scope's @ as the purl spec requires.
func npmPURL(name, version string) string {
	if scope, rest, ok := strings.Cut(name, "/"); ok && strings.HasPrefix(scope, "@") {
		return "pkg:npm/%40" + scope[1:] + "/" + rest + "@" + version
	}
	return "pkg:npm/" + name + "@" + version
}

// integrityHash turns an npm Subresource Integrity value into a CycloneDX
// hash with hex content.
func integrityHash(sri string) (hash, error) {
	alg, b64, ok := strings.Cut(sri, "-")
	if !ok {
		return hash{}, fmt.Errorf("integrity %q is not an SRI value", sri)
	}
	names := map[string]string{"sha256": "SHA-256", "sha384": "SHA-384", "sha512": "SHA-512"}
	name, ok := names[alg]
	if !ok {
		return hash{}, fmt.Errorf("integrity algorithm %q is not supported", alg)
	}
	raw, err := base64.StdEncoding.DecodeString(b64)
	if err != nil {
		return hash{}, fmt.Errorf("integrity: %w", err)
	}
	return hash{Alg: name, Content: hex.EncodeToString(raw)}, nil
}

// pinnedComponents are the CRS, the UI fonts, and the images recorded in
// deploy/versions.lock.yaml.
func pinnedComponents(root string) ([]component, error) {
	lock, err := readLock(filepath.Join(root, "deploy", "versions.lock.yaml"))
	if err != nil {
		return nil, err
	}
	need := func(k string) (string, error) {
		v := lock[k]
		if v == "" || v == "null" {
			return "", fmt.Errorf("deploy/versions.lock.yaml: %s is not set", k)
		}
		return v, nil
	}
	crsCommit, err := need("crs_commit")
	if err != nil {
		return nil, err
	}
	crsTree, err := need("crs_tree_sha256")
	if err != nil {
		return nil, err
	}
	envoyVersion, err := need("envoy_version")
	if err != nil {
		return nil, err
	}
	envoyImage, err := need("envoy_image_digest")
	if err != nil {
		return nil, err
	}
	pgImage, err := need("postgres_image_digest")
	if err != nil {
		return nil, err
	}
	comps := []component{{
		Key:     "crs",
		Type:    "library",
		Name:    "github.com/coreruleset/coreruleset",
		Version: crsCommit,
		PURL:    "pkg:github/coreruleset/coreruleset@" + crsCommit,
		Properties: []property{
			{Name: "gatewhale:crs_tree_sha256", Value: crsTree},
			{Name: "gatewhale:distribution", Value: "vendored in third_party/coreruleset and embedded in gatewhale-engine"},
		},
		Dir: filepath.Join(root, "third_party", "coreruleset"),
	}}
	for _, f := range []struct {
		key, name, npmName, dir, versionKey, archiveKey, filesKey string
	}{
		{"font:ibm-plex-sans-kr", "IBM Plex Sans KR", "@ibm/plex-sans-kr", "ibm-plex-sans-kr", "ibm_plex_sans_kr_version", "ibm_plex_sans_kr_archive_sha256", "ibm_plex_sans_kr_files_sha256"},
		{"font:ibm-plex-mono", "IBM Plex Mono", "@ibm/plex-mono", "ibm-plex-mono", "ibm_plex_mono_version", "ibm_plex_mono_archive_sha256", "ibm_plex_mono_files_sha256"},
	} {
		version, err := need(f.versionKey)
		if err != nil {
			return nil, err
		}
		archive, err := need(f.archiveKey)
		if err != nil {
			return nil, err
		}
		files, err := need(f.filesKey)
		if err != nil {
			return nil, err
		}
		dir := filepath.Join(root, "ui", "src", "fonts", f.dir)
		got, err := fontFilesHash(dir)
		if err != nil {
			return nil, err
		}
		if got != files {
			return nil, fmt.Errorf("%s: font files sha256 %s, locked %s; review the fonts again (ADR029)", f.key, got, files)
		}
		comps = append(comps, component{
			Key:     f.key,
			Type:    "file",
			Name:    f.name,
			Version: version,
			// The release tag (@ibm/plex-mono@2.5.0) is the purl version, so
			// its @ and / are percent-encoded.
			PURL:   "pkg:github/ibm/plex@" + strings.ReplaceAll(url.PathEscape(f.npmName+"@"+version), "@", "%40"),
			Hashes: []hash{{Alg: "SHA-256", Content: archive}},
			Properties: []property{
				{Name: "gatewhale:font_files_sha256", Value: files},
				{Name: "gatewhale:distribution", Value: "unmodified WOFF2 files vendored in ui/src/fonts/" + f.dir + " and served with the management UI; the hash is the release archive's"},
			},
			Dir: dir,
		})
	}
	for _, img := range []struct {
		key, ref, version string
	}{
		{"image:envoy", envoyImage, envoyVersion},
		{"image:postgres", pgImage, ""},
	} {
		c, err := imageComponent(img.key, img.ref, img.version)
		if err != nil {
			return nil, err
		}
		comps = append(comps, c)
	}
	return comps, nil
}

// fontFilesHash is the SHA-256 of the sorted "name sha256" lines of the
// WOFF2 files in dir, so adding, removing, or changing a font file shows.
// The directory may hold only WOFF2 files and LICENSE.txt, which is
// reviewed on its own.
func fontFilesHash(dir string) (string, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return "", err
	}
	var names []string
	for _, e := range entries {
		switch {
		case e.Type().IsRegular() && strings.HasSuffix(e.Name(), ".woff2"):
			names = append(names, filepath.Join(dir, e.Name()))
		case e.Type().IsRegular() && e.Name() == "LICENSE.txt":
		default:
			return "", fmt.Errorf("%s: unexpected %s; only WOFF2 files and LICENSE.txt belong here", dir, e.Name())
		}
	}
	if len(names) == 0 {
		return "", fmt.Errorf("%s: no WOFF2 files", dir)
	}
	sort.Strings(names)
	var lines strings.Builder
	for _, n := range names {
		b, err := os.ReadFile(n)
		if err != nil {
			return "", err
		}
		sum := sha256.Sum256(b)
		fmt.Fprintf(&lines, "%s %x\n", filepath.Base(n), sum)
	}
	sum := sha256.Sum256([]byte(lines.String()))
	return hex.EncodeToString(sum[:]), nil
}

// imageComponent describes an image referenced by digest. Its license files
// are not on disk, so the reviewed entry for an image has no files.
func imageComponent(key, ref, version string) (component, error) {
	repo, digest, ok := strings.Cut(ref, "@")
	if !ok || !strings.HasPrefix(digest, "sha256:") {
		return component{}, fmt.Errorf("%s: %q is not pinned by sha256 digest", key, ref)
	}
	repo = strings.TrimPrefix(repo, "docker.io/")
	ns, name, ok := strings.Cut(repo, "/")
	if !ok {
		return component{}, fmt.Errorf("%s: %q has no namespace", key, ref)
	}
	if version == "" {
		version = digest
	}
	return component{
		Key:     key,
		Type:    "container",
		Name:    repo,
		Version: version,
		PURL:    "pkg:docker/" + ns + "/" + name + "@" + strings.Replace(digest, ":", "%3A", 1),
		Hashes:  []hash{{Alg: "SHA-256", Content: strings.TrimPrefix(digest, "sha256:")}},
		Properties: []property{
			{Name: "gatewhale:distribution", Value: "referenced by digest at deployment; not redistributed; image contents not enumerated"},
		},
	}, nil
}

// readLock reads the flat key: value lines of the version lock.
func readLock(path string) (map[string]string, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	m := map[string]string{}
	for _, line := range strings.Split(string(b), "\n") {
		if strings.HasPrefix(line, "#") || strings.TrimSpace(line) == "" {
			continue
		}
		k, v, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		m[strings.TrimSpace(k)] = strings.TrimSpace(v)
	}
	return m, nil
}

// verifyLicenses checks every component against the reviewed map and
// returns the license file texts keyed by component key and file name.
func verifyLicenses(comps []component, reviewed map[string]reviewedLicense) (map[string]map[string]string, error) {
	texts := map[string]map[string]string{}
	var problems []string
	used := map[string]bool{}
	for _, c := range comps {
		r, ok := reviewed[c.Key]
		if !ok {
			problems = append(problems, fmt.Sprintf("%s %s has no reviewed license entry", c.Key, c.Version))
			continue
		}
		used[c.Key] = true
		if r.License == "" {
			problems = append(problems, c.Key+" has an empty license identifier")
		}
		if c.Dir == "" && len(r.Files) > 0 {
			problems = append(problems, c.Key+" lists license files but has no source directory")
			continue
		}
		if c.Dir != "" && len(r.Files) == 0 {
			problems = append(problems, c.Key+" lists no license file")
		}
		for _, f := range r.Files {
			b, err := os.ReadFile(filepath.Join(c.Dir, f.Name))
			if err != nil {
				problems = append(problems, fmt.Sprintf("%s: %v", c.Key, err))
				continue
			}
			sum := sha256.Sum256(b)
			if got := hex.EncodeToString(sum[:]); got != f.SHA256 {
				problems = append(problems, fmt.Sprintf("%s: %s changed (sha256 %s, reviewed %s); review the license again", c.Key, f.Name, got, f.SHA256))
				continue
			}
			if texts[c.Key] == nil {
				texts[c.Key] = map[string]string{}
			}
			// Line endings are normalized so the committed notices survive
			// git end-of-line conversion; the hash check uses the raw file.
			texts[c.Key][f.Name] = strings.ReplaceAll(string(b), "\r\n", "\n")
		}
	}
	for k := range reviewed {
		if !used[k] {
			problems = append(problems, k+" is reviewed but no longer a component; remove it")
		}
	}
	if len(problems) > 0 {
		sort.Strings(problems)
		return nil, errors.New("license review needed:\n  " + strings.Join(problems, "\n  "))
	}
	return texts, nil
}

func renderSBOM(comps []component, reviewed map[string]reviewedLicense, version, timestamp string) ([]byte, error) {
	type license struct {
		License struct {
			ID string `json:"id,omitempty"`
		} `json:"license"`
	}
	type cdxComponent struct {
		Type       string     `json:"type"`
		BOMRef     string     `json:"bom-ref"`
		Name       string     `json:"name"`
		Version    string     `json:"version"`
		PURL       string     `json:"purl,omitempty"`
		Hashes     []hash     `json:"hashes,omitempty"`
		Licenses   []license  `json:"licenses"`
		Properties []property `json:"properties,omitempty"`
	}
	lic := func(id string) []license {
		var l license
		l.License.ID = id
		return []license{l}
	}
	out := make([]cdxComponent, 0, len(comps))
	refs := make([]string, 0, len(comps))
	for _, c := range comps {
		out = append(out, cdxComponent{
			Type: c.Type, BOMRef: c.PURL, Name: c.Name, Version: c.Version, PURL: c.PURL,
			Hashes: c.Hashes, Licenses: lic(reviewed[c.Key].License), Properties: c.Properties,
		})
		refs = append(refs, c.PURL)
	}
	body, err := json.Marshal(out)
	if err != nil {
		return nil, err
	}
	doc := map[string]any{
		"bomFormat":    "CycloneDX",
		"specVersion":  "1.6",
		"serialNumber": serialNumber(append([]byte(version+"\n"), body...)),
		"version":      1,
		"metadata": map[string]any{
			"timestamp": timestamp,
			"tools": map[string]any{"components": []map[string]string{
				{"type": "application", "name": "gatewhale-sbom", "description": "tools/release/cmd/sbom"},
			}},
			"component": map[string]any{
				"type": "application", "bom-ref": "gatewhale", "name": "gatewhale",
				"version": version, "licenses": lic("Apache-2.0"),
			},
		},
		"components":   out,
		"dependencies": []map[string]any{{"ref": "gatewhale", "dependsOn": refs}},
	}
	b, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(b, '\n'), nil
}

// serialNumber derives a stable RFC 4122 shaped URN from the content, so the
// same inputs produce the same document.
func serialNumber(content []byte) string {
	s := sha256.Sum256(content)
	u := s[:16]
	u[6] = u[6]&0x0f | 0x80 // version 8: custom, content derived
	u[8] = u[8]&0x3f | 0x80 // RFC 4122 variant
	h := hex.EncodeToString(u)
	return "urn:uuid:" + h[0:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:32]
}

// renderNotices lists every component with its license and prints each
// distinct license or notice text once, under the components that carry it.
func renderNotices(comps []component, reviewed map[string]reviewedLicense, texts map[string]map[string]string) []byte {
	var b strings.Builder
	b.WriteString("GateWhale third-party notices\n")
	b.WriteString("Generated by tools/release/cmd/sbom (make sbom). Do not edit by hand.\n\n")
	b.WriteString("GateWhale is licensed under the Apache License, Version 2.0 (LICENSE).\n")
	b.WriteString("It includes or depends on the components below.\n\n")
	b.WriteString("Components\n==========\n\n")
	for _, c := range comps {
		fmt.Fprintf(&b, "- %s %s (%s)\n", c.Name, c.Version, reviewed[c.Key].License)
	}
	type group struct {
		text  string
		users []string
	}
	groups := map[string]*group{}
	var order []string
	for _, c := range comps {
		for _, f := range reviewed[c.Key].Files {
			t := texts[c.Key][f.Name]
			sum := sha256.Sum256([]byte(t))
			id := hex.EncodeToString(sum[:])
			g, ok := groups[id]
			if !ok {
				g = &group{text: t}
				groups[id] = g
				order = append(order, id)
			}
			g.users = append(g.users, c.Name+" "+c.Version+" ("+f.Name+")")
		}
	}
	b.WriteString("\nLicense and notice texts\n========================\n")
	for _, id := range order {
		g := groups[id]
		b.WriteString("\n----------------------------------------------------------------\n")
		b.WriteString("Applies to:\n")
		for _, u := range g.users {
			b.WriteString("  " + u + "\n")
		}
		b.WriteString("----------------------------------------------------------------\n\n")
		b.WriteString(strings.TrimRight(g.text, "\n") + "\n")
	}
	imgs := 0
	for _, c := range comps {
		if c.Type == "container" {
			imgs++
		}
	}
	if imgs > 0 {
		b.WriteString("\n----------------------------------------------------------------\n")
		b.WriteString("The container images listed above are referenced by digest at\n")
		b.WriteString("deployment and are not redistributed with GateWhale. Their own\n")
		b.WriteString("license files inside each image apply.\n")
	}
	return []byte(b.String())
}
