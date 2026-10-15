// Package bundle builds and verifies signed policy bundles (docs/05
// section 5, specs/node-protocol.md section 2, ADR017). A bundle is a
// gzip-compressed tar archive holding manifest.json, manifest.sig, and the
// files the manifest lists. manifest.sig is an Ed25519 signature over the
// exact bytes of manifest.json; the manifest carries every other file's
// size and SHA-256, so the signature covers the whole bundle.
//
// Verification works in memory and never writes a file: a node places
// nothing on disk before every check here has passed.
package bundle

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"path"
	"regexp"
	"sort"
	"strings"

	"github.com/polynomeer/gatewhale/internal/policy"
)

// SchemaVersion is the manifest schema; a change of algorithm or layout is
// a new schema version and an ADR (specs/node-protocol.md section 2).
const SchemaVersion = 1

// Fixed member names.
const (
	ManifestName  = "manifest.json"
	SignatureName = "manifest.sig"
	PolicyName    = "policy.json"
)

// Limits bound what a node accepts before any verification succeeds.
type Limits struct {
	MaxBundleBytes   int64 // compressed size (32 MiB)
	MaxExpandedBytes int64 // sum of decompressed members (128 MiB)
	MaxFiles         int   // number of members (10000)
}

// DefaultLimits are the initial values of specs/node-protocol.md.
var DefaultLimits = Limits{MaxBundleBytes: 32 << 20, MaxExpandedBytes: 128 << 20, MaxFiles: 10000}

// Manifest describes a bundle (specs/node-protocol.md section 2).
type Manifest struct {
	SchemaVersion   int    `json:"schema_version"`
	SiteID          string `json:"site_id"`
	PolicyID        string `json:"policy_id"`
	PolicyVersionID string `json:"policy_version_id"`
	ContentHash     string `json:"content_hash"`
	EngineVersion   string `json:"engine_version"`
	CRSCommit       string `json:"crs_commit"`
	ProxyGeneration uint64 `json:"proxy_generation"`
	Files           []File `json:"files"`
	KeyID           string `json:"key_id"`
}

// File is one bundle member other than the manifest and its signature.
type File struct {
	Path      string `json:"path"`
	SizeBytes int64  `json:"size_bytes"`
	SHA256    string `json:"sha256"`
}

// Reason codes a node reports in a rejected ACK (specs/node-protocol.md
// section 3).
const (
	ReasonInvalidSignature       = "invalid_signature"
	ReasonIncompatibleGeneration = "incompatible_generation"
	ReasonCompileFailed          = "compile_failed"
)

// Error is a verification failure with its ACK reason code. Messages name
// the check, never file contents.
type Error struct {
	Reason string
	Detail string
}

func (e *Error) Error() string { return "bundle: " + e.Detail }

func invalid(format string, a ...any) error {
	return &Error{Reason: ReasonInvalidSignature, Detail: fmt.Sprintf(format, a...)}
}

// Signer signs manifests.
type Signer struct {
	KeyID string
	Key   ed25519.PrivateKey
}

// Build writes a bundle for the given canonical policy bytes. It returns the
// bundle bytes and their SHA-256 (the bundle digest nodes request).
func Build(s Signer, m Manifest, policyBytes []byte) ([]byte, string, error) {
	if !keyIDPattern.MatchString(s.KeyID) || len(s.Key) != ed25519.PrivateKeySize {
		return nil, "", errors.New("bundle: invalid signer")
	}
	_, hash, err := policy.Canonical(policyBytes)
	if err != nil {
		return nil, "", err
	}
	sum := sha256.Sum256(policyBytes)
	m.SchemaVersion = SchemaVersion
	m.ContentHash = hash
	m.KeyID = s.KeyID
	m.Files = []File{{Path: PolicyName, SizeBytes: int64(len(policyBytes)), SHA256: hex.EncodeToString(sum[:])}}
	manifest, err := json.Marshal(m)
	if err != nil {
		return nil, "", err
	}
	sig := ed25519.Sign(s.Key, manifest)
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for _, f := range []struct {
		name string
		data []byte
	}{{ManifestName, manifest}, {SignatureName, sig}, {PolicyName, policyBytes}} {
		if err := tw.WriteHeader(&tar.Header{Name: f.name, Mode: 0o444, Size: int64(len(f.data)), Typeflag: tar.TypeReg, Format: tar.FormatPAX}); err != nil {
			return nil, "", err
		}
		if _, err := tw.Write(f.data); err != nil {
			return nil, "", err
		}
	}
	if err := tw.Close(); err != nil {
		return nil, "", err
	}
	if err := gz.Close(); err != nil {
		return nil, "", err
	}
	digest := sha256.Sum256(buf.Bytes())
	return buf.Bytes(), hex.EncodeToString(digest[:]), nil
}

// Expect is what the verifying node requires of a bundle beyond a valid
// signature: the bundle digest it asked for and its own engine, CRS, and
// proxy generation, and the policy the command delivers.
type Expect struct {
	// SiteID, PolicyID, and VersionID come from the delivery command; the
	// signed manifest must name the same ones, so a command cannot activate
	// another version's or another site's signed policy (INV05).
	SiteID, PolicyID, VersionID string
	Digest                      string
	EngineVersion               string
	CRSCommit                   string
	ProxyGeneration             uint64
}

// Verified is a bundle that passed every check, with its members in memory.
type Verified struct {
	Manifest Manifest
	Files    map[string][]byte
}

var (
	keyIDPattern  = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,63}$`)
	sha256Pattern = regexp.MustCompile(`^[a-f0-9]{64}$`)
	uuidPattern   = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
	memberPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}(/[A-Za-z0-9][A-Za-z0-9._-]{0,127}){0,7}$`)
)

// Verify checks a bundle in the order docs/05 section 5 sets for nodes:
// the requested digest and the archive limits, member names and types,
// a trusted key, the signature, the manifest, every member's size and hash,
// and compatibility. trusted maps key IDs to public keys pre-registered on
// the node. Compiling the policy and the self-test follow in the agent.
func Verify(b []byte, trusted map[string]ed25519.PublicKey, exp Expect, l Limits) (*Verified, error) {
	if int64(len(b)) > l.MaxBundleBytes {
		return nil, invalid("bundle larger than %d bytes", l.MaxBundleBytes)
	}
	digest := sha256.Sum256(b)
	if hex.EncodeToString(digest[:]) != exp.Digest {
		return nil, invalid("bundle digest differs from the requested one")
	}
	members, err := readArchive(b, l)
	if err != nil {
		return nil, err
	}
	manifestBytes, sig := members[ManifestName], members[SignatureName]
	if manifestBytes == nil || sig == nil {
		return nil, invalid("manifest.json or manifest.sig missing")
	}
	// The key ID is read before the signature is checked only to pick the
	// key; nothing else in the manifest is trusted yet.
	var head struct {
		KeyID string `json:"key_id"`
	}
	if json.Unmarshal(manifestBytes, &head) != nil {
		return nil, invalid("manifest is not JSON")
	}
	key, ok := trusted[head.KeyID]
	if !ok || len(key) != ed25519.PublicKeySize {
		return nil, invalid("manifest key is not trusted")
	}
	if len(sig) != ed25519.SignatureSize || !ed25519.Verify(key, manifestBytes, sig) {
		return nil, invalid("manifest signature does not verify")
	}
	m, err := parseManifest(manifestBytes)
	if err != nil {
		return nil, err
	}
	files := map[string][]byte{}
	for _, f := range m.Files {
		data, ok := members[f.Path]
		sum := sha256.Sum256(data)
		if !ok || int64(len(data)) != f.SizeBytes || hex.EncodeToString(sum[:]) != f.SHA256 {
			return nil, invalid("member %s does not match the manifest", f.Path)
		}
		files[f.Path] = data
	}
	if len(members) != len(m.Files)+2 {
		return nil, invalid("bundle has members the manifest does not list")
	}
	policyBytes, ok := files[PolicyName]
	if !ok {
		return nil, invalid("bundle has no policy.json")
	}
	if _, hash, err := policy.Canonical(policyBytes); err != nil || hash != m.ContentHash {
		return nil, invalid("policy.json does not hash to content_hash")
	}
	if m.SiteID != exp.SiteID || m.PolicyID != exp.PolicyID || m.PolicyVersionID != exp.VersionID {
		return nil, invalid("bundle is signed for another site, policy, or version than the command names")
	}
	if m.EngineVersion != exp.EngineVersion || m.CRSCommit != exp.CRSCommit {
		return nil, &Error{Reason: ReasonIncompatibleGeneration, Detail: "bundle was built for another engine or CRS"}
	}
	if m.ProxyGeneration != exp.ProxyGeneration {
		return nil, &Error{Reason: ReasonIncompatibleGeneration, Detail: "bundle was built for another proxy generation"}
	}
	return &Verified{Manifest: m, Files: files}, nil
}

// readArchive reads the members of a bundle into memory under the limits.
// Only regular files with plain relative names are accepted: absolute
// paths, parent references, backslashes, duplicates, and links, devices, or
// directories are refused, so no member can escape a destination directory
// when a node later places it.
func readArchive(b []byte, l Limits) (map[string][]byte, error) {
	br := bytes.NewReader(b)
	gz, err := gzip.NewReader(br)
	if err != nil {
		return nil, invalid("bundle is not gzip")
	}
	gz.Multistream(false)
	tr := tar.NewReader(gz)
	members := map[string][]byte{}
	var total int64
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, invalid("bundle archive is malformed")
		}
		if h.Typeflag != tar.TypeReg {
			return nil, invalid("bundle member is not a regular file")
		}
		if !memberPattern.MatchString(h.Name) || path.Clean(h.Name) != h.Name || strings.Contains(h.Name, "..") {
			return nil, invalid("bundle member name is not a plain relative path")
		}
		if _, dup := members[h.Name]; dup {
			return nil, invalid("bundle member appears twice")
		}
		if len(members) == l.MaxFiles {
			return nil, invalid("bundle has more than %d members", l.MaxFiles)
		}
		// Compared without addition: a huge header size must not wrap.
		if h.Size < 0 || h.Size > l.MaxExpandedBytes-total {
			return nil, invalid("bundle expands beyond %d bytes", l.MaxExpandedBytes)
		}
		data, err := io.ReadAll(io.LimitReader(tr, h.Size+1))
		if err != nil || int64(len(data)) != h.Size {
			return nil, invalid("bundle member size does not match its header")
		}
		total += h.Size
		members[h.Name] = data
	}
	// Only tar padding may follow the end of the archive, and nothing may
	// follow the gzip stream: hidden bytes would make one digest stand for
	// content no check looked at.
	tail, err := io.ReadAll(io.LimitReader(gz, 64<<10))
	if err != nil || len(tail) == 64<<10 || bytes.ContainsFunc(tail, func(r rune) bool { return r != 0 }) {
		return nil, invalid("bundle has data after the archive")
	}
	if br.Len() != 0 {
		return nil, invalid("bundle has data after the gzip stream")
	}
	return members, nil
}

// parseManifest decodes a signed manifest strictly.
func parseManifest(b []byte) (Manifest, error) {
	var m Manifest
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&m); err != nil {
		return m, invalid("manifest does not decode")
	}
	switch {
	case m.SchemaVersion != SchemaVersion:
		return m, invalid("manifest schema_version %d is not supported", m.SchemaVersion)
	case !uuidPattern.MatchString(m.PolicyVersionID) || !uuidPattern.MatchString(m.SiteID) || !uuidPattern.MatchString(m.PolicyID):
		return m, invalid("manifest site_id, policy_id, or policy_version_id is not a UUID")
	case !sha256Pattern.MatchString(m.ContentHash):
		return m, invalid("manifest content_hash is not a SHA-256")
	case m.ProxyGeneration == 0:
		return m, invalid("manifest proxy_generation must be positive")
	case len(m.Files) == 0:
		return m, invalid("manifest lists no files")
	}
	// Names that collide on a case-insensitive file system, or a file that
	// is also a directory prefix of another, are refused for when a node
	// writes the members out.
	seen := map[string]bool{}
	for _, f := range m.Files {
		lower := strings.ToLower(f.Path)
		for p := lower; strings.Contains(p, "/"); {
			p = p[:strings.LastIndex(p, "/")]
			if seen[p] {
				return m, invalid("manifest file entry is invalid")
			}
		}
		for other := range seen {
			if strings.HasPrefix(other, lower+"/") {
				return m, invalid("manifest file entry is invalid")
			}
		}
		if !memberPattern.MatchString(f.Path) || f.Path == ManifestName || f.Path == SignatureName || seen[lower] ||
			!sha256Pattern.MatchString(f.SHA256) || f.SizeBytes < 0 {
			return m, invalid("manifest file entry is invalid")
		}
		seen[lower] = true
	}
	paths := make([]string, 0, len(m.Files))
	for _, f := range m.Files {
		paths = append(paths, f.Path)
	}
	if !sort.StringsAreSorted(paths) {
		return m, invalid("manifest files must be sorted by path")
	}
	return m, nil
}
