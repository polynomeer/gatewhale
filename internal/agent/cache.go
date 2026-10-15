package agent

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"

	"github.com/polynomeer/gatewhale/internal/nodeproto"
)

// Cache is the node's last known good policy store on local disk
// (docs/03 section 5, docs/12 section 1). Only verified bundles are
// written to it, and every bundle is verified again when it is read back.
//
// Layout under the root directory (mode 0700):
//
//	active/<policy_id>.json   record of the active version of a policy
//	bundles/<digest>.bundle   signed bundle bytes, named by their SHA-256
//	state.json                desired-state generation and unsent ACKs
//
// Bundles are written before the records that name them, and every file is
// replaced by rename, so a crash leaves either the old or the new record,
// never one pointing at missing or partial bytes.
type Cache struct {
	root string
}

// record names the active version of one policy.
type record struct {
	SiteID     string `json:"site_id"`
	PolicyID   string `json:"policy_id"`
	VersionID  string `json:"version_id"`
	Digest     string `json:"bundle_digest"`
	Generation int64  `json:"generation"`
}

// state is what the agent must remember across restarts.
type state struct {
	// Generation is the highest desired-state generation handled; a lower
	// one is refused after a restart (specs/node-protocol.md section 1).
	Generation int64 `json:"generation"`
	// Pending are acknowledgements not yet accepted by the control plane.
	Pending []nodeproto.AckRequest `json:"pending_acks"`
}

var (
	uuidPattern   = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
	digestPattern = regexp.MustCompile(`^[a-f0-9]{64}$`)
)

// OpenCache opens or creates the cache directory. A directory that other
// users can write is refused: whoever writes it can choose which validly
// signed bundle is restored (docs/09 section 4).
func OpenCache(root string) (*Cache, error) {
	if err := os.MkdirAll(root, 0o700); err != nil {
		return nil, err
	}
	for _, dir := range []string{root, filepath.Join(root, "active"), filepath.Join(root, "bundles")} {
		if err := os.Mkdir(dir, 0o700); err != nil && !errors.Is(err, fs.ErrExist) {
			return nil, err
		}
		fi, err := os.Lstat(dir)
		if err != nil {
			return nil, err
		}
		if !fi.IsDir() {
			return nil, fmt.Errorf("agent cache: %s is not a directory", dir)
		}
		if fi.Mode().Perm()&0o022 != 0 {
			return nil, fmt.Errorf("agent cache: %s is writable by group or others", dir)
		}
	}
	return &Cache{root: root}, nil
}

func (c *Cache) bundlePath(digest string) string {
	return filepath.Join(c.root, "bundles", digest+".bundle")
}

func (c *Cache) recordPath(policyID string) string {
	return filepath.Join(c.root, "active", policyID+".json")
}

// writeFile replaces path with data through a synced temporary file in the
// same directory and a rename.
func writeFile(path string, data []byte) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".tmp-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp.Name(), path); err != nil {
		return err
	}
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}

// readRegular reads a regular file, refusing links and oversized files.
func readRegular(path string, max int64) ([]byte, error) {
	fi, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("agent cache: %s is not a regular file", filepath.Base(path))
	}
	if fi.Size() > max {
		return nil, fmt.Errorf("agent cache: %s is larger than %d bytes", filepath.Base(path), max)
	}
	return os.ReadFile(path)
}

// PutBundle stores verified bundle bytes under their digest.
func (c *Cache) PutBundle(digest string, b []byte) error {
	if !digestPattern.MatchString(digest) {
		return errors.New("agent cache: invalid digest")
	}
	return writeFile(c.bundlePath(digest), b)
}

// Bundle reads stored bundle bytes; the caller verifies them.
func (c *Cache) Bundle(digest string, max int64) ([]byte, error) {
	if !digestPattern.MatchString(digest) {
		return nil, errors.New("agent cache: invalid digest")
	}
	return readRegular(c.bundlePath(digest), max)
}

// putRecord makes rec the active version of its policy.
func (c *Cache) putRecord(rec record) error {
	if !uuidPattern.MatchString(rec.PolicyID) {
		return errors.New("agent cache: invalid policy ID")
	}
	b, _ := json.Marshal(rec)
	return writeFile(c.recordPath(rec.PolicyID), b)
}

// records returns the active records in policy ID order. A record that
// cannot be read is returned in broken by file name, so the caller can keep
// the node unready instead of silently dropping a policy.
func (c *Cache) records() (recs []record, broken []string, err error) {
	entries, err := os.ReadDir(filepath.Join(c.root, "active"))
	if err != nil {
		return nil, nil, err
	}
	for _, e := range entries {
		name := e.Name()
		if filepath.Ext(name) != ".json" {
			continue
		}
		policyID := name[:len(name)-len(".json")]
		b, err := readRegular(filepath.Join(c.root, "active", name), 64<<10)
		var rec record
		if err != nil || json.Unmarshal(b, &rec) != nil || rec.PolicyID != policyID ||
			!uuidPattern.MatchString(rec.SiteID) || !uuidPattern.MatchString(rec.VersionID) || !digestPattern.MatchString(rec.Digest) {
			broken = append(broken, name)
			continue
		}
		recs = append(recs, rec)
	}
	sort.Slice(recs, func(i, j int) bool { return recs[i].PolicyID < recs[j].PolicyID })
	return recs, broken, nil
}

// pruneBundles removes stored bundles that no record on disk names,
// including records that failed verification, so a restart after fixing a
// configuration can still restore them. With any unreadable record it
// removes nothing.
func (c *Cache) pruneBundles() {
	recs, broken, err := c.records()
	if err != nil || len(broken) > 0 {
		return
	}
	used := map[string]bool{}
	for _, r := range recs {
		used[r.Digest] = true
	}
	entries, err := os.ReadDir(filepath.Join(c.root, "bundles"))
	if err != nil {
		return
	}
	for _, e := range entries {
		name := e.Name()
		digest := name[:len(name)-len(filepath.Ext(name))]
		if filepath.Ext(name) == ".bundle" && !used[digest] {
			os.Remove(filepath.Join(c.root, "bundles", name))
		}
	}
}

func (c *Cache) loadState() (state, error) {
	b, err := readRegular(filepath.Join(c.root, "state.json"), 1<<20)
	if errors.Is(err, fs.ErrNotExist) {
		return state{}, nil
	}
	if err != nil {
		return state{}, err
	}
	var s state
	if err := json.Unmarshal(b, &s); err != nil || s.Generation < 0 {
		return state{}, errors.New("agent cache: state.json is invalid")
	}
	return s, nil
}

func (c *Cache) saveState(s state) error {
	b, _ := json.Marshal(s)
	return writeFile(filepath.Join(c.root, "state.json"), b)
}
