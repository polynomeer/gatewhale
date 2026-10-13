// Package coreruleset embeds the pinned OWASP Core Rule Set (CRS).
//
// The files under rules/ and crs-setup.conf.example are an unmodified copy of
// CRS v4.25.2, commit b9818c3718bc75b99403aed6c4b23773004c5412 (signed tag
// verified on 2026-10-13). GateWhale never edits them; exclusions are
// generated separately (docs/05 section 4). TreeSHA256 of FS must equal
// crs_tree_sha256 in deploy/versions.lock.yaml.
package coreruleset

import (
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"fmt"
	"io/fs"
	"sort"
	"strings"
)

// FS holds the embedded rule set: rules/*.conf, rules/*.data, and
// crs-setup.conf.example, plus the license.
//
//go:embed LICENSE crs-setup.conf.example rules
var FS embed.FS

// TreeSHA256 returns a deterministic digest of every regular file in fsys:
// the SHA-256 of the lines "<sha256 of content>  <path>\n" sorted by path,
// the same format `shasum -a 256` prints, so the value can be reproduced
// outside Go.
func TreeSHA256(fsys fs.FS) (string, error) {
	var lines []string
	err := fs.WalkDir(fsys, ".", func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			return nil
		}
		if !d.Type().IsRegular() {
			return fmt.Errorf("coreruleset: %s is not a regular file", path)
		}
		b, err := fs.ReadFile(fsys, path)
		if err != nil {
			return err
		}
		sum := sha256.Sum256(b)
		lines = append(lines, hex.EncodeToString(sum[:])+"  "+path+"\n")
		return nil
	})
	if err != nil {
		return "", err
	}
	sort.Slice(lines, func(i, j int) bool {
		return lines[i][66:] < lines[j][66:]
	})
	sum := sha256.Sum256([]byte(strings.Join(lines, "")))
	return hex.EncodeToString(sum[:]), nil
}
