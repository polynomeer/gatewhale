package bundle

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// Keys are stored as PEM files: the signing key as PKCS #8 ("PRIVATE KEY")
// readable only by its owner, and verification keys as PKIX ("PUBLIC
// KEY") named <key_id>.pub. Development and test keys are generated at run
// time and never committed (ADR017); production key custody is a later
// decision.

// GenerateKeyFiles writes a new key pair: dir/<keyID>.key (mode 0600) and
// dir/<keyID>.pub.
func GenerateKeyFiles(dir, keyID string) error {
	if !keyIDPattern.MatchString(keyID) {
		return errors.New("bundle: invalid key id")
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	privDER, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return err
	}
	pubDER, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return err
	}
	if err := createNew(filepath.Join(dir, keyID+".key"), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: privDER}), 0o600); err != nil {
		return err
	}
	return createNew(filepath.Join(dir, keyID+".pub"), pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubDER}), 0o644)
}

// createNew writes a file that must not exist yet, so an existing key is
// never replaced and the mode always applies.
func createNew(path string, data []byte, mode os.FileMode) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, mode)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

// LoadSigner reads a signing key file. The key ID is the file name without
// its .key extension. A key file readable by others is refused.
func LoadSigner(path string) (Signer, error) {
	info, err := os.Stat(path)
	if err != nil {
		return Signer{}, err
	}
	if info.Mode().Perm()&0o077 != 0 {
		return Signer{}, errors.New("bundle: signing key file must not be readable by group or others")
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return Signer{}, err
	}
	block, _ := pem.Decode(b)
	if block == nil || block.Type != "PRIVATE KEY" {
		return Signer{}, errors.New("bundle: signing key is not a PEM private key")
	}
	k, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return Signer{}, errors.New("bundle: signing key does not parse")
	}
	priv, ok := k.(ed25519.PrivateKey)
	if !ok {
		return Signer{}, errors.New("bundle: signing key is not Ed25519")
	}
	id := strings.TrimSuffix(filepath.Base(path), ".key")
	if !keyIDPattern.MatchString(id) {
		return Signer{}, errors.New("bundle: invalid key id in file name")
	}
	return Signer{KeyID: id, Key: priv}, nil
}

// LoadTrusted reads every <key_id>.pub file in dir: the verification keys a
// node trusts. An unreadable or non-Ed25519 file fails the load.
func LoadTrusted(dir string) (map[string]ed25519.PublicKey, error) {
	// Anyone who can write to the trust store becomes a signer, so it and
	// its files must be writable by the owner only and be regular files.
	if info, err := os.Lstat(dir); err != nil || !info.IsDir() || info.Mode().Perm()&0o022 != 0 {
		return nil, errors.New("bundle: trust store must be a directory writable only by its owner")
	}
	paths, err := filepath.Glob(filepath.Join(dir, "*.pub"))
	if err != nil {
		return nil, err
	}
	out := map[string]ed25519.PublicKey{}
	for _, p := range paths {
		id := strings.TrimSuffix(filepath.Base(p), ".pub")
		if !keyIDPattern.MatchString(id) {
			return nil, fmt.Errorf("bundle: invalid key id file %s", filepath.Base(p))
		}
		if info, err := os.Lstat(p); err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0o022 != 0 {
			return nil, fmt.Errorf("bundle: %s must be a regular file writable only by its owner", filepath.Base(p))
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return nil, err
		}
		block, _ := pem.Decode(b)
		if block == nil || block.Type != "PUBLIC KEY" {
			return nil, fmt.Errorf("bundle: %s is not a PEM public key", filepath.Base(p))
		}
		k, err := x509.ParsePKIXPublicKey(block.Bytes)
		pub, ok := k.(ed25519.PublicKey)
		if err != nil || !ok {
			return nil, fmt.Errorf("bundle: %s is not an Ed25519 public key", filepath.Base(p))
		}
		out[id] = pub
	}
	if len(out) == 0 {
		return nil, errors.New("bundle: no trusted keys")
	}
	return out, nil
}
