package storage

import (
	"context"
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"regexp"
	"sort"
	"strconv"

	"github.com/jackc/pgx/v5"
)

//go:embed migrations/*.sql
var migrationFS embed.FS

// Migration is one numbered schema change.
type Migration struct {
	Version int
	Name    string
	SQL     string
	SHA256  string
}

var migrationName = regexp.MustCompile(`^(\d{4})_([a-z0-9_]+)\.sql$`)

// Migrations returns the embedded migrations in order. Versions must start
// at 1 and have no gaps, so a missing file cannot be skipped silently.
func Migrations() ([]Migration, error) {
	entries, err := fs.ReadDir(migrationFS, "migrations")
	if err != nil {
		return nil, err
	}
	var out []Migration
	for _, e := range entries {
		m := migrationName.FindStringSubmatch(e.Name())
		if m == nil {
			return nil, fmt.Errorf("storage: unexpected migration file %s", e.Name())
		}
		b, err := fs.ReadFile(migrationFS, "migrations/"+e.Name())
		if err != nil {
			return nil, err
		}
		v, _ := strconv.Atoi(m[1])
		sum := sha256.Sum256(b)
		out = append(out, Migration{Version: v, Name: m[2], SQL: string(b), SHA256: hex.EncodeToString(sum[:])})
	}
	if len(out) == 0 {
		return nil, ErrNoMigrations
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Version < out[j].Version })
	for i, m := range out {
		if m.Version != i+1 {
			return nil, fmt.Errorf("storage: migration versions must be 1..%d without gaps; found %d at position %d", len(out), m.Version, i+1)
		}
	}
	return out, nil
}

// beginner is a *pgx.Conn or a pool.
type beginner interface {
	Begin(ctx context.Context) (pgx.Tx, error)
}

// migrationLock is the advisory lock key that serializes migration runs.
const migrationLock = 0x6761746577686c31 // "gatewhl1"

// Migrate applies every embedded migration the database has not applied
// yet, in one transaction, and returns the versions it applied (ADR015).
// It refuses to apply anything when an applied migration's content differs
// from the embedded file or the database has a version this binary does
// not know: the schema would no longer be the one the code was tested with.
func Migrate(ctx context.Context, db beginner) ([]int, error) {
	ms, err := Migrations()
	if err != nil {
		return nil, err
	}
	tx, err := db.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback(ctx)
	if _, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock($1)", int64(migrationLock)); err != nil {
		return nil, err
	}
	if _, err := tx.Exec(ctx, `CREATE TABLE IF NOT EXISTS schema_migrations (
  version integer PRIMARY KEY,
  name text NOT NULL,
  sha256 char(64) NOT NULL,
  applied_at timestamptz NOT NULL DEFAULT now())`); err != nil {
		return nil, err
	}
	rows, err := tx.Query(ctx, "SELECT version, sha256 FROM schema_migrations ORDER BY version")
	if err != nil {
		return nil, err
	}
	applied := map[int]string{}
	for rows.Next() {
		var v int
		var sum string
		if err := rows.Scan(&v, &sum); err != nil {
			rows.Close()
			return nil, err
		}
		applied[v] = sum
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	known := map[int]string{}
	for _, m := range ms {
		known[m.Version] = m.SHA256
	}
	for v, sum := range applied {
		want, ok := known[v]
		switch {
		case !ok:
			return nil, fmt.Errorf("storage: database has migration %d, which this binary does not know", v)
		case sum != want:
			return nil, fmt.Errorf("storage: migration %d differs from the one applied", v)
		}
	}
	var done []int
	for _, m := range ms {
		if _, ok := applied[m.Version]; ok {
			continue
		}
		if _, err := tx.Exec(ctx, m.SQL); err != nil {
			return nil, fmt.Errorf("storage: migration %d: %w", m.Version, err)
		}
		if _, err := tx.Exec(ctx, "INSERT INTO schema_migrations (version, name, sha256) VALUES ($1, $2, $3)", m.Version, m.Name, m.SHA256); err != nil {
			return nil, err
		}
		done = append(done, m.Version)
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, err
	}
	return done, nil
}

// ErrNoMigrations is returned when the binary carries no migrations.
var ErrNoMigrations = errors.New("storage: no migrations embedded")
