package storage

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// specs/schema.sql is the published schema: every migration, in order.
func TestSchemaSpecMatchesMigrations(t *testing.T) {
	ms, err := Migrations()
	if err != nil {
		t.Fatal(err)
	}
	spec, err := os.ReadFile(filepath.Join("..", "..", "specs", "schema.sql"))
	if err != nil {
		t.Fatal(err)
	}
	parts := make([]string, len(ms))
	for i, m := range ms {
		parts[i] = m.SQL
	}
	if string(spec) != strings.Join(parts, "\n") {
		t.Fatal("specs/schema.sql differs from the migrations joined in order; regenerate it")
	}
}

func TestMigrationsAreNumbered(t *testing.T) {
	ms, err := Migrations()
	if err != nil {
		t.Fatal(err)
	}
	for i, m := range ms {
		if m.Version != i+1 || len(m.SHA256) != 64 || m.SQL == "" {
			t.Fatalf("migration %d = %+v", i, m)
		}
	}
}
