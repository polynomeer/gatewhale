package storage

import (
	"os"
	"path/filepath"
	"testing"
)

// specs/schema.sql is the published copy of the initial migration.
func TestSchemaSpecMatchesMigrations(t *testing.T) {
	ms, err := Migrations()
	if err != nil {
		t.Fatal(err)
	}
	spec, err := os.ReadFile(filepath.Join("..", "..", "specs", "schema.sql"))
	if err != nil {
		t.Fatal(err)
	}
	if string(spec) != ms[0].SQL {
		t.Fatal("specs/schema.sql differs from migrations/0001_initial.sql; copy the migration")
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
