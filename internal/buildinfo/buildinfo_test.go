package buildinfo

import (
	"os"
	"strings"
	"testing"
)

// The identifiers must match the version lock and the module actually
// linked, or nodes would accept bundles validated against another engine.
func TestMatchesVersionLock(t *testing.T) {
	lock, err := os.ReadFile("../../deploy/versions.lock.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(lock), "\ncoraza_module_version: "+EngineVersion+"\n") {
		t.Errorf("EngineVersion %s is not the locked Coraza module", EngineVersion)
	}
	if !strings.Contains(string(lock), "\ncrs_commit: "+CRSCommit+"\n") {
		t.Errorf("CRSCommit %s is not the locked CRS commit", CRSCommit)
	}
	src, err := os.ReadFile("../../third_party/coreruleset/embed.go")
	if err != nil || !strings.Contains(string(src), CRSCommit) {
		t.Errorf("embedded CRS does not name commit %s", CRSCommit)
	}
}

func TestMatchesGoModule(t *testing.T) {
	mod, err := os.ReadFile("../../go.mod")
	if err != nil {
		t.Fatal(err)
	}
	path, version, _ := strings.Cut(EngineVersion, "@")
	if !strings.Contains(string(mod), "\t"+path+" "+version+"\n") {
		t.Fatalf("go.mod does not require %s %s", path, version)
	}
}

func TestVersionString(t *testing.T) {
	got := String("gatewhale-engine")
	if !strings.HasPrefix(got, "gatewhale-engine "+Version+" (") || !strings.Contains(got, EngineVersion) || !strings.Contains(got, CRSCommit[:12]) {
		t.Fatalf("String = %q", got)
	}
}
