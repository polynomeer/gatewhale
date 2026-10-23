package control

import (
	"os"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/goccy/go-yaml"

	"github.com/polynomeer/gatewhale/internal/inspection"
	"github.com/polynomeer/gatewhale/internal/telemetry"
)

// Every gatewhale_ metric an alert rule reads must be one the engine or
// the control plane exports, so a renamed metric cannot silently disable an
// alert (docs/12 section 3).
func TestAlertRulesReadExportedMetrics(t *testing.T) {
	raw, err := os.ReadFile("../../deploy/monitoring/gatewhale-alerts.yaml")
	if err != nil {
		t.Fatal(err)
	}
	var file struct {
		Groups []struct {
			Name  string `yaml:"name"`
			Rules []struct {
				Alert       string            `yaml:"alert"`
				Expr        string            `yaml:"expr"`
				For         string            `yaml:"for"`
				Labels      map[string]string `yaml:"labels"`
				Annotations map[string]string `yaml:"annotations"`
			} `yaml:"rules"`
		} `yaml:"groups"`
	}
	if err := yaml.UnmarshalWithOptions(raw, &file, yaml.Strict()); err != nil {
		t.Fatal(err)
	}

	m := telemetry.NewMetrics("00000000-0000-4000-8000-0000000000d1")
	m.ObserveRequest("s", "r", inspection.Verdict{Decision: inspection.DecisionError, Inspection: inspection.CoverageIncomplete, Reason: inspection.ReasonEngineError}, time.Millisecond)
	m.BeginSwitch()("success")
	m.SetSources(telemetry.Sources{ActiveJobs: func() int { return 0 }, QueueDepth: func() int { return 0 }, QueueCapacity: func() int { return 1 },
		EventsDropped: func() map[string]uint64 { return map[string]uint64{"x": 1} }, Policies: func() []telemetry.PolicyInfo { return nil },
		Memory: fakeMemory{}})
	var b strings.Builder
	m.WriteTo(&b)
	exported := map[string]bool{}
	for _, l := range strings.Split(b.String(), "\n") {
		if name, ok := strings.CutPrefix(l, "# TYPE "); ok {
			family := strings.Fields(name)[0]
			exported[family] = true
			for _, suffix := range []string{"_bucket", "_sum", "_count"} {
				exported[family+suffix] = true
			}
		}
	}
	for _, n := range ControlMetricNames {
		exported[n] = true
	}

	ref := regexp.MustCompile(`gatewhale_[a-z_]+`)
	seen := map[string]bool{}
	for _, g := range file.Groups {
		for _, r := range g.Rules {
			if r.Alert == "" || r.Expr == "" || r.Labels["severity"] == "" || r.Annotations["summary"] == "" || seen[r.Alert] {
				t.Errorf("rule %q is incomplete or repeated", r.Alert)
			}
			seen[r.Alert] = true
			for _, name := range ref.FindAllString(r.Expr, -1) {
				if name == "gatewhale_engine" { // the Envoy cluster name label value
					continue
				}
				if !exported[name] {
					t.Errorf("rule %s reads %s, which nothing exports", r.Alert, name)
				}
			}
		}
	}
	for _, want := range []string{"GatewhaleProxyHasNoHealthyEngine", "GatewhaleNoValidPolicy", "GatewhaleInternalErrorRate",
		"GatewhaleQueueSaturation", "GatewhaleEventLoss", "GatewhaleNodeHeartbeatLate", "GatewhaleActivationSlow",
		"GatewhaleActivationStuck", "GatewhaleControlScrapeDown"} {
		if !seen[want] {
			t.Errorf("docs/12 section 3 alert %s is missing", want)
		}
	}
}

type fakeMemory struct{}

func (fakeMemory) Used() uint64      { return 1 }
func (fakeMemory) Limit() uint64     { return 4 }
func (fakeMemory) Threshold() uint64 { return 3 }
func (fakeMemory) Refused() int64    { return 0 }
