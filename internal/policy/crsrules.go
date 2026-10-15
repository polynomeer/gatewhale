package policy

import (
	"io/fs"
	"path"
	"regexp"
	"strconv"
	"strings"
	"sync"

	"github.com/polynomeer/gatewhale/third_party/coreruleset"
)

// requestDetectionFile matches the CRS request rule files that hold attack
// detection rules. Initialization (901), common exceptions (905, 999),
// blocking evaluation (949), and response rules are not detection rules; an
// exception for them would switch off blocking or bookkeeping rather than
// one detection.
var requestDetectionFile = regexp.MustCompile(`^REQUEST-9(1[13]|2[0-2]|3[0-4]|4[1-4])-[A-Z0-9-]+\.conf$`)

var ruleID = regexp.MustCompile(`\bid:(\d+)`)

// disruptive finds a rule's disruptive action; the first one in a rule's
// text is its own, as chained rules follow the parent's action list.
var disruptive = regexp.MustCompile(`[",\s](block|pass|deny|drop|allow),`)

var (
	detectionRulesOnce sync.Once
	detectionRules     map[int]map[string]bool
)

// detectionRuleIDs returns the IDs of the pinned CRS request rules tagged
// attack-* whose action is block, the only rules an exception may name
// (docs/05 section 4), each with the collections the rule inspects.
// Coraza removes an exception target only from a rule variable of exactly
// that collection, so an exception for a collection the rule does not
// inspect would silently do nothing.
func detectionRuleIDs() map[int]map[string]bool {
	detectionRulesOnce.Do(func() {
		detectionRules = map[int]map[string]bool{}
		files, err := fs.Glob(coreruleset.FS, "rules/*.conf")
		if err != nil {
			panic("policy: CRS rules: " + err.Error())
		}
		for _, f := range files {
			if !requestDetectionFile.MatchString(path.Base(f)) {
				continue
			}
			b, err := fs.ReadFile(coreruleset.FS, f)
			if err != nil {
				panic("policy: CRS rules: " + err.Error())
			}
			// Each rule starts at a line beginning with SecRule or SecAction;
			// chained rules are indented and carry no id of their own.
			// Comment lines are dropped so text in them is never read as
			// part of a rule.
			for _, rule := range strings.Split("\n"+string(b), "\nSec")[1:] {
				rule = stripComments(rule)
				m := ruleID.FindStringSubmatch(rule)
				d := disruptive.FindStringSubmatch(rule)
				// Detection rules are tagged attack-* and block; counters
				// and bookkeeping rules with an attack tag only pass.
				if m == nil || d == nil || d[1] != "block" || !strings.Contains(rule, "tag:'attack-") {
					continue
				}
				if id, err := strconv.Atoi(m[1]); err == nil {
					detectionRules[id] = ruleCollections(rule)
				}
			}
		}
	})
	return detectionRules
}

func stripComments(rule string) string {
	lines := strings.Split(rule, "\n")
	kept := lines[:0]
	for _, l := range lines {
		if !strings.HasPrefix(strings.TrimSpace(l), "#") {
			kept = append(kept, l)
		}
	}
	return strings.Join(kept, "\n")
}

// ruleCollections returns the collections named in a rule's variable list,
// the first field after "SecRule" (the split above removed "Sec"):
// "Rule ARGS|!ARGS:x|REQUEST_HEADERS:User-Agent|&TX:y ...". Negations,
// counts, and keys are dropped; only the collection names remain.
func ruleCollections(rule string) map[string]bool {
	out := map[string]bool{}
	fields := strings.Fields(rule)
	if len(fields) < 2 || fields[0] != "Rule" {
		return out
	}
	for _, v := range strings.Split(fields[1], "|") {
		v = strings.TrimLeft(v, "!&")
		name, _, _ := strings.Cut(v, ":")
		out[name] = true
	}
	return out
}
