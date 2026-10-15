// Command ftwsummary turns go-ftw's JSON result into the evidence file of
// the CRS regression run (S5-04a): counts, and the failed tests grouped by
// rule, so a report can say which rules differ and why.
package main

import (
	"encoding/json"
	"fmt"
	"os"
	"sort"
	"strings"
)

type result struct {
	Run        int      `json:"run"`
	Success    []string `json:"success"`
	Failed     []string `json:"failed"`
	Skipped    []string `json:"skipped"`
	Ignored    []string `json:"ignored"`
	ForcedPass []string `json:"forced-pass"`
	ForcedFail []string `json:"forced-fail"`
}

type summary struct {
	Run           int                 `json:"run"`
	Passed        int                 `json:"passed"`
	Failed        int                 `json:"failed"`
	Skipped       int                 `json:"skipped"`
	Ignored       int                 `json:"ignored"`
	ForcedPass    int                 `json:"forced_pass"`
	FailedByRule  map[string][]string `json:"failed_by_rule"`
	FailedRuleIDs []string            `json:"failed_rule_ids"`
}

func main() {
	if len(os.Args) != 3 {
		fmt.Fprintln(os.Stderr, "usage: ftwsummary <go-ftw json result> <file for the failed tests' include regex>")
		os.Exit(2)
	}
	b, err := os.ReadFile(os.Args[1])
	if err != nil {
		fmt.Fprintln(os.Stderr, "ftwsummary:", err)
		os.Exit(1)
	}
	// go-ftw may print log lines before the JSON object.
	i := strings.Index(string(b), "{")
	var r result
	if i < 0 || json.Unmarshal(b[i:], &r) != nil {
		fmt.Fprintln(os.Stderr, "ftwsummary: no JSON result")
		os.Exit(1)
	}
	s := summary{Run: r.Run, Passed: len(r.Success), Failed: len(r.Failed), Skipped: len(r.Skipped), Ignored: len(r.Ignored),
		ForcedPass: len(r.ForcedPass), FailedByRule: map[string][]string{}}
	for _, t := range r.Failed {
		rule, _, _ := strings.Cut(t, "-")
		s.FailedByRule[rule] = append(s.FailedByRule[rule], t)
	}
	for rule := range s.FailedByRule {
		sort.Strings(s.FailedByRule[rule])
		s.FailedRuleIDs = append(s.FailedRuleIDs, rule)
	}
	sort.Strings(s.FailedRuleIDs)
	// The failed tests are rerun with --debug to see how each request ended
	// (ftwclassify).
	include := "^(" + strings.Join(r.Failed, "|") + ")$"
	if len(r.Failed) == 0 {
		include = "^$"
	}
	if err := os.WriteFile(os.Args[2], []byte(include), 0o644); err != nil {
		fmt.Fprintln(os.Stderr, "ftwsummary:", err)
		os.Exit(1)
	}
	out, _ := json.MarshalIndent(s, "", "  ")
	fmt.Println(string(out))
}
