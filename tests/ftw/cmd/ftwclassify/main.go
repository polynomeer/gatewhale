// Command ftwclassify reads go-ftw --debug output for failed CRS tests and
// says, for each, how the request ended (S5-04a): delivered to the origin,
// blocked by GateWhale (its request ID header on an error response),
// refused by the proxy before inspection, or no response. A test that
// expected a rule but whose request reached the origin is a detection gap;
// one stopped some other way is a difference in how it was stopped.
package main

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"regexp"
	"sort"
	"strings"
)

var (
	ansi     = regexp.MustCompile(`\x1b\[[0-9;]*m`)
	running  = regexp.MustCompile(`running ([0-9]+-[0-9]+):`)
	received = regexp.MustCompile(`received data - "HTTP/1\.[01] ([0-9]{3})`)
)

type test struct {
	ID      string `json:"id"`
	Kind    string `json:"kind"`
	Outcome string `json:"outcome"`
	Status  string `json:"status"`
}

func main() {
	if len(os.Args) != 3 {
		fmt.Fprintln(os.Stderr, "usage: ftwclassify <go-ftw debug log> <expected delivered list>")
		os.Exit(2)
	}
	expected := map[string]bool{}
	if b, err := os.ReadFile(os.Args[2]); err == nil {
		for _, l := range strings.Split(string(b), "\n") {
			if l = strings.TrimSpace(l); l != "" && !strings.HasPrefix(l, "#") {
				expected[l] = true
			}
		}
	} else {
		fmt.Fprintln(os.Stderr, "ftwclassify:", err)
		os.Exit(1)
	}
	f, err := os.Open(os.Args[1])
	if err != nil {
		fmt.Fprintln(os.Stderr, "ftwclassify:", err)
		os.Exit(1)
	}
	defer f.Close()
	var tests []*test
	var cur *test
	lastWasMarker := false
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1<<20), 16<<20)
	for sc.Scan() {
		line := ansi.ReplaceAllString(sc.Text(), "")
		if m := running.FindStringSubmatch(line); m != nil {
			cur = &test{ID: m[1], Kind: "other", Outcome: "no_response"}
			tests = append(tests, cur)
		}
		if cur == nil {
			continue
		}
		switch {
		case strings.Contains(line, "sending data:"):
			lastWasMarker = false
		case strings.HasPrefix(strings.ToLower(line), "x-crs-test:"):
			lastWasMarker = true
		case received.MatchString(line):
			if lastWasMarker {
				continue
			}
			cur.Status = received.FindStringSubmatch(line)[1]
			switch {
			case strings.Contains(line, "x-gatewhale-request-id"):
				cur.Outcome = "blocked_by_gatewhale"
			case strings.Contains(line, "x-envoy-upstream-service-time") || strings.Contains(line, "body_sha256"):
				cur.Outcome = "delivered"
			default:
				cur.Outcome = "refused_by_proxy"
			}
		case strings.Contains(line, "Failed to find the following IDs"):
			cur.Kind = "expected_rule_missing"
		case strings.Contains(line, "should not be") || strings.Contains(line, "found the following IDs"):
			cur.Kind = "unexpected_rule"
		case strings.Contains(line, "Failed to match response status"):
			if cur.Kind == "other" {
				cur.Kind = "status_differs"
			}
		case strings.Contains(line, "match_regex"):
			if cur.Kind == "other" {
				cur.Kind = "log_text_differs"
			}
		}
	}
	counts := map[string]int{}
	var gaps []string
	for _, t := range tests {
		counts[t.Kind+"/"+t.Outcome]++
		if t.Kind == "expected_rule_missing" && t.Outcome == "delivered" {
			gaps = append(gaps, t.ID)
		}
	}
	sort.Strings(gaps)
	// A failed test whose request reached the origin and is not in the
	// reviewed list is a new difference: the run fails until it is
	// understood (S5-04a).
	var unexpected []string
	for _, t := range tests {
		if t.Outcome == "delivered" && !expected[t.ID] {
			unexpected = append(unexpected, t.ID)
		}
	}
	sort.Strings(unexpected)
	out, _ := json.MarshalIndent(map[string]any{"tests": len(tests), "by_kind_and_outcome": counts, "delivered_without_expected_rule": gaps,
		"new_deliveries": unexpected, "detail": tests}, "", "  ")
	fmt.Println(string(out))
	if len(unexpected) > 0 {
		fmt.Fprintf(os.Stderr, "ftwclassify: failed tests delivered to the origin that are not in %s: %v\n", os.Args[2], unexpected)
		os.Exit(3)
	}
}
