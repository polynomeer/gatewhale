// Command envoyvariant writes the Envoy configuration of performance
// experiment A (docs/11): the dev configuration with the ext_proc filter
// removed, so the proxy forwards without inspection. Experiment only.
package main

import (
	"fmt"
	"os"
	"strings"
)

func main() {
	if len(os.Args) != 3 {
		fmt.Fprintln(os.Stderr, "usage: envoyvariant <rendered envoy.yaml> <output>")
		os.Exit(2)
	}
	b, err := os.ReadFile(os.Args[1])
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	lines := strings.Split(string(b), "\n")
	var out []string
	skip, removed := false, false
	for _, l := range lines {
		switch strings.TrimSpace(l) {
		case "- name: envoy.filters.http.ext_proc":
			skip, removed = true, true
			continue
		case "- name: envoy.filters.http.router":
			skip = false
		}
		if !skip {
			out = append(out, l)
		}
	}
	if !removed {
		fmt.Fprintln(os.Stderr, "envoyvariant: ext_proc filter not found")
		os.Exit(1)
	}
	if err := os.WriteFile(os.Args[2], []byte(strings.Join(out, "\n")), 0o644); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
