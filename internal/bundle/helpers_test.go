package bundle

import (
	"sort"

	"github.com/polynomeer/gatewhale/internal/policy"
)

func policyCanonical(b []byte) ([]byte, string, error) { return policy.Canonical(b) }

func sortStrings(s []string) { sort.Strings(s) }
