#!/bin/sh
# Checks that machine-readable contracts and examples are well-formed JSON.
# Full JSON Schema validation of examples is added with the policy validator
# (work plan S3-01), which selects the validation library via ADR.
set -eu
status=0
for f in specs/*.json examples/*.json; do
  if ! jq empty "$f" 2>/dev/null; then
    printf 'check-specs: invalid JSON: %s\n' "$f" >&2
    status=1
  fi
done
[ "$status" -eq 0 ] && echo "check-specs: ok"
exit "$status"
