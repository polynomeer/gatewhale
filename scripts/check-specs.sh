#!/bin/sh
# Checks that machine-readable contracts and examples are well-formed JSON
# and YAML (ruby is already a host dependency of make test-differential).
# Example policies are validated against the schema and the semantic rules
# by internal/policy TestExamplesValidate (S3-01, ADR013).
set -eu
status=0
for f in specs/*.json examples/*.json; do
  if ! jq empty "$f" 2>/dev/null; then
    printf 'check-specs: invalid JSON: %s\n' "$f" >&2
    status=1
  fi
done
for f in specs/*.yaml examples/*.yaml deploy/monitoring/*.yaml; do
  [ -e "$f" ] || continue
  if ! ruby -ryaml -e 'YAML.load_file(ARGV[0])' "$f" >/dev/null 2>&1; then
    printf 'check-specs: invalid YAML: %s\n' "$f" >&2
    status=1
  fi
done
[ "$status" -eq 0 ] && echo "check-specs: ok"
exit "$status"
