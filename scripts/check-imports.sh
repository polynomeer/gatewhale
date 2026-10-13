#!/bin/sh
# Enforces the data-path dependency boundary (AGENTS.md, docs/13 section 1):
# inspection packages must not depend on the control plane, storage, or any
# SQL driver, so the request path cannot call them synchronously.
set -eu

module=$(go list -m)
forbidden="^(${module}/internal/control|${module}/internal/storage|database/sql|github.com/jackc/pgx|github.com/lib/pq)(/|$)"
status=0

for pkg in $(go list "${module}/internal/inspection/..." "${module}/cmd/gatewhale-engine/..." 2>/dev/null || true); do
  bad=$(go list -deps "$pkg" | grep -E "$forbidden" || true)
  if [ -n "$bad" ]; then
    printf 'check-imports: %s depends on forbidden packages:\n%s\n' "$pkg" "$bad" >&2
    status=1
  fi
done

[ "$status" -eq 0 ] && echo "check-imports: ok"
exit "$status"
