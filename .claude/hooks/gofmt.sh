#!/bin/sh
# PostToolUse hook: format Go files after Claude edits them.
set -eu
file=$(jq -r '.tool_input.file_path // empty')
case "$file" in
  *.go) [ -f "$file" ] && command -v gofmt >/dev/null 2>&1 && gofmt -w "$file" ;;
esac
exit 0
