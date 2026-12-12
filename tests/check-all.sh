#!/usr/bin/env bash
#
# All checks that run before a delivery, in one pass.
#
# Requires Go and Node with the frontend dependencies installed
# (npm ci in web/). Run from anywhere: ./tests/check-all.sh

set -uo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$HERE/.." && pwd)"
FAILED=0

run() {
  printf '\n\033[1m%s\033[0m\n' "$1"
  shift
  if "$@"; then
    return
  fi
  FAILED=$((FAILED + 1))
}

gofmt_clean() {
  local unformatted
  unformatted="$(cd "$ROOT" && gofmt -l -s cmd internal locales 2>/dev/null)"
  if [ -n "$unformatted" ]; then
    printf 'not formatted:\n%s\n' "$unformatted"
    return 1
  fi
}

run "gofmt"              gofmt_clean
run "go vet"             bash -c "cd '$ROOT' && go vet ./..."
run "go test"            bash -c "cd '$ROOT' && go test ./..."
run "svelte-check"       bash -c "cd '$ROOT/web' && npx svelte-check --tsconfig ./tsconfig.json --threshold error"
run "vitest"             bash -c "cd '$ROOT/web' && npx vitest run"
run "Dockerfile"         python3 "$HERE/dockerfile-static.py"
run "Source hygiene"     python3 "$HERE/source-hygiene.py"
run "Product invariants" python3 "$HERE/product-invariants.py"

printf '\n'
if [ "$FAILED" -gt 0 ]; then
  printf '\033[31m%d checks failed.\033[0m\n' "$FAILED"
  exit 1
fi
printf '\033[32mAll checks passed.\033[0m\n'
