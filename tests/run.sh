#!/usr/bin/env bash
# Offline automated test suite for kgb-cores.
# Usage: bash tests/run.sh
set -u

root=$(cd "$(dirname "$0")/.." && pwd)
passed=0
failed=0

ok() { passed=$((passed + 1)); echo "ok - $1"; }
bad() { failed=$((failed + 1)); echo "not ok - $1"; [ -z "${2:-}" ] || echo "    $2"; }

run_step() {
  local label=$1
  shift
  local out
  if out=$("$@" 2>&1); then
    ok "$label"
  else
    bad "$label" "$out"
  fi
}

# --- Shell syntax & Python lint ------------------------------------------------------------------

for sh_file in "$root"/tests/*.sh "$root"/scripts/*.sh; do
  [ -e "$sh_file" ] || continue
  rel="${sh_file#"$root"/}"
  run_step "$rel is valid bash" bash -n "$sh_file"
done

if command -v ruff > /dev/null 2>&1; then
  lint_dirs=()
  [ -d "$root/scripts" ] && lint_dirs+=("$root/scripts")
  [ -d "$root/tests" ] && lint_dirs+=("$root/tests")
  run_step "ruff check passes with zero warnings" ruff check "${lint_dirs[@]}"
else
  bad "ruff is installed and available on PATH" "ruff not found"
fi

# --- Unit, determinism, schema, safety, and hygiene tests ----------------------------------------

for suite in "$root"/tests/test_*.py; do
  [ -e "$suite" ] || continue
  rel="${suite#"$root"/}"
  run_step "python3 -I -B $rel" python3 -I -B "$suite"
done

echo
echo "$passed passed, $failed failed"
[ "$failed" -eq 0 ]
