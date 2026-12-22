#!/usr/bin/env bash
set -euo pipefail

root="$(cd "$(dirname "$0")/../.." && pwd)"
cd "$root"

export CARGO_INCREMENTAL=0

if ! command -v cargo-llvm-cov >/dev/null 2>&1; then
  echo "cargo-llvm-cov is required; install with: cargo install cargo-llvm-cov --locked" >&2
  exit 1
fi

report="$(mktemp)"
trap 'rm -f "$report"' EXIT

runner=()
if command -v cargo-nextest >/dev/null 2>&1; then
  runner=(nextest)
fi

cargo llvm-cov "${runner[@]}" \
  --workspace \
  --all-targets \
  --locked \
  --ignore-filename-regex '(/\.cargo/|/kache/|/registry/|/target/|/rustc/|/\.rustup/|/tests/|/examples/|/benches/|/tests\.rs$|[0-9a-zA-Z_-]+[_-]tests\.rs$)' \
  --lcov \
  --output-path "$report" >/dev/null

# Check the per-line and per-function records emitted by LLVM. LLVM 23's
# summary occasionally counts duplicated inlined regions as uncovered lines
# even when every emitted executable line record is covered.
awk -F: '
  /^DA:/ {
    split($2, fields, ",")
    total_lines++
    if (fields[2] + 0 == 0) {
      missed_lines++
      print "uncovered line record: line " fields[1] > "/dev/stderr"
    }
  }
  /^FNF:/ { total_functions += $2 + 0 }
  /^FNH:/ { covered_functions += $2 + 0 }
  END {
    if (total_lines == 0 || total_functions == 0) {
      print "coverage report contains no executable records" > "/dev/stderr"
      exit 1
    }
    line_pct = 100 * (total_lines - missed_lines) / total_lines
    function_pct = 100 * covered_functions / total_functions
    printf "coverage: %d/%d lines (%.2f%%), %d/%d functions (%.2f%%)\n",
      total_lines - missed_lines, total_lines, line_pct,
      covered_functions, total_functions, function_pct
    if (missed_lines > 0 || covered_functions != total_functions) {
      exit 1
    }
  }
' "$report"
