#!/usr/bin/env bash
set -euo pipefail

root="$(cd "$(dirname "$0")/../.." && pwd)"
cd "$root"

max_cyclomatic="${MAX_CYCLOMATIC:-15}"
max_cognitive="${MAX_COGNITIVE:-20}"
max_lines="${MAX_FUNCTION_LINES:-80}"

if ! command -v rust-code-analysis-cli >/dev/null 2>&1; then
  echo "rust-code-analysis-cli is required; install with: cargo install rust-code-analysis-cli --locked" >&2
  exit 1
fi

report="$(mktemp)"
trap 'rm -f "$report"' EXIT

rust-code-analysis-cli -m -p crates -I '*.rs' -O json >"$report"

violations="$(jq -s -r \
  --argjson max_ccn "$max_cyclomatic" \
  --argjson max_cog "$max_cognitive" \
  --argjson max_lines "$max_lines" '
  [ .[] as $file
    | ($file.name as $path
      | ($file.spaces // [])
      | .. | objects
      | select(.kind? == "function")
      | {
          file: $path,
          name: (.name // "<anonymous>"),
          line: (.start_line // 0),
          ccn: (.metrics.cyclomatic.sum // 0),
          cognitive: (.metrics.cognitive.sum // 0),
          length: ((.end_line // 0) - (.start_line // 0) + 1)
        }
      | select(.ccn > $max_ccn or .cognitive > $max_cog or .length > $max_lines))
  ] | sort_by(-.ccn, -.length)[] |
  "\(.file):\(.line) \(.name): cyclomatic=\(.ccn) cognitive=\(.cognitive) lines=\(.length)"' "$report")"

if [ -n "$violations" ]; then
  printf '%s\n' "$violations" >&2
  echo "complexity gate failed: cyclomatic <= $max_cyclomatic, cognitive <= $max_cognitive, lines <= $max_lines" >&2
  exit 1
fi

echo "complexity ok: cyclomatic <= $max_cyclomatic, cognitive <= $max_cognitive, lines <= $max_lines"
