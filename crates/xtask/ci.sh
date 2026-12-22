#!/usr/bin/env bash
# CI gate for the Rust workspace and generated parity registry.
#
# 1. offline drift: generated modules match crates/hourglass/parity/endpoints.json
#    + contracts.json, the catalog keeps its measured shape, and every endpoint
#    has a command;
# 2. the parity command's exit code must agree with its own conformant count.
#
# The gate is about the contract, not about counting names: an endpoint that is
# mapped but whose command does not produce the exact request its TS module
# produces stays red. "verified" is reported separately and only counts a
# replayed site fixture.
set -euo pipefail

root="$(cd "$(dirname "$0")/../.." && pwd)"
cd "$root"

cargo xtask parity check

report="${PARITY_REPORT:-parity.json}"

set +e
cargo run -q --locked -p hourglass --bin hourglass -- parity --json >"$report"
status=$?
set -e

total="$(jq -r .total "$report")"
mapped="$(jq -r .mapped "$report")"
conformant="$(jq -r .conformant "$report")"
verified="$(jq -r .verified "$report")"
failures="$(jq -r '.conformance | length' "$report")"

[ "$total" -eq 343 ]
[ "$mapped" -eq 343 ]
[ "$(jq -r '.missing | length' "$report")" -eq 0 ]
[ "$((verified + $(jq -r '.unverified | length' "$report")))" -eq "$total" ]
[ "$((conformant + failures))" -eq "$total" ]

if [ "$conformant" -eq "$total" ]; then
  expected=0
else
  expected=1
fi
if [ "$status" -ne "$expected" ]; then
  echo "parity exit $status, expected $expected" >&2
  exit 1
fi

echo "parity ok: mapped=$mapped/$total conformant=$conformant/$total verified=$verified/$total exit=$status"
