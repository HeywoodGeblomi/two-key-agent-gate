#!/usr/bin/env bash
# Reproduce every split-evidence fixture run and compare it with the stored outputs.
# Paths are repo-relative: run from anywhere inside a clone of two-key-agent-gate.
# Gate binary: built from this repo (cargo build --release -> <repo>/target/release/two-key-gate).
# ai-sedition inputs: the vendored copies in ../sims/ (packets.json, answer_key.json).
# Fresh outputs go to repro/out/ (git-ignored). Exit code is non-zero if anything differs.
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
FIX="$(dirname "$HERE")"
REPO="$(cd "$FIX/../../.." && pwd)"
OUT="$HERE/out"; rm -rf "$OUT"; mkdir -p "$OUT"
(cd "$REPO" && cargo build --release --locked --quiet)
export GATE_BIN="$REPO/target/release/two-key-gate"
python3 "$HERE/check_inputs.py"
(cd "$OUT" && OUT="$OUT" python3 "$FIX/E01-MS/harness.py" > E01-MS.stdout.txt)
mv "$OUT/gate.log" "$OUT/gate_E01.log"; mv "$OUT/policy.json" "$OUT/policy_E01.json"
(OUT="$OUT" python3 "$FIX/E03-MS/harness_e03.py" > "$OUT/E03-MS.stdout.txt")
(OUT="$OUT" LOT_ONLY=1 python3 "$FIX/E03-MS/harness_e03.py" > "$OUT/E03-MS-lotonly.stdout.txt")
(OUT="$OUT" python3 "$FIX/E03-MS/harness_e03_unattributed.py" > "$OUT/E03-MS-unattributed.stdout.txt")
python3 "$FIX/sims/link_record_sim.py" > "$OUT/link_record_out.txt"
python3 "$FIX/sims/quote_check_sim.py"  > "$OUT/quote_check_out.txt"
for L in gate_E01.log gate_e03.log gate_e03_lotonly.log gate_e03_unattributed.log; do "$GATE_BIN" verify-log --log "$OUT/$L"; done
python3 "$HERE/compare.py" "$OUT"
