#!/usr/bin/env bash
# Runs every NOVBIT test from the workspace root.
# The 6 compatibility tests compat_08..compat_13 exchange a fixture file
# through environment variables, so they run in two ordered steps.
set -euo pipefail
cd "$(dirname "$0")/.."

PROFILE="${1:---release}"
FIXDIR="$(mktemp -d -t novbit_compat.XXXXXX)"
FIXTURE="$FIXDIR/fixture.bin"   # must not exist yet: compat_08 uses create_new
trap 'rm -rf "$FIXDIR"' EXIT

PKG=novbit_quantum_privacy_experiment
COMPAT=(--skip compat_08_export_hybrid_fixture --skip compat_09_import_hybrid_signature
        --skip compat_10_import_key_identifier --skip compat_11_import_classical_corruption
        --skip compat_12_import_quantum_corruption --skip compat_13_import_wrong_message)

echo "== 1/3 all workspace tests (compat 08-13 run in steps 2 and 3)"
cargo test --locked --workspace $PROFILE --no-fail-fast -- "${COMPAT[@]}"

echo "== 2/3 compat_08: export the hybrid fixture"
NOVBIT_COMPAT_OUTPUT="$FIXTURE" cargo test --locked -p $PKG $PROFILE --lib \
    compatibility_r1b_r8::compat_08_export_hybrid_fixture -- --exact

echo "== 3/3 compat_09..13: import the fixture"
for t in compat_09_import_hybrid_signature compat_10_import_key_identifier \
         compat_11_import_classical_corruption compat_12_import_quantum_corruption \
         compat_13_import_wrong_message; do
    NOVBIT_COMPAT_INPUT="$FIXTURE" cargo test --locked -p $PKG $PROFILE --lib \
        "compatibility_r1b_r8::$t" -- --exact
done
echo "ALL NOVBIT TESTS PASSED"
