#!/usr/bin/env bash
# Build the box for the operator's rules, .build/box/rules.wasm.
set -euo pipefail
cd "$(dirname "$0")"
OUT="$PWD/../.build"
export RUSTFLAGS='--cfg getrandom_backend="custom" -C link-arg=-zstack-size=4194304'
cargo build --release --locked --target wasm32-unknown-unknown --target-dir "$OUT/rules"
mkdir -p "$OUT/box"
cp "$OUT/rules/wasm32-unknown-unknown/release/phox_rules.wasm" "$OUT/box/rules.wasm"
ls -la "$OUT/box/rules.wasm"
