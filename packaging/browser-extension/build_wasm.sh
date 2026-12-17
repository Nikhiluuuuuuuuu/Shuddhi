#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/../.." && pwd)"
EXT_DIR="$ROOT_DIR/packaging/browser-extension"

cargo build --manifest-path "$ROOT_DIR/Cargo.toml" -p shuddhi-wasm --target wasm32-unknown-unknown --release
if command -v wasm-bindgen >/dev/null 2>&1; then
  wasm-bindgen \
    --target web \
    --no-typescript \
    --out-dir "$EXT_DIR/wasm" \
    "$ROOT_DIR/target/wasm32-unknown-unknown/release/shuddhi_wasm.wasm"
fi

cargo run --manifest-path "$ROOT_DIR/Cargo.toml" -- pack export-dnr --out "$EXT_DIR/rules_dnr.json"
echo "Built browser extension WASM + DNR ruleset under $EXT_DIR"
