param()
$ErrorActionPreference = "Stop"

$RootDir = Resolve-Path (Join-Path $PSScriptRoot "..\..")
$ExtDir = Join-Path $RootDir "packaging\browser-extension"

cargo build --manifest-path (Join-Path $RootDir "Cargo.toml") -p shuddhi-wasm --target wasm32-unknown-unknown --release
$wasmOut = Join-Path $RootDir "target\wasm32-unknown-unknown\release\shuddhi_wasm.wasm"
if (Get-Command wasm-bindgen -ErrorAction SilentlyContinue) {
    & wasm-bindgen --target web --no-typescript --out-dir (Join-Path $ExtDir "wasm") $wasmOut
}

cargo run --manifest-path (Join-Path $RootDir "Cargo.toml") -- pack export-dnr --out (Join-Path $ExtDir "rules_dnr.json")
Write-Host "Built browser extension WASM + DNR ruleset under $ExtDir"
