# Shuddhi Browser Companion Extension (MV3 DNR + WebAssembly + Native Messaging)

Hybrid 3-tier browser companion for Chrome, Edge, Brave, and Firefox:

1. **0 ms Network Pre-Flight (`declarativeNetRequest`):** `rules_dnr.json` strips known trackers and social-graph tokens (`utm_*`, `fbclid`, `gclid`, `si=`, `igsh=`, `share_id=`, `lipi=`, etc.) inside the browser engine before navigation packets leave your machine, while excluding signed cloud object-store hosts (`s3`, `cloudfront`, `storage.googleapis.com`, `blob.core.windows.net`, `imgix`, `cloudinary`).
2. **In-Browser `shuddhi-core` WebAssembly (`crates/shuddhi-wasm`):** Runs the exact zero-unsafe Rust purification, guardrail, redirect-unwrapping, and Unicode-watermark engine directly inside the extension service worker with zero native IPC round-trip latency.
3. **Desktop Daemon Sync (`dev.shuddhi.native`):** Shares local `UserUndoOverride` exceptions and unified stats with `shuddhi native-host`.

## Building WASM & Updating DNR Rules

```bash
./packaging/browser-extension/build_wasm.sh
# Or export custom ClearURLs / Brave / AdGuard / .shuddhi packs:
shuddhi pack export-dnr --input clearurls.json --out packaging/browser-extension/rules_dnr.json
```

## Native Host Registration

1. Update `"path"` in `dev.shuddhi.native.json` to your installed `shuddhi` binary.
2. Install the manifest:
   - **Linux Chromium/Chrome:** `~/.config/google-chrome/NativeMessagingHosts/dev.shuddhi.native.json`
   - **Linux Firefox:** `~/.mozilla/native-messaging-hosts/dev.shuddhi.native.json`
   - **macOS Chrome:** `~/Library/Application Support/Google/Chrome/NativeMessagingHosts/dev.shuddhi.native.json`
   - **macOS Firefox:** `~/Library/Application Support/Mozilla/NativeMessagingHosts/dev.shuddhi.native.json`
   - **Windows Registry:** `HKCU\Software\Google\Chrome\NativeMessagingHosts\dev.shuddhi.native` default value = full path to `dev.shuddhi.native.json`.
