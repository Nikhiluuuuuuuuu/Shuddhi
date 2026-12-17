# Shuddhi Browser Companion Extension (MV3 DNR + WebAssembly + Native Messaging)

Automatic 3-tier browser companion for Chrome, Edge, Brave, Firefox, and Safari with adaptive OS-native popup styling (**Windows 11 Fluent 2**, **macOS / Safari Liquid Glass**, **Linux GNOME Libadwaita**, and **Android Material 3 Expressive** in Light & Dark modes):

1. **0 ms Network Pre-Flight (`declarativeNetRequest`):** `rules_dnr.json` strips known trackers and social-graph tokens (`utm_*`, `fbclid`, `gclid`, `si=`, `igsh=`, `share_id=`, `lipi=`, etc.) inside the browser engine before navigation packets leave your machine, while excluding signed cloud object-store hosts (`s3`, `cloudfront`, `storage.googleapis.com`, `blob.core.windows.net`, `imgix`, `cloudinary`).
2. **Automatic Click, Address Bar & Copy Shield (`content_script.js`):** Purifies `<a href>` at capture time, strips `<a ping>` beacons and `navigator.sendBeacon` trackers, keeps the active `window.location` address bar clean via `history.replaceState` without breaking OAuth/signed URLs, and cleans copied URLs automatically during webpage `copy` events.
3. **In-Browser `shuddhi-core` WebAssembly & Native Host (`crates/shuddhi-wasm`, `dev.shuddhi.native`):** Runs the exact zero-unsafe Rust engine inside the service worker, syncs overrides with `shuddhi native-host`, and checks/applies live ruleset and desktop self-updates directly from the popup's bottom update bar.

## Building WASM & Updating DNR Rules

```bash
./packaging/browser-extension/build_wasm.sh
# Or export custom ClearURLs / Brave / AdGuard / .shuddhi packs:
shuddhi pack export-dnr --out packaging/browser-extension/rules_dnr.json
```

## Native Host Registration

1. Update `"path"` in `dev.shuddhi.native.json` to your installed `shuddhi` binary.
2. Install the manifest:
   - **Linux Chromium/Chrome:** `~/.config/google-chrome/NativeMessagingHosts/dev.shuddhi.native.json`
   - **Linux Firefox:** `~/.mozilla/native-messaging-hosts/dev.shuddhi.native.json`
   - **macOS Chrome:** `~/Library/Application Support/Google/Chrome/NativeMessagingHosts/dev.shuddhi.native.json`
   - **macOS Firefox:** `~/Library/Application Support/Mozilla/NativeMessagingHosts/dev.shuddhi.native.json`
   - **Windows Registry:** `HKCU\Software\Google\Chrome\NativeMessagingHosts\dev.shuddhi.native` default value = full path to `dev.shuddhi.native.json`.
