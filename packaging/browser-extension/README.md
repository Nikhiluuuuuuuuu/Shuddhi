# Shuddhi Browser Companion Extension (MV3 + Firefox)

Minimal, privacy-first browser companion that sends link-cleaning requests to the local
`shuddhi native-host` process over WebExtensions Native Messaging (`dev.shuddhi.native`)
without bundling separate tracker lists inside the browser extension.

## Native Host Registration

1. Update `"path"` in `dev.shuddhi.native.json` to your installed `shuddhi` binary.
   Note: Native Messaging does not forward custom `args` on Chromium/Firefox on all OSes; if your platform rejects `"args"`, point `"path"` to a two-line wrapper invoking `shuddhi native-host`.
2. Install the manifest:
   - **Linux Chromium/Chrome:** `~/.config/google-chrome/NativeMessagingHosts/dev.shuddhi.native.json`
   - **Linux Firefox:** `~/.mozilla/native-messaging-hosts/dev.shuddhi.native.json`
   - **macOS Chrome:** `~/Library/Application Support/Google/Chrome/NativeMessagingHosts/dev.shuddhi.native.json`
   - **macOS Firefox:** `~/Library/Application Support/Mozilla/NativeMessagingHosts/dev.shuddhi.native.json`
   - **Windows Registry:** `HKCU\Software\Google\Chrome\NativeMessagingHosts\dev.shuddhi.native` default value = full path to `dev.shuddhi.native.json`.
