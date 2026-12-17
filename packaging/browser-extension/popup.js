const elCleaned = document.getElementById("stat-cleaned");
const elTrackers = document.getElementById("stat-trackers");
const elBeacons = document.getElementById("stat-beacons");
const elOverrides = document.getElementById("stat-overrides");
const elNative = document.getElementById("native-status");
const elEngine = document.getElementById("engine-status");
const elVersion = document.getElementById("ext-version");
const updateBtn = document.getElementById("check-updates-btn");

function detectBrowserName() {
  const ua = navigator.userAgent || "";
  if (ua.includes("Edg/")) return "edge";
  if (ua.includes("Firefox/")) return "firefox";
  if (ua.includes("Safari/") && !ua.includes("Chrome/")) return "safari";
  return "chrome";
}

function mapPlatformOs(rawOs) {
  if (rawOs === "mac") return "mac";
  if (rawOs === "linux" || rawOs === "openbsd" || rawOs === "cros") return "linux";
  if (rawOs === "android") return "android";
  if (rawOs === "win") return "win";
  const ua = (navigator.userAgent || "").toLowerCase();
  if (ua.includes("android")) return "android";
  if (ua.includes("mac os") || ua.includes("iphone") || ua.includes("ipad")) return "mac";
  if (ua.includes("linux")) return "linux";
  return "win";
}

function applyOsThemeAttributes() {
  document.documentElement.dataset.browser = detectBrowserName();
  if (chrome.runtime?.getPlatformInfo) {
    chrome.runtime.getPlatformInfo((info) => {
      document.documentElement.dataset.os = mapPlatformOs(info?.os);
    });
  } else {
    document.documentElement.dataset.os = mapPlatformOs("");
  }
}

function loadState() {
  const manifest = chrome.runtime.getManifest?.();
  if (manifest?.version && elVersion) {
    elVersion.textContent = `v${manifest.version}`;
  }

  chrome.runtime.sendMessage({ type: "shuddhi_get_popup_state" }, (state) => {
    if (!state) return;
    elCleaned.textContent = String(state.stats?.cleaned || 0);
    elTrackers.textContent = String(state.stats?.trackers || 0);
    elBeacons.textContent = String(state.stats?.beacons || 0);
    elOverrides.textContent = String(state.nativeOverrides || state.stats?.rulesApplied || 0);
    elNative.textContent = state.nativeConnected ? "Desktop: Synced" : "Auto-Shield Active";
    if (elEngine) {
      elEngine.textContent = state.wasmReady ? "Automatic · WASM + DNR" : "Automatic · DNR";
    }
    if (state.lastUpdateMessage && updateBtn && !updateBtn.disabled) {
      updateBtn.title = state.lastUpdateMessage;
    }
  });
}

updateBtn?.addEventListener("click", () => {
  updateBtn.disabled = true;
  updateBtn.classList.remove("accented");
  updateBtn.textContent = "Checking...";

  chrome.runtime.sendMessage({ type: "shuddhi_check_and_update" }, (res) => {
    updateBtn.disabled = false;
    if (chrome.runtime.lastError || !res) {
      updateBtn.textContent = "Retry Update";
      return;
    }
    if (res.upgraded) {
      updateBtn.classList.add("accented");
      updateBtn.textContent = `Upgraded v${res.latestVersion || ""}`.trim();
    } else if (res.rulesUpdated) {
      updateBtn.classList.add("accented");
      updateBtn.textContent = `Rules v${res.latestVersion || "Updated"}`;
    } else if (res.updateAvailable) {
      updateBtn.classList.add("accented");
      updateBtn.textContent = `Update v${res.latestVersion}`;
    } else if (res.ok) {
      updateBtn.textContent = "Up to date";
    } else {
      updateBtn.textContent = "Retry Update";
    }
    if (res.message) {
      updateBtn.title = res.message;
    }
    loadState();
  });
});

applyOsThemeAttributes();
loadState();
