const elCleaned = document.getElementById("stat-cleaned");
const elTrackers = document.getElementById("stat-trackers");
const elBeacons = document.getElementById("stat-beacons");
const elOverrides = document.getElementById("stat-overrides");
const elNative = document.getElementById("native-status");
const presetSel = document.getElementById("preset-select");
const hoverToggle = document.getElementById("hover-toggle");
const copyCleanBtn = document.getElementById("copy-clean-btn");

function loadState() {
  chrome.runtime.sendMessage({ type: "shuddhi_get_popup_state" }, (state) => {
    if (!state) return;
    elCleaned.textContent = String(state.stats?.cleaned || 0);
    elTrackers.textContent = String(state.stats?.trackers || 0);
    elBeacons.textContent = String(state.stats?.beacons || 0);
    elOverrides.textContent = String(state.nativeOverrides || 0);
    if (state.preset) {
      presetSel.value = state.preset;
    }
    hoverToggle.checked = state.showHoverBadge !== false;
    elNative.textContent = state.nativeConnected ? "Desktop: Synced" : "Desktop: Local";
  });
}

presetSel.addEventListener("change", () => {
  chrome.storage.local.set({ preset: presetSel.value });
});

hoverToggle.addEventListener("change", () => {
  chrome.storage.local.set({ showHoverBadge: hoverToggle.checked });
});

copyCleanBtn.addEventListener("click", async () => {
  const tabs = await chrome.tabs.query({ active: true, currentWindow: true });
  const rawUrl = tabs[0]?.url;
  if (!rawUrl || (!rawUrl.startsWith("http://") && !rawUrl.startsWith("https://"))) {
    copyCleanBtn.textContent = "No HTTP Tab";
    return;
  }
  chrome.runtime.sendMessage(
    { type: "shuddhi_clean_url", url: rawUrl, preset: presetSel.value },
    async (res) => {
      const cleaned = res?.cleaned || rawUrl;
      await navigator.clipboard.writeText(cleaned);
      copyCleanBtn.textContent = res?.changed ? "Copied Clean!" : "Already Clean";
      setTimeout(() => {
        copyCleanBtn.textContent = "Copy Clean URL";
      }, 1500);
      loadState();
    }
  );
});

loadState();
