const NATIVE_HOST_ID = "dev.shuddhi.native";
const MENU_OPEN_CLEAN = "shuddhi-open-clean-link";
const MENU_COPY_CLEAN = "shuddhi-copy-clean-link";

let wasmCleaner = null;
let wasmInitAttempted = false;

async function ensureWasmLoaded() {
  if (wasmInitAttempted) {
    return wasmCleaner;
  }
  wasmInitAttempted = true;
  try {
    const mod = await import(chrome.runtime.getURL("wasm/shuddhi_wasm.js"));
    if (typeof mod.default === "function") {
      await mod.default(chrome.runtime.getURL("wasm/shuddhi_wasm_bg.wasm"));
    }
    wasmCleaner = mod;
  } catch (_err) {
    wasmCleaner = null;
  }
  return wasmCleaner;
}

function sendNativeRequest(payload) {
  return new Promise((resolve) => {
    try {
      chrome.runtime.sendNativeMessage(NATIVE_HOST_ID, payload, (response) => {
        if (chrome.runtime.lastError || !response || !response.ok) {
          resolve(null);
          return;
        }
        resolve(response);
      });
    } catch (_err) {
      resolve(null);
    }
  });
}

async function incrementStats(deltaCleaned, deltaTrackers, deltaBeacons) {
  const cur = await chrome.storage.local.get({
    stats: { cleaned: 0, trackers: 0, beacons: 0 },
  });
  const next = {
    cleaned: (cur.stats?.cleaned || 0) + deltaCleaned,
    trackers: (cur.stats?.trackers || 0) + deltaTrackers,
    beacons: (cur.stats?.beacons || 0) + deltaBeacons,
  };
  await chrome.storage.local.set({ stats: next });
  return next;
}

async function cleanUrlHybrid(rawUrl, presetOverride) {
  const stored = await chrome.storage.local.get({ preset: "balanced" });
  const preset = presetOverride || stored.preset || null;

  const wasm = await ensureWasmLoaded();
  if (wasm && typeof wasm.clean_url === "function") {
    try {
      const outcome = wasm.clean_url(rawUrl, preset);
      const removed = (outcome.removed_params || []).map((p) => p.key);
      if (outcome.changed) {
        await incrementStats(1, Math.max(1, removed.length), 0);
      }
      // Notify desktop host asynchronously for stats / override sync without blocking clicks.
      sendNativeRequest({ id: Date.now(), action: "get_stats" }).catch(() => {});
      return {
        ok: true,
        cleaned: outcome.cleaned_url || rawUrl,
        changed: Boolean(outcome.changed),
        removed_params: removed,
        security_warnings: outcome.security_warnings || [],
      };
    } catch (_err) {
      // Fall back cleanly to native host below.
    }
  }

  const nativeResp = await sendNativeRequest({ id: Date.now(), url: rawUrl });
  if (nativeResp && nativeResp.changed) {
    await incrementStats(1, (nativeResp.removed_params || []).length || 1, 0);
  }
  return nativeResp || { cleaned: rawUrl, changed: false, removed_params: [] };
}

chrome.runtime.onInstalled.addListener(() => {
  ensureWasmLoaded();
  chrome.contextMenus.create({
    id: MENU_OPEN_CLEAN,
    title: "Open Clean Link (Shuddhi)",
    contexts: ["link"],
  });
  chrome.contextMenus.create({
    id: MENU_COPY_CLEAN,
    title: "Copy Clean Link (Shuddhi)",
    contexts: ["link"],
  });
});

chrome.contextMenus.onClicked.addListener(async (info) => {
  if (!info.linkUrl) {
    return;
  }
  const result = await cleanUrlHybrid(info.linkUrl);
  if (info.menuItemId === MENU_OPEN_CLEAN) {
    await chrome.tabs.create({ url: result.cleaned });
    return;
  }
  if (info.menuItemId === MENU_COPY_CLEAN) {
    if (typeof navigator !== "undefined" && navigator.clipboard && navigator.clipboard.writeText) {
      await navigator.clipboard.writeText(result.cleaned);
    }
  }
});

chrome.runtime.onMessage.addListener((message, _sender, sendResponse) => {
  if (!message) {
    return false;
  }
  if (message.type === "shuddhi_clean_url" && message.url) {
    cleanUrlHybrid(message.url, message.preset).then(sendResponse);
    return true;
  }
  if (message.type === "shuddhi_stat_strip") {
    incrementStats(1, Number(message.count) || 1, 0).then(() => sendResponse({ ok: true }));
    return true;
  }
  if (message.type === "shuddhi_stat_beacon") {
    incrementStats(0, 0, 1).then(() => sendResponse({ ok: true }));
    return true;
  }
  if (message.type === "shuddhi_get_popup_state") {
    Promise.all([
      chrome.storage.local.get({
        preset: "balanced",
        showHoverBadge: true,
        stats: { cleaned: 0, trackers: 0, beacons: 0 },
      }),
      sendNativeRequest({ id: Date.now(), action: "get_stats" }),
    ]).then(([localState, nativeStats]) => {
      sendResponse({
        ...localState,
        nativeConnected: Boolean(nativeStats && nativeStats.ok),
        nativeOverrides: nativeStats?.overrides?.length || 0,
      });
    });
    return true;
  }
  if (message.type === "shuddhi_record_override" && message.host && message.key) {
    sendNativeRequest({
      id: Date.now(),
      action: "record_override",
      host: message.host,
      key: message.key,
    }).then((resp) => sendResponse(resp || { ok: false }));
    return true;
  }
  return false;
});
