const NATIVE_HOST_ID = "dev.shuddhi.native";
const MENU_OPEN_CLEAN = "shuddhi-open-clean-link";
const MENU_COPY_CLEAN = "shuddhi-copy-clean-link";
const GITHUB_LATEST_API = "https://api.github.com/repos/Nikhiluuuuuuuuu/shuddhi/releases/latest";
const DYNAMIC_RULE_ID_OFFSET = 50_000;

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
    stats: { cleaned: 0, trackers: 0, beacons: 0, rulesApplied: 0 },
  });
  const next = {
    cleaned: (cur.stats?.cleaned || 0) + deltaCleaned,
    trackers: (cur.stats?.trackers || 0) + deltaTrackers,
    beacons: (cur.stats?.beacons || 0) + deltaBeacons,
    rulesApplied: cur.stats?.rulesApplied || 0,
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

function compareSemver(aRaw, bRaw) {
  const parse = (s) =>
    String(s || "0.0.0")
      .trim()
      .replace(/^[vV]/, "")
      .split("-")[0]
      .split(".")
      .slice(0, 3)
      .map((n) => Number.parseInt(n, 10) || 0);
  const a = parse(aRaw);
  const b = parse(bRaw);
  for (let i = 0; i < 3; i += 1) {
    if ((a[i] || 0) !== (b[i] || 0)) {
      return (a[i] || 0) - (b[i] || 0);
    }
  }
  return 0;
}

function requestStoreUpdate() {
  return new Promise((resolve) => {
    if (!chrome.runtime?.requestUpdateCheck) {
      resolve({ status: "unsupported" });
      return;
    }
    try {
      chrome.runtime.requestUpdateCheck((status, details) => {
        if (chrome.runtime.lastError) {
          resolve({ status: "error" });
          return;
        }
        if (status === "update_available") {
          chrome.runtime.reload?.();
        }
        resolve({ status, details });
      });
    } catch {
      resolve({ status: "unsupported" });
    }
  });
}

async function applyLiveDnrUpdateFromRelease(releaseJson, latestTag) {
  const dnrAsset = (releaseJson.assets || []).find((a) => a.name === "rules_dnr.json");
  if (!dnrAsset || !chrome.declarativeNetRequest?.updateDynamicRules) {
    return false;
  }
  const stored = await chrome.storage.local.get({ appliedDnrTag: "" });
  if (stored.appliedDnrTag === latestTag) {
    return false;
  }
  const resp = await fetch(dnrAsset.browser_download_url, { cache: "no-store" });
  if (!resp.ok) return false;
  const rules = await resp.json();
  if (!Array.isArray(rules) || rules.length === 0) return false;

  const existing = await chrome.declarativeNetRequest.getDynamicRules();
  const removeRuleIds = existing.map((r) => r.id);
  const addRules = rules.slice(0, 4500).map((rule, idx) => ({
    ...rule,
    id: DYNAMIC_RULE_ID_OFFSET + idx,
  }));
  await chrome.declarativeNetRequest.updateDynamicRules({ removeRuleIds, addRules });
  const cur = await chrome.storage.local.get({
    stats: { cleaned: 0, trackers: 0, beacons: 0, rulesApplied: 0 },
  });
  await chrome.storage.local.set({
    appliedDnrTag: latestTag,
    stats: { ...cur.stats, rulesApplied: addRules.length },
  });
  return true;
}

async function handleCheckAndUpdate() {
  const manifestVersion = chrome.runtime.getManifest?.().version || "0.5.0";

  // 1. Trigger store-hosted automatic update if installed from Chrome Web Store / Edge / AMO.
  const storeRes = await requestStoreUpdate();
  if (storeRes.status === "update_available") {
    return {
      ok: true,
      upgraded: true,
      latestVersion: storeRes.details?.version || manifestVersion,
      message: "Browser extension update installed automatically.",
    };
  }

  // 2. Ask connected desktop Shuddhi daemon to check & self-upgrade in-place if synced.
  const nativeUpdate = await sendNativeRequest({
    id: Date.now(),
    action: "check_and_install_update",
  });

  // 3. Check GitHub Releases directly and apply updated DNR dynamic rules without re-downloading.
  try {
    const resp = await fetch(GITHUB_LATEST_API, {
      headers: { Accept: "application/vnd.github+json" },
      cache: "no-store",
    });
    if (!resp.ok) {
      throw new Error(`HTTP ${resp.status}`);
    }
    const release = await resp.json();
    const latestVer = String(release.tag_name || "").replace(/^[vV]/, "");
    const rulesUpdated = await applyLiveDnrUpdateFromRelease(release, latestVer);
    const newer = compareSemver(latestVer, manifestVersion) > 0;
    const desktopUpgraded = Boolean(nativeUpdate?.summary?.upgraded);

    const message = desktopUpgraded
      ? `Desktop upgraded to v${nativeUpdate.summary.latest_version}`
      : rulesUpdated
        ? `Applied updated ruleset for v${latestVer}`
        : newer
          ? `New release v${latestVer} available`
          : `Up to date (v${manifestVersion})`;

    await chrome.storage.local.set({ lastUpdateMessage: message });
    return {
      ok: true,
      upgraded: desktopUpgraded,
      rulesUpdated,
      updateAvailable: newer,
      latestVersion: latestVer || manifestVersion,
      message,
    };
  } catch (err) {
    if (nativeUpdate?.summary?.upgraded) {
      return {
        ok: true,
        upgraded: true,
        latestVersion: nativeUpdate.summary.latest_version,
        message: nativeUpdate.summary.detail,
      };
    }
    return {
      ok: false,
      upgraded: false,
      message: String(err?.message || "Update check failed"),
    };
  }
}

chrome.runtime.onInstalled.addListener(() => {
  ensureWasmLoaded();
  chrome.contextMenus.removeAll?.(() => {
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
});

chrome.contextMenus.onClicked.addListener(async (info, tab) => {
  if (!info.linkUrl) {
    return;
  }
  const result = await cleanUrlHybrid(info.linkUrl);
  if (info.menuItemId === MENU_OPEN_CLEAN) {
    await chrome.tabs.create({ url: result.cleaned });
    return;
  }
  if (info.menuItemId === MENU_COPY_CLEAN) {
    if (tab?.id != null) {
      chrome.tabs.sendMessage(tab.id, {
        type: "shuddhi_copy_text",
        text: result.cleaned,
      }).catch(() => {});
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
      ensureWasmLoaded(),
      chrome.storage.local.get({
        preset: "balanced",
        lastUpdateMessage: "",
        stats: { cleaned: 0, trackers: 0, beacons: 0, rulesApplied: 0 },
      }),
      sendNativeRequest({ id: Date.now(), action: "get_stats" }),
    ]).then(([wasm, localState, nativeStats]) => {
      sendResponse({
        ...localState,
        wasmReady: Boolean(wasm),
        nativeConnected: Boolean(nativeStats && nativeStats.ok),
        nativeOverrides: nativeStats?.overrides?.length || 0,
      });
    });
    return true;
  }
  if (message.type === "shuddhi_check_and_update") {
    handleCheckAndUpdate().then(sendResponse);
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
