const NATIVE_HOST_ID = "dev.shuddhi.native";
const MENU_OPEN_CLEAN = "shuddhi-open-clean-link";
const MENU_COPY_CLEAN = "shuddhi-copy-clean-link";

function cleanUrlViaNativeHost(rawUrl) {
  return new Promise((resolve) => {
    try {
      chrome.runtime.sendNativeMessage(
        NATIVE_HOST_ID,
        { id: Date.now(), url: rawUrl },
        (response) => {
          if (chrome.runtime.lastError || !response || !response.ok) {
            resolve({ cleaned: rawUrl, changed: false });
            return;
          }
          resolve(response);
        }
      );
    } catch (_err) {
      resolve({ cleaned: rawUrl, changed: false });
    }
  });
}

chrome.runtime.onInstalled.addListener(() => {
  chrome.contextMenus.create({
    id: MENU_OPEN_CLEAN,
    title: "Open Clean Link (Shuddhi)",
    contexts: ["link"]
  });
  chrome.contextMenus.create({
    id: MENU_COPY_CLEAN,
    title: "Copy Clean Link (Shuddhi)",
    contexts: ["link"]
  });
});

chrome.contextMenus.onClicked.addListener(async (info) => {
  if (!info.linkUrl) {
    return;
  }
  const result = await cleanUrlViaNativeHost(info.linkUrl);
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
