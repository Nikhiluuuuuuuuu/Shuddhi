"use strict";

/**
 * CommonJS compatibility wrapper delegating cleanly to `./index.mjs` via dynamic `import()`.
 */

let esmPromise = null;

async function loadEsm() {
  if (!esmPromise) {
    esmPromise = import("./index.mjs");
  }
  return esmPromise;
}

async function initShuddhi(options) {
  const mod = await loadEsm();
  return mod.initShuddhi(options);
}

module.exports = {
  initShuddhi,
  async clean_url(rawUrl, preset = null) {
    const mod = await loadEsm();
    await mod.initShuddhi();
    return mod.clean_url(rawUrl, preset);
  },
  async clean_url_string(rawUrl, preset = null) {
    const mod = await loadEsm();
    await mod.initShuddhi();
    return mod.clean_url_string(rawUrl, preset);
  },
  async clean_text(rawText, preset = null) {
    const mod = await loadEsm();
    await mod.initShuddhi();
    return mod.clean_text(rawText, preset);
  },
  async shuddhi_wasm_version() {
    const mod = await loadEsm();
    await mod.initShuddhi();
    return mod.shuddhi_wasm_version();
  },
  async active_thresholds() {
    const mod = await loadEsm();
    await mod.initShuddhi();
    return mod.active_thresholds();
  },
};
