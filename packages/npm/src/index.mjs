/**
 * Cross-runtime ESM entrypoint for `@shuddhi/wasm` (Node ESM, Bun, Deno, Vite, Next.js, Cloudflare Workers).
 */

let wasmMod = null;
let initPromise = null;

async function resolveDefaultWasmBytes() {
  const wasmUrl = new URL("../wasm/shuddhi_wasm_bg.wasm", import.meta.url);
  if (typeof Deno !== "undefined" && typeof Deno.readFile === "function") {
    return Deno.readFile(wasmUrl);
  }
  if (typeof process !== "undefined" && process.versions?.node) {
    const fs = await import("node:fs/promises");
    const { fileURLToPath } = await import("node:url");
    return fs.readFile(fileURLToPath(wasmUrl));
  }
  return wasmUrl;
}

export async function initShuddhi(options = {}) {
  if (wasmMod) return;
  if (initPromise) return initPromise;

  initPromise = (async () => {
    const jsEntry = options.jsModuleUrl
      ? String(options.jsModuleUrl)
      : new URL("../wasm/shuddhi_wasm.js", import.meta.url).href;
    const mod = await import(jsEntry);
    if (typeof mod.default === "function") {
      const source = options.wasmSource ?? (await resolveDefaultWasmBytes());
      await mod.default(source);
    }
    wasmMod = mod;
  })();

  try {
    await initPromise;
  } catch (err) {
    initPromise = null;
    throw err;
  }
}

export function isInitialized() {
  return wasmMod !== null;
}

function requireWasm() {
  if (!wasmMod) {
    throw new Error(
      "@shuddhi/wasm is not initialized. Call `await initShuddhi()` (passing `wasmSource` on Workers/Edge) before invoking clean_url/clean_text.",
    );
  }
  return wasmMod;
}

export function shuddhi_wasm_version() {
  return requireWasm().shuddhi_wasm_version();
}

export function active_thresholds() {
  return Array.from(requireWasm().active_thresholds());
}

export function clean_url_string(rawUrl, preset = null) {
  return requireWasm().clean_url_string(rawUrl, preset);
}

export function clean_url(rawUrl, preset = null) {
  return requireWasm().clean_url(rawUrl, preset);
}

export function clean_text(rawText, preset = null) {
  return requireWasm().clean_text(rawText, preset);
}
