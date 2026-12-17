import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import test from "node:test";
import vm from "node:vm";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, "..");
const EXT_DIR = path.join(REPO_ROOT, "packaging", "browser-extension");

test("manifest.json declares valid PNG icons (16, 32, 48, 128) and DNR ruleset", () => {
  const manifest = JSON.parse(fs.readFileSync(path.join(EXT_DIR, "manifest.json"), "utf8"));
  for (const sz of [16, 32, 48, 128]) {
    const rel = manifest.icons?.[String(sz)];
    assert.ok(rel, `missing icon size ${sz}`);
    const bytes = fs.readFileSync(path.join(EXT_DIR, rel));
    assert.equal(bytes.subarray(0, 8).toString("hex"), "89504e470d0a1a0a", `invalid PNG header for ${rel}`);
    const width = bytes.readUInt32BE(16);
    const height = bytes.readUInt32BE(20);
    assert.equal(width, sz, `expected width ${sz} for ${rel}`);
    assert.equal(height, sz, `expected height ${sz} for ${rel}`);
  }

  const dnrRules = JSON.parse(fs.readFileSync(path.join(EXT_DIR, "rules_dnr.json"), "utf8"));
  assert.ok(Array.isArray(dnrRules) && dnrRules.length > 0, "rules_dnr.json must be non-empty");
  for (const rule of dnrRules) {
    assert.equal(typeof rule.id, "number");
    assert.equal(rule.action?.type, "redirect");
  }
});

test("popup redesign removes manual copy/paste controls and styles all OS design languages", () => {
  const html = fs.readFileSync(path.join(EXT_DIR, "popup.html"), "utf8");
  const css = fs.readFileSync(path.join(EXT_DIR, "popup.css"), "utf8");

  assert.ok(!html.includes("copy-clean-btn"), "popup must not contain manual copy button");
  assert.ok(!html.includes("<select"), "popup must not contain manual preset selector clutter");
  assert.ok(html.includes('id="check-updates-btn"'), "popup must include bottom update button");

  for (const selector of [
    'html[data-os="win"]',
    'html[data-os="mac"]',
    'html[data-os="linux"]',
    'html[data-os="android"]',
    "@media (prefers-color-scheme: light)",
  ]) {
    assert.ok(css.includes(selector), `popup.css missing ${selector}`);
  }
});

test("content_script.js automatically cleans address bar, links, ping beacons, and copy events", () => {
  const scriptSource = fs.readFileSync(path.join(EXT_DIR, "content_script.js"), "utf8");

  let replacedPath = null;
  let selectionText = "See https://youtu.be/dQw4w9WgXcQ?si=SecretTok&t=42&utm_source=social now";
  const listeners = new Map();
  const statsSent = [];

  class FakeElement {
    constructor(tag, attrs = {}) {
      this.tagName = tag.toUpperCase();
      this.attrs = new Map(Object.entries(attrs));
      this.dataset = {};
      this.style = {};
      this.children = [];
    }
    hasAttribute(k) {
      return this.attrs.has(k);
    }
    getAttribute(k) {
      return this.attrs.get(k) ?? null;
    }
    setAttribute(k, v) {
      this.attrs.set(k, v);
      if (k === "href") this.href = v;
    }
    removeAttribute(k) {
      this.attrs.delete(k);
    }
    querySelectorAll() {
      return [anchor];
    }
    appendChild(child) {
      this.children.push(child);
    }
    closest() {
      return null;
    }
  }

  const anchor = new FakeElement("a", {
    href: "https://example.org/item?id=42&gclid=Cj0KCQ&utm_source=news",
    ping: "https://tracker.example/ping",
  });
  anchor.href = anchor.getAttribute("href");

  const docElem = new FakeElement("html");
  docElem.querySelectorAll = () => [anchor];

  const sandbox = {
    URL,
    Element: FakeElement,
    MutationObserver: class {
      observe() {}
    },
    chrome: {
      storage: { local: { get: () => {} }, onChanged: { addListener: () => {} } },
      runtime: {
        sendMessage: (msg) => {
          statsSent.push(msg);
          return Promise.resolve({ ok: true });
        },
        onMessage: { addListener: () => {} },
      },
    },
    window: {
      location: {
        origin: "https://example.org",
        href: "https://example.org/article?id=99&utm_source=social&fbclid=IwAR123",
      },
      history: {
        state: null,
        replaceState(_st, _title, url) {
          replacedPath = url;
        },
      },
      matchMedia: () => ({ matches: true }),
      getSelection: () => ({ toString: () => selectionText }),
      addEventListener: (name, fn) => {
        if (!listeners.has(name)) listeners.set(name, []);
        listeners.get(name).push(fn);
      },
      innerWidth: 1280,
      innerHeight: 800,
    },
    document: {
      readyState: "complete",
      documentElement: docElem,
      body: new FakeElement("body"),
      createElement: (tag) => new FakeElement(tag),
      addEventListener: (name, fn) => {
        if (!listeners.has(name)) listeners.set(name, []);
        listeners.get(name).push(fn);
      },
    },
    navigator: {
      userAgent: "Mozilla/5.0 (Windows NT 10.0; Win64; x64)",
      sendBeacon: () => true,
    },
  };
  sandbox.globalThis = sandbox;

  vm.runInNewContext(scriptSource, sandbox);

  // 1. Address bar cleaned via history.replaceState
  assert.equal(replacedPath, "/article?id=99");

  // 2. Anchor ping stripped & href purified
  assert.equal(anchor.hasAttribute("ping"), false);
  assert.equal(anchor.getAttribute("href"), "https://example.org/item?id=42");

  // 3. Copy event automatically purifies URLs in clipboardData
  let copiedPlain = null;
  let prevented = false;
  const copyHandlers = listeners.get("copy") || [];
  assert.ok(copyHandlers.length > 0, "copy listener must be registered");
  copyHandlers[0]({
    clipboardData: {
      setData(type, val) {
        if (type === "text/plain") copiedPlain = val;
      },
    },
    preventDefault() {
      prevented = true;
    },
  });
  assert.equal(prevented, true);
  assert.equal(copiedPlain, "See https://youtu.be/dQw4w9WgXcQ?t=42 now");
  assert.ok(statsSent.some((m) => m.type === "shuddhi_stat_strip"));
  assert.ok(statsSent.some((m) => m.type === "shuddhi_stat_beacon"));
});

test("build_targets.mjs emits separate Chrome MV3 and Firefox MV3 manifests cleanly", async () => {
  const os = await import("node:os");
  const { buildExtensionTargets } = await import(
    "../packaging/browser-extension/build_targets.mjs"
  );
  const tmpOut = fs.mkdtempSync(path.join(os.tmpdir(), "shuddhi-ext-targets-"));
  try {
    const dirs = buildExtensionTargets(tmpOut);
    const chromeManifest = JSON.parse(
      fs.readFileSync(path.join(dirs.chrome, "manifest.json"), "utf8"),
    );
    const firefoxManifest = JSON.parse(
      fs.readFileSync(path.join(dirs.firefox, "manifest.json"), "utf8"),
    );

    assert.equal(chromeManifest.background?.service_worker, "background.js");
    assert.equal("scripts" in (chromeManifest.background || {}), false);
    assert.equal("browser_specific_settings" in chromeManifest, false);

    assert.deepEqual(firefoxManifest.background?.scripts, ["background.js"]);
    assert.equal("service_worker" in (firefoxManifest.background || {}), false);
    assert.equal(firefoxManifest.browser_specific_settings?.gecko?.id, "companion@shuddhi.dev");
  } finally {
    fs.rmSync(tmpOut, { recursive: true, force: true });
  }
});
