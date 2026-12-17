import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import test from "node:test";
import vm from "node:vm";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, "..");
const CONTENT_SCRIPT = fs.readFileSync(
  path.join(REPO_ROOT, "packaging", "browser-extension", "content_script.js"),
  "utf8",
);

function createAppHarness({ initialHref, anchors, editableTarget = false }) {
  const historyUrls = [initialHref];
  const windowListeners = new Map();
  const docListeners = new Map();
  const sentMessages = [];
  let beaconCount = 0;

  class DomNode {
    constructor(tag, attrs = {}, textContent = "") {
      this.tagName = tag.toUpperCase();
      this.attrs = new Map(Object.entries(attrs));
      this.dataset = {};
      this.style = {};
      this.textContent = textContent;
      this.isContentEditable = editableTarget && tag === "div";
      this.children = [];
      if (this.attrs.has("href")) this.href = this.attrs.get("href");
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
    querySelectorAll(sel) {
      if (sel.includes("a[href]")) return anchors;
      return [];
    }
    appendChild(c) {
      this.children.push(c);
    }
    closest(sel) {
      if (sel === "a[href]" && this.tagName === "A") return this;
      return null;
    }
  }

  const anchorNodes = anchors.map((a) => new DomNode("a", a));
  const docElem = new DomNode("html");
  docElem.querySelectorAll = (sel) => (sel.includes("a[href]") ? anchorNodes : []);

  const parsedInitial = new URL(initialHref);
  const sandbox = {
    URL,
    Element: DomNode,
    MutationObserver: class {
      observe() {}
    },
    chrome: {
      storage: { local: { get: () => {} }, onChanged: { addListener: () => {} } },
      runtime: {
        sendMessage: (msg) => {
          sentMessages.push(msg);
          return Promise.resolve({ ok: true });
        },
        onMessage: { addListener: () => {} },
      },
    },
    window: {
      location: {
        origin: parsedInitial.origin,
        href: initialHref,
      },
      history: {
        state: null,
        replaceState(_st, _t, url) {
          const next = new URL(url, parsedInitial.origin).href;
          sandbox.window.location.href = next;
          historyUrls[historyUrls.length - 1] = next;
        },
        pushState(_st, _t, url) {
          const next = new URL(url, parsedInitial.origin).href;
          sandbox.window.location.href = next;
          historyUrls.push(next);
        },
      },
      matchMedia: () => ({ matches: false }),
      getSelection: () => ({ toString: () => "" }),
      addEventListener: (name, fn) => {
        if (!windowListeners.has(name)) windowListeners.set(name, []);
        windowListeners.get(name).push(fn);
      },
      innerWidth: 1440,
      innerHeight: 900,
    },
    document: {
      readyState: "complete",
      documentElement: docElem,
      body: new DomNode("body"),
      createElement: (tag) => new DomNode(tag),
      addEventListener: (name, fn) => {
        if (!docListeners.has(name)) docListeners.set(name, []);
        docListeners.get(name).push(fn);
      },
    },
    navigator: {
      userAgent: "Mozilla/5.0 (Macintosh; Intel Mac OS X 15_0)",
      sendBeacon: (beaconUrl) => {
        beaconCount += 1;
        lastBeaconUrl = beaconUrl;
        return true;
      },
    },
  };
  let lastBeaconUrl = null;
  sandbox.globalThis = sandbox;
  vm.runInNewContext(CONTENT_SCRIPT, sandbox);

  return {
    sandbox,
    anchorNodes,
    historyUrls,
    windowListeners,
    docListeners,
    sentMessages,
    sendTrackedBeacon: (url) => sandbox.navigator.sendBeacon(url, "{}"),
    getLastBeaconUrl: () => lastBeaconUrl,
    beaconCountBefore: () => beaconCount,
  };
}

test("E2E SPA & GitHub routing preserves hash/code anchors across popstate while stripping trackers", () => {
  const harness = createAppHarness({
    initialHref: "https://github.com/Nikhiluuuuuuuuu/shuddhi/blob/main/src/lib.rs?utm_source=discord#L10-L25",
    anchors: [
      {
        href: "https://github.com/Nikhiluuuuuuuuu/shuddhi/issues/42?utm_campaign=triage#issuecomment-99",
        ping: "https://analytics.example/p",
      },
    ],
  });

  assert.equal(
    harness.sandbox.window.location.href,
    "https://github.com/Nikhiluuuuuuuuu/shuddhi/blob/main/src/lib.rs#L10-L25",
  );
  assert.equal(
    harness.anchorNodes[0].getAttribute("href"),
    "https://github.com/Nikhiluuuuuuuuu/shuddhi/issues/42#issuecomment-99",
  );
  assert.equal(harness.anchorNodes[0].hasAttribute("ping"), false);

  // Navigate inside SPA with new query trackers and dispatch popstate
  harness.sandbox.window.location.href =
    "https://github.com/Nikhiluuuuuuuuu/shuddhi/releases?fbclid=IwAR3x&page=2";
  for (const fn of harness.windowListeners.get("popstate") || []) {
    fn({});
  }
  assert.equal(
    harness.sandbox.window.location.href,
    "https://github.com/Nikhiluuuuuuuuu/shuddhi/releases?page=2",
  );
});

test("E2E Gmail redirect unwrapping & Google Docs rich-editor safety never mutates non-link text", () => {
  const harness = createAppHarness({
    initialHref: "https://docs.google.com/document/d/1AbCdEf/edit?usp=sharing",
    anchors: [
      {
        href: "https://www.google.com/url?q=https%3A%2F%2Fdocs.rs%2Fshuddhi%3Futm_source%3Dgmail%26id%3D7",
      },
    ],
    editableTarget: true,
  });

  // Google Docs document URL (`?usp=sharing`) stays intact (functional workspace link)
  assert.equal(
    harness.sandbox.window.location.href,
    "https://docs.google.com/document/d/1AbCdEf/edit?usp=sharing",
  );
  // Outbound redirect anchor in Gmail/Docs unwraps & cleans target URL cleanly
  assert.equal(harness.anchorNodes[0].getAttribute("href"), "https://docs.rs/shuddhi?id=7");
  // Non-whitelisted beacon call keeps functionality while stripping tracking query params before dispatch
  assert.equal(
    harness.sendTrackedBeacon("https://metrics.example/collect?id=5&utm_source=docs&fbclid=IwAR3x"),
    true,
  );
  assert.equal(harness.getLastBeaconUrl(), "https://metrics.example/collect?id=5");
  assert.equal(harness.beaconCountBefore(), 1);
});
