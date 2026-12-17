/**
 * Shuddhi Browser Content Script — Automatic Click, Address Bar, Copy & Beacon Shield
 *
 * 1. Strips `<a ping>` / `<area ping>` tracking beacons automatically across dynamic DOM mutations.
 * 2. Purifies `<a href>` at `pointerdown` / `mousedown` / `click` / `auxclick` / `contextmenu`
 *    capture time so click-time link-rewriters cannot re-inject trackers.
 * 3. Automatically strips residual tracking params from `window.location.href` via
 *    `history.replaceState` (safe guardrails only, never mutating OAuth/signed URLs or SPAs).
 * 4. Automatically purifies copied URLs/text inside webpage `copy` events without manual steps.
 * 5. Renders an OS- and Light/Dark-adaptive hover badge previewing stripped trackers.
 */
(() => {
  "use strict";

  const TRACKER_PARAM_RE =
    /^(?:utm_[a-z0-9_]+|fbclid|gclid|dclid|gbraid|wbraid|msclkid|ttclid|twclid|yclid|ysclid|srsltid|mc_cid|mc_eid|mkt_tok|igshid|igsh|_hsenc|_hsmi|__hsfp|__hssc|__hstc|hsa_[a-z0-9_]+|si|share_id|lipi|licu|trackingid|mibextid|sfnsn|s|t)$/i;

  const DOMAIN_PROTECT = {
    "youtube.com": new Set(["t", "v", "list", "index", "start"]),
    "youtu.be": new Set(["t"]),
    "figma.com": new Set(["t", "node-id", "page-id"]),
    "reddit.com": new Set(["t", "q", "context", "sort"]),
    "github.com": new Set(["ref"]),
    "gitlab.com": new Set(["ref"]),
    "google.com": new Set(["q", "tbm", "hl", "gl", "source"]),
  };

  let hoverBadgeEnabled = true;
  let badgeEl = null;

  try {
    chrome.storage?.local?.get({ showHoverBadge: true }, (res) => {
      hoverBadgeEnabled = Boolean(res.showHoverBadge);
    });
    chrome.storage?.onChanged?.addListener((changes) => {
      if (changes.showHoverBadge) {
        hoverBadgeEnabled = Boolean(changes.showHoverBadge.newValue);
        if (!hoverBadgeEnabled && badgeEl) {
          badgeEl.style.display = "none";
        }
      }
    });
  } catch {
    // Restricted or sandboxed frame without extension storage API
  }

  function isSignedOrAuthUrl(u) {
    const lp = u.pathname.toLowerCase();
    if (
      lp.includes("/oauth") ||
      lp.includes("/authorize") ||
      lp.includes("/saml") ||
      lp.includes("/activate") ||
      lp.includes("/unsubscribe") ||
      lp.includes("/verify") ||
      lp.includes("/checkout")
    ) {
      return true;
    }
    for (const [k] of u.searchParams) {
      const lk = k.toLowerCase();
      if (
        lk.startsWith("x-amz-") ||
        lk.startsWith("x-goog-") ||
        lk === "sig" ||
        lk === "signature" ||
        lk === "policy" ||
        lk === "code_challenge" ||
        lk === "samlrequest"
      ) {
        return true;
      }
    }
    return false;
  }

  function tryUnwrapBounce(parsed) {
    const host = parsed.hostname.toLowerCase();
    const path = parsed.pathname.toLowerCase();
    let carrier = null;
    if ((host === "www.google.com" || host === "google.com") && path === "/url") {
      carrier = parsed.searchParams.get("q") || parsed.searchParams.get("url");
    } else if ((host === "l.facebook.com" || host === "lm.facebook.com") && path === "/l.php") {
      carrier = parsed.searchParams.get("u");
    } else if (host === "l.instagram.com") {
      carrier = parsed.searchParams.get("u");
    } else if ((host === "www.youtube.com" || host === "youtube.com") && path === "/redirect") {
      carrier = parsed.searchParams.get("q");
    }
    if (!carrier || (!carrier.startsWith("http://") && !carrier.startsWith("https://"))) {
      return null;
    }
    try {
      const target = new URL(carrier);
      return target.hostname ? target : null;
    } catch {
      return null;
    }
  }

  function fastCleanHref(rawHref) {
    if (!rawHref || (!rawHref.startsWith("http://") && !rawHref.startsWith("https://"))) {
      return { cleaned: rawHref, removed: [] };
    }
    let parsed;
    try {
      parsed = new URL(rawHref);
    } catch {
      return { cleaned: rawHref, removed: [] };
    }
    if (isSignedOrAuthUrl(parsed)) {
      return { cleaned: rawHref, removed: [] };
    }

    let unwrapped = false;
    for (let hop = 0; hop < 3; hop += 1) {
      const next = tryUnwrapBounce(parsed);
      if (!next || next.hostname === parsed.hostname) {
        break;
      }
      parsed = next;
      unwrapped = true;
      if (isSignedOrAuthUrl(parsed)) {
        return { cleaned: parsed.toString(), removed: ["redirect_hop"] };
      }
    }

    const host = parsed.hostname.toLowerCase();
    const protectKeySet = Object.entries(DOMAIN_PROTECT).find(
      ([dom]) => host === dom || host.endsWith("." + dom)
    )?.[1];

    const removed = [];
    if (unwrapped) {
      removed.push("redirect_hop");
    }
    const kept = [];
    for (const [k, v] of parsed.searchParams) {
      const lk = k.toLowerCase();
      const isX =
        host === "x.com" ||
        host.endsWith(".x.com") ||
        host === "twitter.com" ||
        host.endsWith(".twitter.com");
      const isSiHost =
        host === "youtube.com" ||
        host.endsWith(".youtube.com") ||
        host === "youtu.be" ||
        host === "open.spotify.com";

      if (protectKeySet && protectKeySet.has(lk)) {
        kept.push([k, v]);
        continue;
      }
      if ((lk === "s" || lk === "t") && !isX) {
        kept.push([k, v]);
        continue;
      }
      if (lk === "si" && !isSiHost) {
        kept.push([k, v]);
        continue;
      }
      if (TRACKER_PARAM_RE.test(lk)) {
        removed.push(k);
      } else {
        kept.push([k, v]);
      }
    }

    if (removed.length === 0) {
      return { cleaned: rawHref, removed: [] };
    }
    parsed.search = "";
    for (const [k, v] of kept) {
      parsed.searchParams.append(k, v);
    }
    return { cleaned: parsed.toString(), removed };
  }

  function cleanEmbeddedUrlsInText(text) {
    if (!text || !text.includes("://")) {
      return { cleanedText: text, totalRemoved: 0 };
    }
    let totalRemoved = 0;
    const cleanedText = text.replace(/https?:\/\/[^\s<>"')]+/gi, (match) => {
      const res = fastCleanHref(match);
      if (res.removed.length > 0 && res.cleaned !== match) {
        totalRemoved += res.removed.length;
        return res.cleaned;
      }
      return match;
    });
    return { cleanedText, totalRemoved };
  }

  const origReplaceState = window.history?.replaceState?.bind(window.history);
  function cleanCurrentAddressBar() {
    try {
      const href = window.location?.href;
      if (!href || !origReplaceState) return;
      const res = fastCleanHref(href);
      if (res.removed.length > 0 && res.cleaned !== href) {
        const nextUrl = new URL(res.cleaned);
        if (nextUrl.origin === window.location.origin) {
          origReplaceState(window.history.state, "", nextUrl.pathname + nextUrl.search + nextUrl.hash);
          chrome.runtime?.sendMessage?.({
            type: "shuddhi_stat_strip",
            count: res.removed.length,
          })?.catch?.(() => {});
        }
      }
    } catch {
      // Ignore history restriction on opaque origins
    }
  }

  function scrubElementAttributes(el) {
    if (!(el instanceof Element)) return;
    if (el.hasAttribute("ping")) {
      el.removeAttribute("ping");
      chrome.runtime?.sendMessage?.({ type: "shuddhi_stat_beacon" })?.catch?.(() => {});
    }
    if (el.tagName === "A" || el.tagName === "AREA") {
      const raw = el.getAttribute("href");
      if (raw && (raw.startsWith("http://") || raw.startsWith("https://"))) {
        const res = fastCleanHref(raw);
        if (res.removed.length > 0 && res.cleaned !== raw) {
          el.setAttribute("href", res.cleaned);
          el.dataset.shuddhiStripped = res.removed.join(", ");
        }
      }
    }
  }

  function scanTree(root) {
    if (!root || typeof root.querySelectorAll !== "function") return;
    scrubElementAttributes(root);
    const nodes = root.querySelectorAll("a[href], area[href], a[ping], area[ping]");
    for (let i = 0; i < nodes.length; i += 1) {
      scrubElementAttributes(nodes[i]);
    }
  }

  function resolveOsBadgeTheme() {
    const isDark = window.matchMedia?.("(prefers-color-scheme: dark)").matches !== false;
    const ua = (navigator.userAgent || "").toLowerCase();
    const isMac = ua.includes("mac os") || ua.includes("iphone") || ua.includes("ipad");
    const isAndroid = ua.includes("android");
    const isLinux = ua.includes("linux") && !isAndroid;

    if (isMac) {
      return {
        bg: isDark ? "rgba(28, 28, 32, 0.88)" : "rgba(248, 248, 250, 0.92)",
        fg: isDark ? "#FFFFFF" : "#1D1D1F",
        border: isDark ? "rgba(255, 255, 255, 0.18)" : "rgba(0, 0, 0, 0.12)",
        radius: "999px",
        font: "-apple-system, BlinkMacSystemFont, 'SF Pro Text', sans-serif",
        backdrop: "blur(18px) saturate(180%)",
      };
    }
    if (isAndroid) {
      return {
        bg: isDark ? "#211F26" : "#F3EDF7",
        fg: isDark ? "#E6E0E9" : "#1D1B20",
        border: isDark ? "rgba(208, 188, 255, 0.22)" : "rgba(103, 80, 164, 0.18)",
        radius: "16px",
        font: "Roboto, sans-serif",
        backdrop: "none",
      };
    }
    if (isLinux) {
      return {
        bg: isDark ? "#242426" : "#FFFFFF",
        fg: isDark ? "#FFFFFF" : "#2E3436",
        border: isDark ? "rgba(255, 255, 255, 0.12)" : "rgba(0, 0, 0, 0.12)",
        radius: "8px",
        font: "'Adwaita Sans', Inter, Cantarell, system-ui, sans-serif",
        backdrop: "none",
      };
    }
    // Windows 11 Fluent 2
    return {
      bg: isDark ? "#2B2B2B" : "#FFFFFF",
      fg: isDark ? "#FFFFFF" : "#1B1B1B",
      border: isDark ? "rgba(255, 255, 255, 0.14)" : "rgba(0, 0, 0, 0.1)",
      radius: "6px",
      font: "'Segoe UI Variable Text', 'Segoe UI', system-ui, sans-serif",
      backdrop: "none",
    };
  }

  function ensureHoverBadge() {
    if (badgeEl || !document.body) return badgeEl;
    const t = resolveOsBadgeTheme();
    badgeEl = document.createElement("div");
    badgeEl.id = "shuddhi-hover-shield-badge";
    Object.assign(badgeEl.style, {
      position: "fixed",
      zIndex: "2147483647",
      pointerEvents: "none",
      background: t.bg,
      color: t.fg,
      border: `1px solid ${t.border}`,
      borderRadius: t.radius,
      padding: "4px 9px",
      fontFamily: t.font,
      fontSize: "11px",
      fontWeight: "500",
      lineHeight: "1.35",
      display: "none",
      backdropFilter: t.backdrop,
      boxShadow: "0 6px 18px rgba(0, 0, 0, 0.24)",
    });
    document.body.appendChild(badgeEl);
    return badgeEl;
  }

  function sanitizeClickedAnchor(ev) {
    const target = ev.target;
    if (!(target instanceof Element)) return;
    const anchor = target.closest("a[href], area[href]");
    if (!anchor) return;
    anchor.removeAttribute("ping");
    const rawHref = anchor.href || anchor.getAttribute("href");
    if (!rawHref) return;
    const res = fastCleanHref(rawHref);
    if (res.removed.length > 0 && res.cleaned !== rawHref) {
      anchor.setAttribute("href", res.cleaned);
      anchor.dataset.shuddhiStripped = res.removed.join(", ");
      chrome.runtime?.sendMessage?.({
        type: "shuddhi_stat_strip",
        count: res.removed.length,
      })?.catch?.(() => {});
    }
  }

  for (const evtName of ["pointerdown", "mousedown", "click", "auxclick", "contextmenu"]) {
    document.addEventListener(evtName, sanitizeClickedAnchor, true);
  }

  // Automatic webpage copy sanitization (zero manual steps required).
  document.addEventListener(
    "copy",
    (ev) => {
      try {
        const selection = window.getSelection()?.toString();
        if (!selection || !selection.includes("://") || !ev.clipboardData) return;
        const res = cleanEmbeddedUrlsInText(selection);
        if (res.totalRemoved > 0 && res.cleanedText !== selection) {
          ev.clipboardData.setData("text/plain", res.cleanedText);
          ev.preventDefault();
          chrome.runtime?.sendMessage?.({
            type: "shuddhi_stat_strip",
            count: res.totalRemoved,
          })?.catch?.(() => {});
        }
      } catch {
        // Ignore protected input copy contexts
      }
    },
    true
  );

  try {
    chrome.runtime?.onMessage?.addListener((msg) => {
      if (msg?.type === "shuddhi_copy_text" && msg.text && navigator.clipboard?.writeText) {
        navigator.clipboard.writeText(msg.text).catch(() => {});
      }
    });
  } catch {
    // Ignore frames without runtime messaging
  }

  document.addEventListener(
    "mouseover",
    (ev) => {
      if (!hoverBadgeEnabled || !(ev.target instanceof Element)) return;
      const anchor = ev.target.closest("a[href]");
      if (!anchor) {
        if (badgeEl) badgeEl.style.display = "none";
        return;
      }
      const stripped = anchor.dataset.shuddhiStripped;
      const preview = stripped ? stripped.split(",").length : fastCleanHref(anchor.href).removed.length;
      if (preview > 0) {
        const b = ensureHoverBadge();
        if (b) {
          b.textContent = `Shuddhi: -${preview} tracker${preview > 1 ? "s" : ""}`;
          b.style.left = `${Math.min(window.innerWidth - 180, Math.max(8, ev.clientX + 12))}px`;
          b.style.top = `${Math.min(window.innerHeight - 36, Math.max(8, ev.clientY + 14))}px`;
          b.style.display = "block";
        }
      } else if (badgeEl) {
        badgeEl.style.display = "none";
      }
    },
    true
  );

  if (typeof navigator !== "undefined" && typeof navigator.sendBeacon === "function") {
    const origSendBeacon = navigator.sendBeacon.bind(navigator);
    try {
      navigator.sendBeacon = function shuddhiSendBeacon(url, data) {
        const cleaned = typeof url === "string" ? fastCleanHref(url).cleaned : url;
        return origSendBeacon(cleaned, data);
      };
    } catch {
      // Ignore read-only environments
    }
  }

  cleanCurrentAddressBar();
  window.addEventListener("popstate", cleanCurrentAddressBar);
  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", cleanCurrentAddressBar, { once: true });
  }

  const observer = new MutationObserver((mutations) => {
    for (const m of mutations) {
      if (m.type === "attributes" && m.target) {
        scrubElementAttributes(m.target);
      } else if (m.addedNodes) {
        for (const node of m.addedNodes) {
          if (node instanceof Element) {
            scanTree(node);
          }
        }
      }
    }
  });

  if (document.documentElement) {
    scanTree(document.documentElement);
    observer.observe(document.documentElement, {
      subtree: true,
      childList: true,
      attributes: true,
      attributeFilter: ["href", "ping"],
    });
  }
})();
