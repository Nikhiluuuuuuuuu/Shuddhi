/**
 * Shuddhi Browser Content Script — Click-Hijacking & <a ping> Beacon Shield
 *
 * 1. Strips `<a ping>` / `<area ping>` tracking beacons immediately and across dynamic DOM mutations.
 * 2. Purifies `<a href>` dynamically at `pointerdown` / `mousedown` / `click` / `auxclick` / `contextmenu`
 *    capture time so Google/Facebook/LinkedIn/Reddit click-time link-rewriters cannot re-inject trackers.
 * 3. Strips common tracking parameters from `navigator.sendBeacon` target URLs.
 * 4. Optional crisp pure-black hover tooltip showing parameters removed before clicking.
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
    // Running inside restricted/sandboxed frame without extension storage API
  }

  function isSignedOrAuthUrl(u) {
    const lp = u.pathname.toLowerCase();
    if (
      lp.includes("/oauth") ||
      lp.includes("/authorize") ||
      lp.includes("/saml") ||
      lp.includes("/activate") ||
      lp.includes("/unsubscribe") ||
      lp.includes("/verify")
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

    const host = parsed.hostname.toLowerCase();
    const protectKeySet = Object.entries(DOMAIN_PROTECT).find(
      ([dom]) => host === dom || host.endsWith("." + dom)
    )?.[1];

    const removed = [];
    const kept = [];
    for (const [k, v] of parsed.searchParams) {
      const lk = k.toLowerCase();
      // Only strip X `s` / `t` on x.com / twitter.com and `si` on youtube/spotify/youtu.be
      const isX = host === "x.com" || host.endsWith(".x.com") || host === "twitter.com" || host.endsWith(".twitter.com");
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

  function ensureHoverBadge() {
    if (badgeEl || !document.body) return badgeEl;
    badgeEl = document.createElement("div");
    badgeEl.id = "shuddhi-hover-shield-badge";
    Object.assign(badgeEl.style, {
      position: "fixed",
      zIndex: "2147483647",
      pointerEvents: "none",
      background: "#000000",
      color: "#F3F4F6",
      border: "1px solid #27272A",
      borderRadius: "6px",
      padding: "4px 8px",
      fontFamily: "system-ui, -apple-system, 'Segoe UI', sans-serif",
      fontSize: "11px",
      lineHeight: "1.35",
      display: "none",
      boxShadow: "0 4px 14px rgba(0, 0, 0, 0.5)",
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

  // Neutralize navigator.sendBeacon query tracker payloads cleanly when script allows wrapping.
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
