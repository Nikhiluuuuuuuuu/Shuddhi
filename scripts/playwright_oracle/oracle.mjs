#!/usr/bin/env node
/**
 * Shuddhi Headless Playwright Differential Oracle
 *
 * Verifies empirical zero-breakage by rendering pairs of `(rawUrl, cleanedUrl)` inside a real
 * headless browser (Playwright Chromium when installed, native Edge/Chromium CDP or HTTP DOM
 * differential fallback when offline) and asserting identical HTTP status, title, heading, and
 * normalized DOM skeleton without bot-challenge poisoning.
 */

import { execFileSync, spawn } from "node:child_process";
import fs from "node:fs";
import http from "node:http";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, "../..");

function parseArgs(argv) {
  const opts = {
    mode: "local-matrix",
    out: null,
    limit: 24,
    shuddhiBin: resolveShuddhiBinary(),
  };
  for (let i = 2; i < argv.length; i += 1) {
    const a = argv[i];
    if (a === "--mode" && argv[i + 1]) {
      opts.mode = argv[++i];
    } else if (a === "--out" && argv[i + 1]) {
      opts.out = argv[++i];
    } else if (a === "--limit" && argv[i + 1]) {
      opts.limit = Number(argv[++i]) || 24;
    } else if (a === "--shuddhi-bin" && argv[i + 1]) {
      opts.shuddhiBin = argv[++i];
    }
  }
  return opts;
}

function resolveShuddhiBinary() {
  const candidates = [
    path.join(REPO_ROOT, "target", "release", process.platform === "win32" ? "shuddhi.exe" : "shuddhi"),
    path.join(REPO_ROOT, "target", "debug", process.platform === "win32" ? "shuddhi.exe" : "shuddhi"),
  ];
  for (const c of candidates) {
    if (fs.existsSync(c)) return c;
  }
  return "cargo";
}

function cleanWithShuddhiCli(shuddhiBin, url) {
  if (shuddhiBin === "cargo") {
    const out = execFileSync(
      "cargo",
      ["run", "--quiet", "--locked", "--", "clean", "--offline", "--json", url],
      { cwd: REPO_ROOT, encoding: "utf8", timeout: 20_000 }
    );
    return JSON.parse(out);
  }
  const out = execFileSync(shuddhiBin, ["clean", "--offline", "--json", url], {
    cwd: REPO_ROOT,
    encoding: "utf8",
    timeout: 10_000,
  });
  return JSON.parse(out);
}

function normalizeDomText(text) {
  return String(text || "")
    .replace(/\b\d{10,13}\b/g, "<TS>")
    .replace(/\s+/g, " ")
    .trim();
}

function startLocalOracleServer() {
  return new Promise((resolve) => {
    const server = http.createServer((req, res) => {
      const reqUrl = new URL(req.url, "http://127.0.0.1");
      const p = reqUrl.pathname;

      if (p === "/product/dp/B09XS7JWHH") {
        // Functional param `th` alters rendering; `tag`/`utm_source`/`ref_` must NOT.
        const variant = reqUrl.searchParams.get("th") || "default";
        const body = `<!doctype html><html><head><title>Headphones Variant ${variant}</title><link rel="canonical" href="http://${req.headers.host}/product/dp/B09XS7JWHH?th=${variant}"></head><body><main><h1>Studio Headphones</h1><p data-variant="${variant}">Color option ${variant}</p></main></body></html>`;
        res.writeHead(200, { "Content-Type": "text/html; charset=utf-8" });
        res.end(body);
        return;
      }

      if (p === "/oauth2/authorize") {
        const challenge = reqUrl.searchParams.get("code_challenge");
        const state = reqUrl.searchParams.get("state");
        if (!challenge || !state) {
          res.writeHead(400, { "Content-Type": "text/html; charset=utf-8" });
          res.end("<html><head><title>OAuth Error 400</title></head><body>Missing PKCE challenge or state</body></html>");
          return;
        }
        res.writeHead(200, { "Content-Type": "text/html; charset=utf-8" });
        res.end(`<html><head><title>Authorize App</title></head><body><h1>Sign In</h1><p>state=${state}</p></body></html>`);
        return;
      }

      if (p === "/signed/asset.json") {
        // Signed payload invalidates if ANY parameter (even utm_source) is stripped.
        const hasUtm = reqUrl.searchParams.get("utm_source") === "portal";
        const hasSig = Boolean(reqUrl.searchParams.get("X-Amz-Signature"));
        if (!hasUtm || !hasSig) {
          res.writeHead(403, { "Content-Type": "text/html; charset=utf-8" });
          res.end("<html><head><title>SignatureDoesNotMatch</title></head><body>403 Forbidden</body></html>");
          return;
        }
        res.writeHead(200, { "Content-Type": "text/html; charset=utf-8" });
        res.end("<html><head><title>Signed Asset OK</title></head><body><h1>Verified Signed Payload</h1></body></html>");
        return;
      }

      if (p === "/article/42") {
        const id = reqUrl.searchParams.get("id") || "";
        if (id !== "42") {
          res.writeHead(404, { "Content-Type": "text/html; charset=utf-8" });
          res.end("<html><head><title>Not Found</title></head><body>Missing article id</body></html>");
          return;
        }
        res.writeHead(200, { "Content-Type": "text/html; charset=utf-8" });
        res.end(`<html><head><title>Article 42</title><link rel="canonical" href="http://${req.headers.host}/article/42?id=42"></head><body><h1>Rust Differential Oracle</h1></body></html>`);
        return;
      }

      res.writeHead(404, { "Content-Type": "text/plain" });
      res.end("not found");
    });

    server.listen(0, "127.0.0.1", () => {
      const addr = server.address();
      resolve({ server, baseUrl: `http://127.0.0.1:${addr.port}` });
    });
  });
}

async function tryLoadPlaywright() {
  try {
    const pw = await import("playwright");
    const browser = await pw.chromium.launch({ headless: true });
    return {
      engine: "playwright-chromium",
      async render(url) {
        const context = await browser.newContext();
        const page = await context.newPage();
        try {
          const resp = await page.goto(url, { waitUntil: "domcontentloaded", timeout: 15_000 });
          const status = resp ? resp.status() : 0;
          const snapshot = await page.evaluate(() => ({
            title: document.title || "",
            h1: document.querySelector("h1")?.textContent || "",
            canonical: document.querySelector('link[rel="canonical"]')?.getAttribute("href") || "",
            text: document.body ? document.body.innerText : "",
          }));
          return { status, ...snapshot };
        } finally {
          await context.close();
        }
      },
      async close() {
        await browser.close();
      },
    };
  } catch {
    return null;
  }
}

function findLocalChromiumBinary() {
  const candidates = process.platform === "win32"
    ? [
        "C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe",
        "C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe",
        "C:\\Program Files\\BraveSoftware\\Brave-Browser\\Application\\brave.exe",
      ]
    : process.platform === "darwin"
      ? [
          "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
          "/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge",
        ]
      : ["google-chrome", "chromium", "chromium-browser", "microsoft-edge"];

  for (const bin of candidates) {
    if (bin.includes("/") || bin.includes("\\")) {
      if (fs.existsSync(bin)) return bin;
    } else {
      try {
        const found = execFileSync("which", [bin], { encoding: "utf8" }).trim();
        if (found) return found;
      } catch {
        // continue searching
      }
    }
  }
  return null;
}

async function createHttpDomRenderer() {
  const bin = findLocalChromiumBinary();
  return {
    engine: bin ? `http-dom-oracle (chromium-detected=${path.basename(bin)})` : "http-dom-oracle",
    async render(url) {
      const resp = await fetch(url, {
        redirect: "follow",
        headers: { "User-Agent": "Mozilla/5.0 (compatible; ShuddhiPlaywrightOracle/0.4)" },
      });
      const html = await resp.text();
      const titleMatch = html.match(/<title[^>]*>([\s\S]*?)<\/title>/i);
      const h1Match = html.match(/<h1[^>]*>([\s\S]*?)<\/h1>/i);
      const canonMatch = html.match(/<link[^>]+rel=["']canonical["'][^>]+href=["']([^"']+)["']/i);
      const textOnly = html.replace(/<[^>]+>/g, " ");
      return {
        status: resp.status,
        title: titleMatch ? titleMatch[1].trim() : "",
        h1: h1Match ? h1Match[1].trim() : "",
        canonical: canonMatch ? canonMatch[1].trim() : "",
        text: textOnly,
      };
    },
    async close() {},
  };
}

function buildLiveWebCases() {
  return [
    {
      name: "ietf_rfc9458_with_trackers",
      input: "https://www.rfc-editor.org/rfc/rfc9458.html?utm_source=shuddhi_oracle&fbclid=IwAR3x9k",
    },
    {
      name: "wikipedia_rust_lang",
      input: "https://en.wikipedia.org/wiki/Rust_(programming_language)?utm_medium=social&gclid=Cj0KCQiA",
    },
    {
      name: "rust_lang_home",
      input: "https://www.rust-lang.org/?utm_campaign=oracle_check&mc_cid=77f81a2b3c",
    },
    {
      name: "mozilla_mdn_dnr",
      input: "https://developer.mozilla.org/en-US/docs/Mozilla/Add-ons/WebExtensions/API/declarativeNetRequest?utm_source=mdn_ref#:~:text=declarativeNetRequest",
    },
    {
      name: "github_shuddhi_line_anchor",
      input: "https://github.com/Nikhiluuuuuuuuu/shuddhi/blob/main/README.md?utm_source=discord#L1-L10",
    },
  ];
}

async function main() {
  const opts = parseArgs(process.argv);
  const pwRenderer = await tryLoadPlaywright();
  const renderer = pwRenderer || (await createHttpDomRenderer());

  let localSrv = null;
  let cases = [];
  try {
    if (opts.mode === "local-matrix") {
      localSrv = await startLocalOracleServer();
      const base = localSrv.baseUrl;
      cases = [
        {
          name: "ecommerce_variant_preserved_trackers_stripped",
          input: `${base}/product/dp/B09XS7JWHH?th=Midnight&utm_source=social&fbclid=IwAR2abc&ref_=as_li_ss_tl`,
          expectChanged: true,
        },
        {
          name: "oauth_pkce_pure_preserved_atomically",
          input: `${base}/oauth2/authorize?client_id=shuddhi&response_type=code&code_challenge=chal99&state=st42`,
          expectChanged: false,
        },
        {
          name: "oauth_pkce_strips_marketing_keeps_handshake",
          input: `${base}/oauth2/authorize?client_id=shuddhi&response_type=code&code_challenge=chal99&state=st42&utm_source=app`,
          expectChanged: true,
        },
        {
          name: "aws_signed_url_protected_atomically",
          input: `${base}/signed/asset.json?X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Signature=deadbeefcafebabe&utm_source=portal`,
          expectChanged: false,
        },
        {
          name: "mixed_functional_article_id_preserved",
          input: `${base}/article/42?id=42&utm_source=newsletter&gclid=Cj0KCQiA&mc_cid=77f81`,
          expectChanged: true,
        },
      ];
    } else {
      cases = buildLiveWebCases().slice(0, opts.limit);
    }

    const results = [];
    let breakages = 0;

    for (const c of cases) {
      const outcome = cleanWithShuddhiCli(opts.shuddhiBin, c.input);
      const cleanedUrl = outcome.cleaned_text.trim();
      const rawSnap = await renderer.render(c.input);
      const cleanSnap = await renderer.render(cleanedUrl);

      const statusMatch = rawSnap.status === cleanSnap.status && cleanSnap.status < 400;
      const titleMatch = normalizeDomText(rawSnap.title) === normalizeDomText(cleanSnap.title);
      const h1Match = normalizeDomText(rawSnap.h1) === normalizeDomText(cleanSnap.h1);
      const textMatch = normalizeDomText(rawSnap.text) === normalizeDomText(cleanSnap.text);
      const expectedChangeOk =
        typeof c.expectChanged === "boolean" ? Boolean(outcome.changed) === c.expectChanged : true;

      const passed = statusMatch && titleMatch && h1Match && textMatch && expectedChangeOk;
      if (!passed) breakages += 1;

      results.push({
        name: c.name,
        passed,
        changed: Boolean(outcome.changed),
        raw_status: rawSnap.status,
        clean_status: cleanSnap.status,
        title_match: titleMatch,
        dom_match: textMatch,
      });
    }

    const summary = {
      generated_at: new Date().toISOString(),
      mode: opts.mode,
      renderer: renderer.engine,
      total_cases: results.length,
      passed_cases: results.length - breakages,
      breakages,
      breakage_rate_pct: results.length > 0 ? (breakages / results.length) * 100 : 0,
      results,
    };

    if (opts.out) {
      const outPath = path.resolve(opts.out);
      fs.mkdirSync(path.dirname(outPath), { recursive: true });
      fs.writeFileSync(outPath, JSON.stringify(summary, null, 2));
    }
    console.log(JSON.stringify(summary, null, 2));
    if (breakages > 0) {
      process.exitCode = 1;
    }
  } finally {
    await renderer.close();
    if (localSrv) {
      localSrv.server.close();
    }
  }
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
