#!/usr/bin/env node
/**
 * Builds distinct, store-compliant Manifest V3 packages for Chrome and Firefox
 * from the single source tree under `packaging/browser-extension/`.
 */

import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const EXT_DIR = __dirname;
const REPO_ROOT = path.resolve(__dirname, "../..");

const STATIC_FILES = [
  "background.js",
  "content_script.js",
  "popup.html",
  "popup.css",
  "popup.js",
  "rules_dnr.json",
  "dev.shuddhi.native.json",
  "README.md",
];

function copyDirRecursive(src, dst) {
  if (!fs.existsSync(src)) return;
  fs.mkdirSync(dst, { recursive: true });
  for (const entry of fs.readdirSync(src, { withFileTypes: true })) {
    const s = path.join(src, entry.name);
    const d = path.join(dst, entry.name);
    if (entry.isDirectory()) {
      copyDirRecursive(s, d);
    } else if (entry.isFile()) {
      fs.copyFileSync(s, d);
    }
  }
}

export function buildChromeManifest(baseManifest) {
  const out = structuredClone(baseManifest);
  if (out.background) {
    out.background = {
      service_worker: out.background.service_worker || "background.js",
      type: out.background.type || "module",
    };
  }
  delete out.browser_specific_settings;
  return out;
}

export function buildFirefoxManifest(baseManifest) {
  const out = structuredClone(baseManifest);
  if (out.background) {
    out.background = {
      scripts: Array.isArray(out.background.scripts)
        ? out.background.scripts
        : [out.background.service_worker || "background.js"],
      type: out.background.type || "module",
    };
  }
  if (!out.browser_specific_settings?.gecko?.id) {
    out.browser_specific_settings = {
      gecko: {
        id: "companion@shuddhi.dev",
        strict_min_version: "115.0",
      },
    };
  }
  return out;
}

export function buildExtensionTargets(outRoot = path.join(REPO_ROOT, "dist", "browser-extension")) {
  const baseManifest = JSON.parse(
    fs.readFileSync(path.join(EXT_DIR, "manifest.json"), "utf8"),
  );

  const targets = [
    { name: "chrome", manifest: buildChromeManifest(baseManifest) },
    { name: "firefox", manifest: buildFirefoxManifest(baseManifest) },
  ];

  const builtDirs = {};
  for (const target of targets) {
    const destDir = path.join(outRoot, target.name);
    fs.rmSync(destDir, { recursive: true, force: true });
    fs.mkdirSync(destDir, { recursive: true });

    fs.writeFileSync(
      path.join(destDir, "manifest.json"),
      JSON.stringify(target.manifest, null, 2) + "\n",
      "utf8",
    );

    for (const file of STATIC_FILES) {
      const src = path.join(EXT_DIR, file);
      if (fs.existsSync(src)) {
        fs.copyFileSync(src, path.join(destDir, file));
      }
    }
    copyDirRecursive(path.join(EXT_DIR, "icons"), path.join(destDir, "icons"));
    copyDirRecursive(path.join(EXT_DIR, "wasm"), path.join(destDir, "wasm"));
    builtDirs[target.name] = destDir;
  }

  return builtDirs;
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const outIdx = process.argv.indexOf("--out");
  const outRoot =
    outIdx !== -1 && process.argv[outIdx + 1]
      ? path.resolve(process.argv[outIdx + 1])
      : path.join(REPO_ROOT, "dist", "browser-extension");
  const built = buildExtensionTargets(outRoot);
  console.log(JSON.stringify({ ok: true, targets: built }, null, 2));
}
