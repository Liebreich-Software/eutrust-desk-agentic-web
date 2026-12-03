// Headless Chromium Playwright E2E verification + desktop/mobile screenshot capture.
// Self-contained: uses official serve_site.mjs + check_partner.mjs when AGENTIC_WEB_REPO
// (or /tmp/oaw_ref_repo) is present, otherwise falls back to a built-in CORS static server.

import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { existsSync } from "node:fs";
import { readFile } from "node:fs/promises";
import http from "node:http";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const SITE_DIR = path.resolve(__dirname, "..");
const OAW_REPO = process.env.AGENTIC_WEB_REPO || "/tmp/oaw_ref_repo";
const SERVE_SCRIPT = path.join(OAW_REPO, "skills/agentify-website/scripts/serve_site.mjs");
const CHECK_PARTNER_SCRIPT = path.join(OAW_REPO, "skills/agentify-website/scripts/check_partner.mjs");
const PORT = Number(process.env.E2E_PORT || 8765);
const URL_BASE = `http://127.0.0.1:${PORT}/`;

const MIME = {
  ".html": "text/html; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".js": "text/javascript; charset=utf-8",
  ".mjs": "text/javascript; charset=utf-8",
  ".json": "application/json; charset=utf-8",
  ".svg": "image/svg+xml",
  ".png": "image/png",
  ".hocon": "text/plain; charset=utf-8",
};

async function startFallbackServer() {
  const srv = http.createServer(async (req, res) => {
    const pathname = new URL(req.url, URL_BASE).pathname;
    const rel = pathname.endsWith("/") ? `${pathname}index.html` : pathname;
    const filePath = path.resolve(SITE_DIR, `.${rel}`);
    if (!filePath.startsWith(SITE_DIR)) {
      res.writeHead(403).end("Forbidden");
      return;
    }
    try {
      const data = await readFile(filePath);
      const ext = path.extname(filePath).toLowerCase();
      const headers = { "Content-Type": MIME[ext] || "application/octet-stream" };
      if (ext === ".json") headers["Access-Control-Allow-Origin"] = "*";
      if (pathname.endsWith("/runtime/sandbox-worker.js")) {
        headers["Content-Security-Policy"] = "default-src 'none'; script-src blob:; connect-src 'none'; worker-src 'none'";
      }
      res.writeHead(200, headers).end(data);
    } catch {
      res.writeHead(404).end("Not found");
    }
  });
  await new Promise((resolve) => srv.listen(PORT, "127.0.0.1", resolve));
  return () => srv.close();
}

async function startServer() {
  if (!existsSync(SERVE_SCRIPT)) {
    return startFallbackServer();
  }
  const server = spawn("node", [SERVE_SCRIPT, SITE_DIR, "--port", String(PORT)], {
    stdio: ["ignore", "pipe", "pipe"],
  });
  await new Promise((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error("serve_site.mjs did not start in time")), 8000);
    server.stdout.on("data", (chunk) => {
      if (chunk.toString().includes(String(PORT))) {
        clearTimeout(timer);
        resolve();
      }
    });
    server.on("exit", (code) => {
      clearTimeout(timer);
      reject(new Error(`serve_site.mjs exited early with code ${code}`));
    });
  });
  return () => server.kill("SIGTERM");
}

const stopServer = await startServer();

try {
  if (existsSync(CHECK_PARTNER_SCRIPT)) {
    const checker = spawn("node", [CHECK_PARTNER_SCRIPT, `http://127.0.0.1:${PORT}/eutrust_desk`], {
      stdio: ["ignore", "pipe", "pipe"],
    });
    let checkOut = "";
    checker.stdout.on("data", (d) => { checkOut += d.toString(); });
    checker.stderr.on("data", (d) => { checkOut += d.toString(); });
    const checkCode = await new Promise((resolve) => checker.on("close", resolve));
    console.log("=== Official check_partner.mjs self-verification ===");
    console.log(checkOut.trim());
    assert.equal(checkCode, 0, "check_partner.mjs failed!");
    assert.ok(checkOut.includes(`OK: http://127.0.0.1:${PORT}/eutrust_desk can be called`));
    assert.ok(checkOut.includes("bridge/bridge-actions.js"));
  }

  const pyScript = `
import json, os, shutil, sys
from playwright.sync_api import sync_playwright

url = ${JSON.stringify(URL_BASE)}
out_dir = ${JSON.stringify(path.join(SITE_DIR, "screenshots"))}
console_errors = []
page_errors = []

chromium_bin = shutil.which("chromium") or shutil.which("google-chrome") or shutil.which("chromium-browser")
launch_kwargs = {"headless": True}
if chromium_bin:
    launch_kwargs["executable_path"] = chromium_bin

with sync_playwright() as p:
    browser = p.chromium.launch(**launch_kwargs)
    ctx = browser.new_context(viewport={"width": 1440, "height": 900})
    page = ctx.new_page()
    page.on("console", lambda msg: console_errors.append(msg.text) if msg.type == "error" else None)
    page.on("pageerror", lambda err: page_errors.append(str(err)))

    page.goto(url, wait_until="networkidle")

    # 1. Verify official Open Agentic Web runtime booted cleanly
    page.wait_for_selector("#agent-app.ns-composed-app", timeout=10000)
    status_text = page.locator("#assistant-status").inner_text()
    assert "4-agent runtime" in status_text, f"Unexpected assistant status: {status_text}"
    assert page.evaluate("() => Boolean(window.__nsweb && window.__nsweb.engine)")

    # 2. Run LIVE zero-key 360 audit on liebreichsoftware.com
    page.locator("#preset-liebreich").click()
    page.wait_for_function("() => document.querySelector('#res-ed25519')?.textContent?.includes('VALID')", timeout=25000)
    score_text = page.locator("#res-score").inner_text()
    ed_text = page.locator("#res-ed25519").inner_text()
    crypto_pill = page.locator("#crypto-verdict-pill").inner_text()
    print(f"LIVE AUDIT OK: score={score_text}, ed25519={ed_text}, crypto_pill={crypto_pill}")
    assert "VALID" in ed_text and "VALID" in crypto_pill

    page.screenshot(path=f"{out_dir}/00_hero_overview.png", full_page=False)
    page.locator("#workbench").scroll_into_view_if_needed()
    page.screenshot(path=f"{out_dir}/01_desktop_live_audit_verified.png", full_page=False)

    # 3. Interactive 1-Bit Tampering Demo
    page.locator("#tamper-crypto-btn").click()
    page.wait_for_function("() => document.querySelector('#crypto-verdict-pill')?.textContent?.includes('TAMPERED')", timeout=8000)
    print(f"1-BIT TAMPER TEST OK: pill={page.locator('#crypto-verdict-pill').inner_text()}")
    page.locator("#attestation").scroll_into_view_if_needed()
    page.screenshot(path=f"{out_dir}/02_ed25519_tamper_detected.png", full_page=False)

    page.locator("#restore-crypto-btn").click()
    page.wait_for_function("() => document.querySelector('#crypto-verdict-pill')?.textContent?.includes('VALID')", timeout=8000)

    # 4. Stage dossier + Seal irreversible ES256 Compliance Passport + Verify Seal
    page.locator("#stage-from-audit-btn").click()
    assert page.locator("#staged-domain").inner_text() == "liebreichsoftware.com"
    page.locator("#reviewer-name").fill("Elena Weber")
    page.locator("#review-purpose").fill("Q1 2027 NIS2 Supplier Audit")
    page.locator("#seal-passport-btn").click()
    page.wait_for_function("() => document.querySelector('#passport-count')?.textContent === '1'", timeout=8000)
    page.locator("#passport-ledger button", has_text="Verify ES256 Seal").first.click()
    page.wait_for_function("() => document.querySelector('#passport-ledger')?.textContent?.includes('Seal VALID (ES256)')", timeout=5000)
    print("PASSPORT SEAL & ES256 VERIFY OK")
    page.locator("#passports").scroll_into_view_if_needed()
    page.screenshot(path=f"{out_dir}/03_slydata_and_sealed_passport.png", full_page=False)

    # 5. Official Zero-Key Runtime UI Check: CRUSE + Consent Card + Custom Confirmation Dialog
    page.locator("#assistant").scroll_into_view_if_needed()
    page.evaluate("""async () => {
      const { renderPresentation } = await import("./runtime/ui.js");
      renderPresentation(document.querySelector("#ns-msgs"), {
        version: 1,
        components: [{
          kind: "info",
          id: "demo-info",
          title: "EUTrust Live Telemetry Summary",
          fields: {
            "Vendor": "liebreichsoftware.com",
            "GDPR / DSGVO": "100/100 (A+)",
            "WCAG / BFSG": "100/100 (A+)",
            "Ed25519 JWKS Proof": "VALID (verified in browser)",
            "sly_data Leaked": "0 bytes"
          }
        }]
      }, null);
      window.__consentPromise = window.__nsweb.engine.onConsent({
        kind: "network",
        peerLabel: "Pinned",
        peerOrigin: "kaushik-srinivasan.github.io",
        requestText: "Return vetting report and drift history for liebreichsoftware.com",
        est: { totalTokens: 210, costText: null }
      });
    }""")
    page.wait_for_selector("#ns-msgs .ns-consent", timeout=5000)
    page.screenshot(path=f"{out_dir}/04_agent_chat_cruse_and_consent_card.png", full_page=False)
    page.locator("#ns-msgs .ns-consent button", has_text="Decline").click()
    assert page.evaluate("() => window.__consentPromise") == "decline"

    page.evaluate("""() => {
      const v = Number(document.querySelector('#dossier-version-pill').textContent.replace(/[^0-9]/g, ''));
      window.__confirmPromise = window.__nsweb.engine.onActionConfirm([{
        action: "issue_compliance_passport",
        description: "",
        origin: location.origin,
        effect: "irreversible",
        arguments: {
          reviewerName: "Dr. Elena Weber",
          reviewPurpose: "NIS2 Board Sign-off",
          expectedVersion: v
        }
      }]);
    }""")
    page.wait_for_selector("dialog.assistant-review[open]", timeout=5000)
    page.screenshot(path=f"{out_dir}/05_irreversible_confirmation_dialog.png", full_page=False)
    page.locator("dialog.assistant-review button", has_text="Keep editing draft").click()
    assert page.evaluate("() => window.__confirmPromise") is False
    print("CRUSE, CONSENT CARD, AND IRREVERSIBLE DIALOG CHECKS OK")

    # 6. Live Open Agentic Web MVP 0.3 Probe check on a real peer (Pinned)
    page.locator("#preset-pinned").click()
    page.wait_for_function("() => document.querySelector('#res-oaw')?.textContent?.includes('Checks')", timeout=15000)
    oaw_text = page.locator("#res-oaw").inner_text()
    print(f"LIVE OAW MANIFEST PROBE OK (Pinned): {oaw_text}")
    assert "Checks" in oaw_text

    # 7. Mobile responsive check (390x844)
    mob_ctx = browser.new_context(viewport={"width": 390, "height": 844})
    mob = mob_ctx.new_page()
    mob.goto(url, wait_until="networkidle")
    mob.wait_for_selector("#agent-app.ns-composed-app", timeout=10000)
    overflow = mob.evaluate("() => document.documentElement.scrollWidth > window.innerWidth + 2")
    assert not overflow, "Mobile viewport has horizontal overflow!"
    mob.screenshot(path=f"{out_dir}/06_mobile_responsive.png", full_page=False)
    print("MOBILE RESPONSIVE CHECK OK (no horizontal overflow)")

    browser.close()

unexpected_console_errors = [
    msg for msg in console_errors
    if "agent-manifest.json" not in msg and "Failed to load resource: net::ERR_FAILED" not in msg
]
assert len(page_errors) == 0, f"Uncaught page errors: {page_errors}"
assert len(unexpected_console_errors) == 0, f"Unexpected console errors: {unexpected_console_errors}"
print("ALL PLAYWRIGHT HEADLESS CHROMIUM E2E CHECKS PASSED WITH 0 UNEXPECTED ERRORS!")
`;

  const py = spawn("python3", ["-c", pyScript], { stdio: "inherit" });
  const pyCode = await new Promise((resolve) => py.on("close", resolve));
  assert.equal(pyCode, 0, "Playwright E2E failed!");
} finally {
  stopServer();
}
