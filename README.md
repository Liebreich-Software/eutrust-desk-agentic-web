# EUTrust Desk — Open Agentic Web EU Compliance & Cryptographic Attestation Node

[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-blue.svg)](LICENSE)
[![Open Agentic Web](https://img.shields.io/badge/Open_Agentic_Web-MVP_Profile_0.3-16a34a.svg)](agent-manifest.json)
[![Tests](https://img.shields.io/badge/Tests-16%2F16_Unit_%2B_Crypto_%2B_Canary_PASS-22c55e.svg)](#2-run-official-validation--full-test-suite)
[![Partner Probe](https://img.shields.io/badge/check__partner.mjs-LIVE_HTTPS_OK-0ea5e9.svg)](https://liebreichsoftware.com/agentic/agent-manifest.json)

> **Open Agentic Web Challenge Submission** (MVP Profile 0.3 · Apache-2.0 · Zero Server-Side Agent Runtime)
> Built by [Liebreich Software](https://liebreichsoftware.com/)
>
> **Live Open Agentic Website:** https://liebreichsoftware.com/agentic/
> **Public Manifest & Network JSON:** [`agent-manifest.json`](https://liebreichsoftware.com/agentic/agent-manifest.json) · [`eutrust_desk.network.json`](https://liebreichsoftware.com/agentic/eutrust_desk.network.json) · [`agent-card.json`](https://liebreichsoftware.com/.well-known/agent-card.json)
> **Example Peer Network Path (self-hosted Neuro SAN):** `/eutrust_desk` (live manifest at [`https://liebreichsoftware.com/agentic/`](https://liebreichsoftware.com/agentic/))
> **Demo Video (`01:45`, `< 2:00` limit, Human-Narrated / 0% AI TTS):** `[INSERT PUBLIC YOUTUBE URL — 1080p Visual Master Ready]`

**EUTrust Desk** is an open-source **Open Agentic Website** that executes a **4-agent Neuro SAN network directly inside the visitor's browser** to verify any public vendor domain's real-world EU regulatory & technical trust posture — combining live browser-native web protocols, live **Ed25519-signed EU Compliance MCP engines**, browser-local **`sly_data` zero-leak policy gates**, hash-chained **Web Crypto ECDSA P-256 Compliance Passports**, and two-way cross-origin agent interoperability.

---

## Why EUTrust Desk Exists

On the emerging Open Agentic Web, autonomous browser agents discover, negotiate with, and send EU visitor data across independent business websites. Before a personal agent or an EU enterprise procurement/DPO team trusts a vendor domain, they need verifiable answers to real compliance questions:

- Does the vendor enforce **DMARC / SPF / CAA / DNSSEC / MTA-STS** and have a real, aged **ICANN RDAP** domain registration?
- Does its public website comply with **EU GDPR / German DSGVO & § 25 TDDDG** (zero pre-consent tracking cookies or remote Google Fonts IP leaks) and **WCAG 2.2 AA / European Accessibility Act (EAA) / German BFSG § 14**?
- Does it meet **NIS2 (EU 2022/2555)** & **EU DORA (Reg. 2022/2554)** supplier cyber hygiene and **§ 5 DDG Impressum / EU VIES VAT / GLEIF LEI** identity requirements?
- If the vendor itself publishes an Open Agentic Web manifest (`agent-manifest.json`), does it follow **MVP Profile 0.3** (`peer_policy: "closed"`, resolved `.network.json`, SHA-256 fingerprint)?
- Can you prove the compliance report wasn't altered by **even 1 bit**?

EUTrust Desk answers all of this **100% in the visitor's browser** — with a **Zero-Key Instant Workbench** for deterministic live checks, plus a **4-Agent Open Agentic Web Assistant** powered by the visitor's own LLM key (**Mozilla Otari**, **OpenRouter**, **OpenAI**, **Anthropic**, or self-hosted **Otari + Ollama**).

---

## Architecture: 4-Agent Neuro SAN Network (`eutrust_desk`)

```text
  Visitor Browser (Zero Server-Side Agent Runtime · Strict CSP + Trusted Types)
  ├── Zero-Key Instant Workbench (DoH + RDAP + OAW Probe + Live MCP + Ed25519)
  ├── Private sly_data Policy Vault (RAM-Only · 0 Bytes Leaked — Canary Tested)
  ├── Hash-Chained ES256 Compliance Passport Ledger (effect: "irreversible")
  └── Official Open Agentic Web Runtime (BYOK: Mozilla Otari / OpenRouter / OpenAI)
        └── eutrust_coordinator (Front Agent · CRUSE UI · Custom <dialog> Guard)
              ├── dns_rdap_inspector     ──▶ Cloudflare/Google DoH · ICANN RDAP · OAW MVP 0.3
              ├── eu_compliance_auditor  ──▶ Liebreich CORS MCP + Offline Ed25519 JWKS Verify
              └── agentic_peer_verifier  ──▶ Pinned & TrustDesk (Explicit Consent Cards)
  Cross-Origin Action Bridge (callerOrigins: ["*"]) ──▶ 4 Public Read-Only Verification Actions
```

| Agent | Role | Tools & External Reach |
| --- | --- | --- |
| **`eutrust_coordinator`** (Front Agent) | Orchestrates visitor requests, renders CRUSE UI (tables, info cards, charts, forms), stages dossiers (`website_stage_vendor_dossier`), and gates irreversible passport sealing (`website_issue_compliance_passport`) behind a custom `<dialog>` confirmation. | Local specialists (`dns_rdap_inspector`, `eu_compliance_auditor`, `agentic_peer_verifier`) + `website_*` actions + `render_cruse` |
| **`dns_rdap_inspector`** | Collects live open-protocol telemetry: Cloudflare/Google DNS-over-HTTPS (`SPF`, `DMARC`, `CAA`, `DNSSEC`, `MX`, `MTA-STS`, `TLS-RPT`), direct ICANN TLD RDAP registration age/registrar, and Open Agentic Web MVP 0.3 manifest & SHA-256 probing. | `website_audit_domain_trust`, `website_get_desk_state` |
| **`eu_compliance_auditor`** | Executes live EU regulatory audits across 7 frameworks (`NIS2/DORA`, `GDPR/DSGVO`, `WCAG/BFSG`, `Domain Security`, `§ 5 DDG Impressum`, `EU VIES VAT / GLEIF LEI`, `CISA KEV/EPSS CVE`) and verifies Ed25519 proofs client-side against `/.well-known/jwks.json`. | `website_run_eu_compliance_pillar`, `website_verify_ed25519_proof`, and live Streamable HTTP MCP `https://liebreichsoftware.com/api/v1/mcp` |
| **`agentic_peer_verifier`** | Consults independent Open Agentic Web peers behind explicit visitor consent cards (<=140 char requests, zero PII / zero `sly_data`). | `https://kaushik-srinivasan.github.io/pinned/pinned_index` (**Pinned**) and `https://ghea12.github.io/trustdesk/trustdesk` (**TrustDesk**) |

### Cryptographic & Privacy Guarantees

1. **Client-Side Web Crypto Ed25519 Verification (`js/crypto-verify.js`):**
   - Implements RFC-8785-compatible canonical JSON serialization matching `liebreich-attestation-v1\n<kid>\n<issuedAtIso>\n<payloadSha256>`.
   - Fetches `https://liebreichsoftware.com/.well-known/jwks.json` (CORS `*`) and verifies signatures in-browser via `crypto.subtle.verify("Ed25519", ...)`.
   - Includes a live **"Simulate 1-Bit Tampering"** button to prove fail-closed detection of both payload tampering and forged SHA-256 hashes.
2. **Strict `sly_data` Deny-by-Default Vault (`js/app.js`):**
   - Internal procurement data (deal value in EUR, internal vendor code, internal DPO email, criticality tier) stays strictly in tab memory and is never included in `get_desk_state`, tool results, dialogs, passports, or outbound HTTP/peer requests (`0 bytes leaked`, enforced by automated canary tests).
3. **Hash-Chained Web Crypto ECDSA P-256 Compliance Passports:**
   - Sealing a passport is marked `effect: "irreversible"` with an `expectedVersion` staleness guard and custom confirmation `<dialog>` (`Seal compliance passport` / `Keep editing draft`). Each sealed passport chains onto the previous passport's SHA-256 hash and exports as signed JSON or audit-ready Markdown.

---

## Visual Tour (Verified Live Chromium Screenshots)

| Hero & Architecture Overview | Live 360° Audit + Ed25519 `VALID` |
|---|---|
| ![Hero Overview](screenshots/00_hero_overview.png) | ![Live Audit Verified](screenshots/01_desktop_live_audit_verified.png) |

| Offline 1-Bit Ed25519 Tamper Rejection | Zero-Leak `sly_data` Vault & ES256 Passport |
|---|---|
| ![Ed25519 Tamper Detected](screenshots/02_ed25519_tamper_detected.png) | ![sly_data and Passport](screenshots/03_slydata_and_sealed_passport.png) |

| 4-Agent CRUSE UI & Peer Consent Card | Irreversible Passport `<dialog>` Guard |
|---|---|
| ![Agent Chat and Consent Card](screenshots/04_agent_chat_cruse_and_consent_card.png) | ![Irreversible Confirmation Dialog](screenshots/05_irreversible_confirmation_dialog.png) |

---

## Linked Sites & Cross-Origin Interoperability

### Calling Linked Open Agentic Web Peers
- **Pinned** (`https://kaushik-srinivasan.github.io/pinned/pinned_index`) — verifies published agent network lock files, reach grades, and drift history.
- **TrustDesk** (`https://ghea12.github.io/trustdesk/trustdesk`) — cross-checks an agentic website's page claims against its published network files.
- **Consent & Safety:** Before contacting either partner, the browser displays a consent card naming the partner's label, host, and the first 140 characters of the request. Selecting **Always allow** covers that host until the page reloads. Agents are instructed never to include personal names, emails, phone numbers, or private `sly_data` in partner requests; the visitor verifies the exact request text on the card. Each partner network runs in this browser on the visitor's own LLM key, using only the read actions that partner's bridge shares, and costs more tokens than the card's request-only estimate.

### Callable by Any Other Open Agentic Website (`callerOrigins: ["*"]`)
- **Network URL (when self-hosted):** `https://<your-host>/eutrust_desk` (local check: `http://127.0.0.1:8080/eutrust_desk`; public static manifest: [`https://liebreichsoftware.com/agentic/`](https://liebreichsoftware.com/agentic/))
- **Shared Bridge Actions (`bridge/bridge-actions.js`):** Exposes **4 strictly read-only** public actions to every Open Agentic Website (`callerOrigins: ["*"]`):
  1. `get_desk_state` — supported EU frameworks, public verification links, and UTC date
  2. `audit_domain_trust` — live browser DoH + RDAP + Open Agentic Web MVP 0.3 probe
  3. `run_eu_compliance_pillar` — live Liebreich EU Compliance MCP + in-browser Ed25519 verification
  4. `verify_ed25519_proof` — offline Web Crypto Ed25519 attestation verifier
- **Zero shared writes:** Dossier staging (`write`) and passport sealing (`irreversible`) remain `local-only` on EUTrust Desk's own page.

### Community Reusable Drop-In Guard (`sdk/eutrust-guard.mjs`)
Any Open Agentic Website can screen a vendor domain in 2 lines with zero dependencies:
```js
import { screenVendorForAgent } from "./sdk/eutrust-guard.mjs";

const verdict = await screenVendorForAgent(
  "liebreichsoftware.com",
  { criticalityTier: "IMPORTANT_NIS2", minScore: 75, requireDmarcEnforced: true },
  { includeNis2Mcp: true }
);
// => { decision: "ALLOW", score: 88, ed25519Verified: true, privateSlyDataBytesSent: 0 }
```

---

## Quick Start & Local Verification (Node.js 22+)

### 1. Run Locally (with CORS headers for cross-origin interop)
Using the official `serve_site.mjs` from `cognizant-ai-labs/agentic-web`:
```shell
node /path/to/agentic-web/skills/agentify-website/scripts/serve_site.mjs . --port 8080 --open-as 127.0.0.1
```
Open `http://127.0.0.1:8080/`.
- **Zero-Key Workbench:** Click any preset (e.g. `liebreichsoftware.com (360°)`) to run live DoH + RDAP + OAW + Liebreich EU MCP + browser Ed25519 verification immediately with no API key.
- **4-Agent Chat (BYOK / Mozilla Otari):** Scroll to **5. Ask EUTrust Desk**, open **⚙ AI model settings**, click **Connect with Otari** (or paste an `otk_` / `otk_v1_eu_` key, or **Connect with OpenRouter**), and click **Save and start**.
- **Important Data & Local Key Note:** The assistant sends your chat messages and the public audit data it reads to the LLM provider you select (never private `sly_data` vault fields). On `127.0.0.1` / `localhost`, the official runtime mirrors saved keys into a local host cookie; use a low-spending-limit key for local testing, then click **Delete setup** under **Advanced settings (optional)** and close the tab when finished.

### 2. Run Official Validation & Full Test Suite
```shell
# 1. Official Open Agentic Web network compiler & conformance check (0 errors, 0 warnings)
node /path/to/agentic-web/skills/agentify-website/scripts/build_network.mjs eutrust_desk.hocon --manifest agent-manifest.json --check

# 2. Unit, runtime integration, Ed25519 negative-control, and sly_data zero-leak tests
node --test "tests/*.test.mjs"

# 3. Official cross-origin partner probe (while served on :8080)
node /path/to/agentic-web/skills/agentify-website/scripts/check_partner.mjs http://127.0.0.1:8080/eutrust_desk

# 4. Headless Chromium Playwright E2E + visual screenshots
node tests/e2e_playwright.mjs
```

---

## Project Layout

```text
.
├── index.html                        # Accessible UI + zero-key workbench + official #agent-app mount
├── styles.css                        # Zero-CDN-font responsive styles + WCAG 2.2 AA + modal dialog rules
├── favicon.svg                       # Custom SVG brand mark
├── eutrust_desk.hocon                # Canonical 4-agent Neuro SAN network source of truth
├── eutrust_desk.network.json         # Compiled portable JSON network (generated by build_network.mjs)
├── agent-manifest.json               # Public Open Agentic Web MVP 0.3 site manifest
├── links.json                        # Default peer-network bindings
├── agent-mcp.json                    # Generated MCP discovery metadata
├── .well-known/
│   ├── nsdeploy.json                 # Generated linking discovery file
│   ├── nsdeploy-agent.json           # Generated agent MCP discovery file
│   └── agent-card.json               # A2A Agent Card for external discovery
├── site.js                           # Runtime boot, custom irreversible confirmation dialog & consent focus
├── site-actions.js                   # 6 local-only website_* tool registrations
├── js/
│   ├── app.js                        # Shared App.page state, UI bindings, version counter, sly_data vault
│   ├── frameworks.js                 # 7 EU compliance frameworks, strict validators, local policy gate
│   ├── crypto-verify.js              # Web Crypto Ed25519 JWKS verifier + ES256 hash-chained passports
│   └── live-protocols.js             # Cloudflare/Google DoH, ICANN RDAP, OAW probe, Liebreich MCP client
├── bridge/
│   ├── action-bridge.html            # Generated cross-origin hidden-iframe bridge
│   ├── agent-manifest.json           # Generated bridge manifest
│   └── bridge-actions.js             # 4 public read-only actions shared with callerOrigins: ["*"]
├── sdk/
│   └── eutrust-guard.mjs             # 2-line community drop-in vendor compliance guard
├── runtime/                          # Unchanged official Open Agentic Web browser runtime (Apache-2.0)
├── deploy/
│   └── nginx-agentic-snippet.conf    # Production Nginx subpath config for liebreichsoftware.com/agentic/
├── _headers                          # Netlify / Cloudflare Pages CORS + sandbox CSP headers
├── vercel.json                       # Vercel CORS + sandbox CSP headers
├── .htaccess                         # Apache CORS + sandbox CSP headers
├── tests/                            # Official runtime tests, crypto negative controls & Playwright E2E
├── screenshots/                      # Verified Chromium desktop & mobile screenshots
├── DEVPOST_SUBMISSION.md             # Ready-to-submit Devpost narrative, checklist & <2 min video script
└── LICENSE                           # Apache License 2.0
```

---

## Production Static Hosting Headers

Serve over **HTTPS** with:
- `Access-Control-Allow-Origin: *` and `Cross-Origin-Resource-Policy: cross-origin` on `agent-manifest.json`, `eutrust_desk.network.json`, `links.json`, `agent-mcp.json`, `.well-known/nsdeploy.json`, `.well-known/nsdeploy-agent.json`, and `.well-known/agent-card.json`.
- **No** `X-Frame-Options` or `frame-ancestors 'none'` on `bridge/` (peer sites load `bridge/action-bridge.html` in a hidden iframe).
- `Content-Security-Policy: default-src 'none'; script-src blob:; connect-src 'none'; worker-src 'none'` on `runtime/sandbox-worker.js`.
- See `deploy/nginx-agentic-snippet.conf`, `_headers`, `vercel.json`, and `.htaccess`.

## License

Licensed under the **Apache License 2.0** (`LICENSE`). Uses the official Open Agentic Web browser runtime (Apache-2.0).
