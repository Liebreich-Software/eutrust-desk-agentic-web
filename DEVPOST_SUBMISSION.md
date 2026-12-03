# Devpost Submission Pack — EUTrust Desk (Open Agentic Web Challenge)

> **Challenge:** Open Agentic Web Challenge (`https://cognizant-agenticweb.devpost.com/`)
> **Deadline:** January 11, 2027 (16:00 UTC)
> **License:** Apache-2.0 (100% Open Source)
> **Spec Conformance:** Worldwide Agentic Web MVP Profile 0.3 (`cognizant-ai-labs/agentic-web`)

---

## 1. Devpost Form Fields (Copy-Paste Ready)

### Project Name
**EUTrust Desk — Cryptographically-Attested EU Compliance & Web-Trust Agentic Node**

### Tagline (<= 140 chars)
4-agent browser compliance desk: live EU NIS2/GDPR/BFSG, DoH/RDAP, WebCrypto Ed25519 verification, sly_data vault & open peer bridge.

### Public Links (All Live & Verified HTTPS 200)
- **Live Open Agentic Website:** `https://liebreichsoftware.com/agentic/`
- **Public Agent Manifest:** `https://liebreichsoftware.com/agentic/agent-manifest.json`
- **Public Network JSON:** `https://liebreichsoftware.com/agentic/eutrust_desk.network.json`
- **A2A Agent Card:** `https://liebreichsoftware.com/agentic/.well-known/agent-card.json`
- **Callable Network URL (for peer agents):** `https://liebreichsoftware.com/agentic/eutrust_desk`
- **Open-Source GitHub Repository (Apache-2.0):** `https://github.com/Liebreich-Software/eutrust-desk-agentic-web`
- **Demo Video (YouTube, Public, `< 2:00`, HUMAN-NARRATED / 0% AI TTS):** `[INSERT PUBLIC YOUTUBE URL — 01:45 Silent Visual Master Ready]`

---

## 2. Project Story (Markdown for Devpost Description)

### Inspiration: The Missing Trust Layer of the Open Agentic Web
As autonomous browser agents begin discovering and transacting across independent websites on the Open Agentic Web, every European enterprise, DPO, and personal agent faces an asymmetric risk: **how do you verify whether a vendor website is legally compliant and cryptographically trustworthy BEFORE sending EU visitor data or authorizing a transaction?**

Traditional B2B compliance suites lock checks behind €500+/month SaaS dashboards and opaque PDFs. Meanwhile, naive agent demos invent compliance verdicts in LLM prose without primary-source evidence or tamper-proof receipts.

**EUTrust Desk** turns real-world European regulatory and web-protocol verification into a **100% open-source, browser-executed Open Agentic Website** that both humans and **any peer AI agent on the web** can call.

### What It Does
1. **Zero-Key Live EU Trust & Protocol Workbench (Instant Verification):**
   Runs directly in the browser with **no API key needed**:
   - **Live Cloudflare DNS-over-HTTPS** (with automatic Google DoH fallback): SPF, DMARC, CAA, DNSSEC (`AD`), MX, MTA-STS, TLS-RPT.
   - **Live Authoritative ICANN TLD RDAP**: registrar, registration date, domain age in days, EPP transfer locks.
   - **Live Open Agentic Web MVP 0.3 Probe**: checks target `agent-manifest.json`, resolved `.network.json`, `peer_policy`, `allowed_peers`, action bridge, and computes a **Web Crypto SHA-256 fingerprint**.
   - **Live EU Compliance Pillars via CORS-Enabled Streamable HTTP MCP** (`https://liebreichsoftware.com/api/v1/mcp`, zero-auth free tier):
     - **NIS2 (EU 2022/2555) & EU DORA (Reg. 2022/2554)** 4-layer supplier KYB
     - **GDPR / German DSGVO & § 25 TDDDG** pre-consent cookies, remote Google Fonts IP leaks & eager trackers
     - **WCAG 2.2 AA / European Accessibility Act (EAA) / German BFSG § 14** 26-rule accessibility audit
     - **Domain Security & 89-rule Tech Stack**, **§ 5 DDG DACH Impressum**, **Official EU VIES VAT & GLEIF LEI**, and **CISA KEV / FIRST EPSS CVE Patch SLA Triage**.
2. **Client-Side Web Crypto Ed25519 Attestation Verifier + 1-Bit Tamper Simulator:**
   Every Liebreich compliance report carries an **Ed25519 cryptographic signature** (`liebreich-attestation-v1`). EUTrust Desk fetches `https://liebreichsoftware.com/.well-known/jwks.json` directly in the browser, performs RFC-8785-compatible JSON canonicalization, and verifies the Ed25519 signature offline using `crypto.subtle.verify("Ed25519", ...)`. Visitors and judges can click **"Simulate 1-Bit Tampering"** to flip a single score digit and watch fail-closed cryptographic verification reject it in real time (`TAMPERED`).
3. **Strict Browser-Local `sly_data` Procurement Policy Vault (0 Bytes Leaked):**
   EU procurement officers and DPOs configure confidential internal thresholds (criticality tier under NIS2/DORA, internal contract value in EUR, internal vendor code, internal DPO email) strictly in tab RAM. The deterministic local gate computes `APPROVED` / `CONDITIONAL` / `BLOCKED` inside the browser while guaranteeing **0 bytes of private `sly_data`** ever reach external APIs, peer agent sites, or LLM prompts (verified by automated canary leak tests).
4. **4-Agent Neuro SAN Network Executed in the Browser (MVP Profile 0.3):**
   - `eutrust_coordinator` (Front Agent): orchestrates visitor workflows, renders CRUSE generative UI components, stages dossiers (`effect: "write"`), and seals irreversible hash-chained **ECDSA P-256 Compliance Passports** (`effect: "irreversible"`, `expectedVersion` guard + custom accessible `<dialog>` confirmation).
   - `dns_rdap_inspector`: handles live open web protocol telemetry (DoH, RDAP, OAW probe).
   - `eu_compliance_auditor`: handles live Liebreich Streamable HTTP MCP pillars and client-side Ed25519 verification.
   - `agentic_peer_verifier`: consults live linked Open Agentic Web peers **Pinned** (`https://kaushik-srinivasan.github.io/pinned/pinned_index`) and **TrustDesk** (`https://ghea12.github.io/trustdesk/trustdesk`) strictly behind explicit visitor consent cards (`peer_policy.mode: "closed"`).
5. **Reusable Community Infrastructure:**
   - **Public Cross-Origin Action Bridge (`callerOrigins: ["*"]`):** Exposes 4 strictly read-only verification actions (`get_desk_state`, `audit_domain_trust`, `run_eu_compliance_pillar`, `verify_ed25519_proof`) so *any* Open Agentic Website can verify a vendor's EU compliance before sending visitor data.
   - **2-Line Drop-In SDK (`sdk/eutrust-guard.mjs`):** Zero-dependency Apache-2.0 ESM module (`screenVendorForAgent(domain, policy)`) returning deterministic `ALLOW` / `CAUTION` / `BLOCK` verdicts.

### How We Built It
- **100% Spec-Compliant Static Bundle:** Uses the unchanged official Open Agentic Web browser runtime (`runtime/`), canonical `eutrust_desk.hocon` compiled via official `build_network.mjs` into `eutrust_desk.network.json`, `agent-manifest.json`, `links.json`, `.well-known/nsdeploy.json`, `.well-known/nsdeploy-agent.json`, `.well-known/agent-card.json` (A2A), and `bridge/action-bridge.html` + `bridge/bridge-actions.js`.
- **Pluggable Inference (BYOK + Mozilla Otari):** Configured for hosted **Mozilla Otari** (`https://api.otari.ai/api/v1`, `alibaba/qwen3.8-flash`) with OAuth PKCE **Connect with Otari** (including automatic EU `otk_v1_eu_` gateway routing), **Connect with OpenRouter**, OpenAI, Anthropic, and self-hosted Otari + Ollama.
- **Zero External Scripts or Fonts:** Guarantees strict CSP compatibility, Trusted Types (`agentify-website`), 100/100 GDPR/DSGVO hygiene (zero Google Fonts leaks), and protects visitors' BYOK API keys from third-party script exposure.

### Verification & Testing Evidence
- `build_network.mjs --check`: **0 errors, 0 warnings** (4 agents, all under 5,000 instruction chars).
- `node --test "tests/*.test.mjs"`: **16/16 passing** — including runtime `ScriptedModel` integration (`12,594 / 16,000` char call budget), live Ed25519 JWKS verification + 3 cryptographic negative controls (1-bit tamper, forged SHA-256 hash, unknown `kid`), `expectedVersion` staleness refusal, and `sly_data` canary zero-leak audit.
- `check_partner.mjs`: **OK** — verified all 7 public CORS endpoints, action bridge, and peer contracts.
- Headless Chromium Playwright E2E (`tests/e2e_playwright.mjs`): **0 console errors, 0 uncaught exceptions**, verified live 360° audit, 1-bit Ed25519 tamper detection, ES256 passport sealing & verification, CRUSE rendering, Pinned consent card, custom confirmation `<dialog>`, and zero horizontal overflow on mobile (`390×844`).

---

## 3. Mozilla Otari Feedback (Optional Devpost Field)
- **Otari Account Email:** `[INSERT YOUR OTARI.AI EMAIL]`
- **Developer Feedback on Otari:**
  - *What worked well:* Hosted Otari's browser CORS support and PKCE OAuth (`Connect with Otari`) let static Open Agentic Websites offer zero-copy BYOK setup with built-in spending caps, and `alibaba/qwen3.8-flash` handles multi-agent tool calls cleanly.
  - *Friction & suggestions:* (1) The EU vs. US regional gateway split (`otk_v1_eu_` returning HTTP 421 on `api.otari.ai` instead of auto-routing or providing a CORS-readable region hint) trips up first-time EU developers if their runtime doesn't inspect key prefixes; (2) Returning a clearer JSON error body with `Access-Control-Allow-Origin` on `/v1` vs `/api/v1` 404s would save debugging time when browsers report missing-CORS errors.

---

## 4. Demo Video Script (< 2 Minutes, HUMAN-NARRATED!)

> **CRITICAL DISQUALIFICATION RULE:** Devpost rules explicitly state the demo video must be **under 2 minutes**, uploaded publicly on YouTube, show the project running live in a real web browser, and be **narrated personally by the entrant (AI-generated voiceovers are NOT permitted!)**.

| Time | Screen Action | Spoken Narration (Real Human Voice, ~105 sec total) |
| --- | --- | --- |
| `0:00–0:15` | Open live `https://liebreichsoftware.com/agentic/` in Chrome. Show hero badges & architecture strip. | "Hi, I'm [Name] from Liebreich Software, and this is **EUTrust Desk** — an open-source Open Agentic Website that verifies live European regulatory compliance and cryptographic trust directly in your browser." |
| `0:15–0:38` | Click preset `liebreichsoftware.com (360°)` in Section 1. Show live score (`83/100`), live table rows (Cloudflare DoH, RDAP, GDPR 100/100, WCAG/BFSG 100/100, NIS2/DORA), and `VALID (Ed25519)`. | "With zero AI key required, EUTrust Desk queries Cloudflare DNS-over-HTTPS, ICANN RDAP, Open Agentic Web manifests, and our live CORS-enabled EU Compliance MCP server — checking GDPR, WCAG/BFSG accessibility, and NIS2 supplier hygiene in parallel." |
| `0:38–0:58` | Scroll to Section 2. Point to `CRYPTOGRAPHICALLY VALID` and `kid`. Click **Simulate 1-Bit Tampering** -> crimson `TAMPERED` pill + mismatched SHA-256 hashes. Click **Restore Authentic Signed Report**. | "Every compliance report carries an Ed25519 signature verified offline in your browser against our public JWKS. Watch what happens when we simulate 1-bit tampering: Web Crypto immediately catches the hash mismatch and fails closed as TAMPERED." |
| `0:58–1:18` | Scroll to Section 3 (`sly_data` vault + Egress Monitor showing `0 B` leaked) and Section 4. Click **Stage into Compliance Dossier**, enter reviewer & purpose, click **Seal Compliance Passport (ES256)** -> click **Verify ES256 Seal**. | "Confidential procurement fields like contract value and DPO email stay strictly inside browser-local `sly_data` — zero bytes ever leave the tab. Sealing a dossier generates a hash-chained ECDSA P-256 Compliance Passport downloadable as JSON or Markdown." |
| `1:18–1:42` | Scroll to Section 5 (4-Agent Assistant). Expand **⚙ AI model settings** (show Mozilla Otari / OpenRouter BYOK). Send a query or show live multi-agent handoff, CRUSE summary, **Pinned** consent card, and custom irreversible confirmation dialog. | "Under the hood, four Neuro SAN agents run in the official Open Agentic Web browser runtime on the visitor's own Mozilla Otari or OpenRouter key — delegating to live peers **Pinned** and **TrustDesk** behind explicit consent cards, while any other agentic website can call our four public verification actions through our cross-origin bridge or two-line SDK." |
| `1:42–1:50` | Briefly flash `agent-manifest.json` & GitHub repo link. | "Everything is Apache-2.0 open source, MVP Profile 0.3 verified, and live today. Thank you!" |

---

## 5. Official Directory PR Snippet (`cognizant-ai-labs/agentic-web/docs/agentic_websites.md`)

Once deployed on `https://liebreichsoftware.com/agentic/`, submit a pull request adding this row to `docs/agentic_websites.md` so other challenge participants and directories (Agent Atlas, Gatehouse, Pinned, Rayo) discover and call EUTrust Desk:

```markdown
|https://liebreichsoftware.com/agentic/|EUTrust Desk|Verifies any public vendor domain across live DNS-over-HTTPS, ICANN RDAP, Open Agentic Web MVP 0.3 manifests, and Ed25519-signed EU compliance pillars (NIS2/DORA, GDPR/DSGVO & § 25 TDDDG, WCAG 2.2 AA / BFSG § 14, § 5 DDG Impressum, EU VIES VAT/GLEIF LEI, CISA KEV/EPSS CVE) directly in the browser with 1-bit Web Crypto tamper detection, local-only `sly_data` policy gates, and ES256 hash-chained Compliance Passports (zero-key workbench + BYOK/Otari 4-agent Neuro SAN network). Calls Pinned and TrustDesk after consent cards; callable by any site via its read-only action bridge (`callerOrigins: ["*"]`) and drop-in `sdk/eutrust-guard.mjs`.| Liebreich Software | [Link](https://liebreichsoftware.com/agentic/eutrust_desk.network.json) |
```

---

## 6. Pre-Submission Checklist
- [x] Copy static folder to `/var/www/liebreich-web/agentic/` and enable `deploy/nginx-agentic-snippet.conf` (incl. `application/javascript mjs;` MIME type — live HTTP 200 verified in Chromium with 0 page errors)
- [x] Run `node skills/agentify-website/scripts/check_partner.mjs https://liebreichsoftware.com/agentic/eutrust_desk` (`OK: can be called from other sites`, all 7 endpoints HTTP 200 over HTTPS!)
- [x] Push folder to public GitHub repository (`https://github.com/Liebreich-Software/eutrust-desk-agentic-web`, `Apache-2.0` license verified)
- [ ] Optional Community Visibility: Submit prepared PR on `cognizant-ai-labs/agentic-web` adding EUTrust Desk to `docs/agentic_websites.md` (see `deploy/oaw_directory_pr/`)
- [ ] Record `<2:00` **human-narrated** voiceover over `eutrust_desk_visual_master_1080p.mp4` (`01:45`, 0% AI TTS!), upload public YouTube video, and attach screenshots from `screenshots/`
- [ ] Submit on `https://cognizant-agenticweb.devpost.com/` before **January 11, 2027 (16:00 UTC)**
