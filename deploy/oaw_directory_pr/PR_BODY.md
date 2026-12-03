Adds **EUTrust Desk** (`https://liebreichsoftware.com/agentic/`) to `docs/agentic_websites.md`.

- **What it does:** Verifies any public vendor domain directly in the visitor's browser across live Cloudflare/Google DNS-over-HTTPS, ICANN RDAP, Open Agentic Web MVP 0.3 manifests, and live Ed25519-signed EU compliance pillars (NIS2/DORA, GDPR/DSGVO & § 25 TDDDG, WCAG 2.2 AA / BFSG § 14, § 5 DDG Impressum, EU VIES VAT/GLEIF LEI, CISA KEV/EPSS CVE) — with offline Web Crypto Ed25519 1-bit tamper detection, browser-local deny-by-default `sly_data` policy gates (`0 bytes leaked`), and hash-chained ES256 Compliance Passports (`effect: "irreversible"` behind a custom `<dialog>` + `expectedVersion` guard).
- **Cross-origin interoperability:** Calls **Pinned** and **TrustDesk** behind explicit visitor consent cards (`peer_policy.mode: "closed"`), and shares 4 strictly read-only verification actions (`get_desk_state`, `audit_domain_trust`, `run_eu_compliance_pillar`, `verify_ed25519_proof`) with every site (`callerOrigins: ["*"]`) via `bridge/action-bridge.html` plus a 2-line zero-dependency SDK (`sdk/eutrust-guard.mjs`).
- **Verification:**
  - `scripts/build_network.mjs eutrust_desk.hocon --manifest agent-manifest.json --check` → `OK` (4 agents, 0 errors, 0 warnings).
  - `scripts/check_partner.mjs https://liebreichsoftware.com/agentic/eutrust_desk` → `OK: https://liebreichsoftware.com/agentic/eutrust_desk can be called from other sites` (all 7 CORS/bridge endpoints HTTP 200 over HTTPS).
  - `node --test "tests/*.test.mjs"` → `16/16 PASS` (incl. `ScriptedModel` runtime integration, Ed25519 negative controls, and `sly_data` canary zero-leak audit).

- **Live Website:** https://liebreichsoftware.com/agentic/
- **Network JSON:** https://liebreichsoftware.com/agentic/eutrust_desk.network.json
- **Source Code (Apache-2.0):** https://github.com/Liebreich-Software/eutrust-desk-agentic-web

We are participating in the **Open Agentic Web Challenge**.
