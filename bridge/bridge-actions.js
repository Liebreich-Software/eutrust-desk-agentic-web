// Public read-only EU compliance & Web Crypto verification actions shared with EVERY
// Open Agentic Website on the web via the hidden action bridge iframe (`callerOrigins: ["*"]`).
// Strictly read-only: NEVER imports page UI code, NEVER reads visitor state, NEVER shares writes.

import {
  EU_FRAMEWORKS,
  PARTNER_DIRECTORY,
  PILLAR_IDS,
  PUBLIC_LINKS,
  currentDateFacts,
} from "../js/frameworks.js";
import { verifyLiebreichAttestation } from "../js/crypto-verify.js";
import { auditDomainTrust, runEuCompliancePillar } from "../js/live-protocols.js";

class BridgeActions {
  // Public read-only verification services return only public protocol telemetry and public
  // catalog facts, so any Open Agentic Website on the web can call them.
  static EVERY_SITE = ["*"];

  static registerActions(actions) {
    actions.register(BridgeActions.getDeskStateAction());
    actions.register(BridgeActions.auditDomainTrustAction());
    actions.register(BridgeActions.runEuCompliancePillarAction());
    actions.register(BridgeActions.verifyEd25519ProofAction());
  }

  static getDeskStateAction() {
    return {
      name: "get_desk_state",
      description: "Read EUTrust Desk's supported EU compliance frameworks, public verification links, linked peers, and today's UTC date. Changes nothing.",
      effect: "read",
      availability: "bridge",
      callerOrigins: BridgeActions.EVERY_SITE,
      inputSchema: {
        type: "object",
        properties: {},
        additionalProperties: false,
      },
      execute: () => ({
        ...currentDateFacts(),
        scopeNote: "Public read-only EU compliance & web trust verification bridge. Not supported: legal representation, penetration testing, private-network scanning, or contract signing.",
        supportedFrameworks: EU_FRAMEWORKS.map((f) => ({
          id: f.id,
          name: f.name,
          citation: f.citation,
          inputKind: f.inputKind,
          ed25519Signed: f.ed25519Signed,
        })),
        linkedPeers: PARTNER_DIRECTORY.map((p) => ({
          id: p.id,
          name: p.name,
          pageUrl: p.pageUrl,
          role: p.role,
        })),
        links: PUBLIC_LINKS,
      }),
    };
  }

  static auditDomainTrustAction() {
    return {
      name: "audit_domain_trust",
      description: "Run live browser DNS-over-HTTPS (SPF, DMARC, CAA, DNSSEC, MTA-STS), ICANN RDAP age/registrar, and optional Open Agentic Web MVP 0.3 manifest probe for any public vendor domain. Read-only.",
      effect: "read",
      availability: "bridge",
      callerOrigins: BridgeActions.EVERY_SITE,
      inputSchema: {
        type: "object",
        additionalProperties: false,
        required: ["domain"],
        properties: {
          domain: {
            type: "string",
            minLength: 3,
            maxLength: 253,
            description: "Public vendor domain or HTTPS URL.",
          },
          includeOawProbe: {
            type: "boolean",
            default: true,
            description: "Set true to also probe agent-manifest.json and compute its SHA-256 fingerprint.",
          },
        },
      },
      execute: (args) => auditDomainTrust({
        domain: args.domain,
        includeOawProbe: args.includeOawProbe !== false,
      }),
    };
  }

  static runEuCompliancePillarAction() {
    return {
      name: "run_eu_compliance_pillar",
      description: "Run one live EU compliance pillar via Liebreich Live MCP (nis2, dsgvo, bfsg, domain, impressum, vat_lei, or cve) and verify any attached Ed25519 proof in browser against /.well-known/jwks.json. Read-only.",
      effect: "read",
      availability: "bridge",
      callerOrigins: BridgeActions.EVERY_SITE,
      inputSchema: {
        type: "object",
        additionalProperties: false,
        required: ["pillar", "target"],
        properties: {
          pillar: {
            type: "string",
            enum: [...PILLAR_IDS],
            description: "EU compliance pillar ID.",
          },
          target: {
            type: "string",
            minLength: 3,
            maxLength: 253,
            description: "Public domain/URL, EU VAT ID, 20-char LEI, or CVE ID matching the pillar.",
          },
        },
      },
      execute: async (args) => {
        const res = await runEuCompliancePillar(args.pillar, args.target);
        if (!res.ok) return res;
        const { rawReport, ...compact } = res;
        return {
          ...compact,
          hasEd25519Proof: Boolean(rawReport?.proof),
          proofKid: rawReport?.proof?.kid || null,
          proofSha256: rawReport?.proof?.payloadSha256 || null,
        };
      },
    };
  }

  static verifyEd25519ProofAction() {
    return {
      name: "verify_ed25519_proof",
      description: "Verify a Liebreich Ed25519-signed JSON compliance report client-side against /.well-known/jwks.json (detects 1-bit tampering). Read-only.",
      effect: "read",
      availability: "bridge",
      callerOrigins: BridgeActions.EVERY_SITE,
      inputSchema: {
        type: "object",
        additionalProperties: false,
        required: ["reportJson"],
        properties: {
          reportJson: {
            type: "string",
            minLength: 20,
            maxLength: 48000,
            description: "JSON string of the signed report containing a proof object.",
          },
        },
      },
      execute: (args) => verifyLiebreichAttestation(args.reportJson),
    };
  }
}

export const registerActions = BridgeActions.registerActions;
