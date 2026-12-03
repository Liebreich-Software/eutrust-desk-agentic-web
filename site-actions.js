// Registers EUTrust Desk's browser-local site actions with the Open Agentic Web runtime.
// Imports `./js/app.js` by the exact same module URL index.html loads, sharing one page state.

import { App } from "./js/app.js";
import { PILLAR_IDS, RISK_VERDICTS } from "./js/frameworks.js";
import { verifyLiebreichAttestation } from "./js/crypto-verify.js";
import { auditDomainTrust, runEuCompliancePillar } from "./js/live-protocols.js";

class SiteActions {
  static registerActions(actions) {
    actions.register(SiteActions.getDeskStateAction());
    actions.register(SiteActions.auditDomainTrustAction());
    actions.register(SiteActions.runEuCompliancePillarAction());
    actions.register(SiteActions.verifyEd25519ProofAction());
    actions.register(SiteActions.stageVendorDossierAction());
    actions.register(SiteActions.issueCompliancePassportAction());
  }

  static getDeskStateAction() {
    return {
      name: "get_desk_state",
      description: "Read supported EU frameworks, public partner links, today's UTC date, non-private policy summary, staged dossier, current version, and latest sealed passport. Changes nothing. Call before answering about site state or links, and again in each turn that needs current version.",
      effect: "read",
      inputSchema: {
        type: "object",
        properties: {},
        additionalProperties: false,
      },
      execute: () => App.page.getState(),
    };
  }

  static auditDomainTrustAction() {
    return {
      name: "audit_domain_trust",
      description: "Run live browser DNS-over-HTTPS (SPF, DMARC, CAA, DNSSEC, MTA-STS), ICANN RDAP age/registrar, and optional Open Agentic Web MVP 0.3 manifest probe for a public domain. Changes nothing on the page.",
      effect: "read",
      inputSchema: {
        type: "object",
        additionalProperties: false,
        required: ["domain"],
        properties: {
          domain: {
            type: "string",
            minLength: 3,
            maxLength: 253,
            description: "Public vendor domain or HTTPS URL (no localhost or private IPs).",
          },
          includeOawProbe: {
            type: "boolean",
            default: true,
            description: "Set true to also fetch agent-manifest.json and compute its SHA-256 fingerprint.",
          },
        },
      },
      execute: async (args) => {
        const res = await auditDomainTrust({
          domain: args.domain,
          includeOawProbe: args.includeOawProbe !== false,
        });
        return res;
      },
    };
  }

  static runEuCompliancePillarAction() {
    return {
      name: "run_eu_compliance_pillar",
      description: "Run one live EU compliance pillar via Liebreich Live MCP (nis2, dsgvo, bfsg, domain, impressum, vat_lei, or cve) and verify any attached Ed25519 proof in browser against JWKS. Changes nothing on the page.",
      effect: "read",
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
        // Trim rawReport to keep receipt well below the 64 KB action limit.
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
      description: "Verify a Liebreich Ed25519-signed JSON compliance report in the browser against /.well-known/jwks.json (detects 1-bit tampering). Changes nothing on the page.",
      effect: "read",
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
      execute: async (args) => verifyLiebreichAttestation(args.reportJson),
    };
  }

  static stageVendorDossierAction() {
    return {
      name: "stage_vendor_dossier",
      description: "Call it only when the visitor asks. Stage or update the visible EU vendor compliance dossier on this page with verified findings and increment the dossier version. Evaluates local policy thresholds without disclosing private sly_data. Does not seal a passport.",
      effect: "write",
      inputSchema: {
        type: "object",
        additionalProperties: false,
        required: ["domain", "euFrameworkScope", "riskVerdict", "overallScore"],
        properties: {
          domain: {
            type: "string",
            minLength: 3,
            maxLength: 253,
            description: "Verified public vendor domain.",
          },
          euFrameworkScope: {
            type: "string",
            minLength: 3,
            maxLength: 160,
            description: "Frameworks verified, e.g. 'DoH + RDAP + GDPR/DSGVO + WCAG/BFSG'.",
          },
          riskVerdict: {
            type: "string",
            enum: [...RISK_VERDICTS],
            description: "Risk verdict grounded in live tool results.",
          },
          overallScore: {
            type: "integer",
            minimum: 0,
            maximum: 100,
            description: "Grounded 0-100 score from live audit results.",
          },
          summaryNotes: {
            type: "string",
            maxLength: 400,
            description: "Short grounded summary of key findings (no private sly_data).",
          },
        },
      },
      execute: (args) => App.page.stageVendorDossier(args),
    };
  }

  static issueCompliancePassportAction() {
    return {
      name: "issue_compliance_passport",
      description: "Seal the staged compliance dossier into an irreversible ECDSA P-256 hash-chained Compliance Passport. First ask the visitor for reviewerName and reviewPurpose. In the turn you call it, first call website_get_desk_state and wait for its result: this needs its current version, and results from earlier turns are not kept. The browser asks the visitor to confirm.",
      effect: "irreversible",
      inputSchema: {
        type: "object",
        additionalProperties: false,
        required: ["reviewerName", "reviewPurpose", "expectedVersion"],
        properties: {
          reviewerName: {
            type: "string",
            minLength: 1,
            maxLength: 80,
            description: "Reviewer full name given by the visitor.",
          },
          reviewPurpose: {
            type: "string",
            minLength: 1,
            maxLength: 140,
            description: "Audit purpose or onboarding ticket reference given by the visitor.",
          },
          expectedVersion: {
            type: "integer",
            minimum: 0,
            description: "Latest dossier version from website_get_desk_state or website_stage_vendor_dossier in this turn.",
          },
        },
      },
      execute: (args) => App.page.issueCompliancePassport(args),
    };
  }
}

export const registerActions = SiteActions.registerActions;
