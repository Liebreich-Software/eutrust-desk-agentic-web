// EUTrust Guard — Reusable Zero-Dependency Drop-In Guard for Open Agentic Websites
// Community building block (Apache-2.0): lets any Open Agentic Website screen a
// vendor domain (live DoH + RDAP + Open Agentic Web MVP 0.3 + optional Liebreich
// Ed25519-signed EU NIS2/GDPR/BFSG check) before handing off EU visitor data.
//
// Usage (2 lines):
//   import { screenVendorForAgent } from "./sdk/eutrust-guard.mjs";
//   const verdict = await screenVendorForAgent("liebreichsoftware.com", { minScore: 75 });

export {
  verifyLiebreichAttestation,
  verifyCompliancePassport,
  sealCompliancePassport,
  computeAttestedPayloadSha256,
  canonicalAttestedPayloadString,
} from "../js/crypto-verify.js";

export {
  auditDomainTrust,
  runEuCompliancePillar,
  inspectDomainDns,
  queryRdap,
  probeOpenAgenticSite,
  callLiebreichMcpTool,
} from "../js/live-protocols.js";

export {
  EU_FRAMEWORKS,
  evaluateLocalPolicyGate,
  normalizePublicDomain,
  validatePillarTarget,
} from "../js/frameworks.js";

import { auditDomainTrust, runEuCompliancePillar } from "../js/live-protocols.js";
import { evaluateLocalPolicyGate } from "../js/frameworks.js";

/**
 * Screen a vendor domain before an AI agent transacts with it or sends EU user data.
 * Deterministic code decides ALLOW / CAUTION / BLOCK; models only explain the verdict.
 *
 * @param {string} domain - Public vendor domain or URL.
 * @param {object} [policy] - Local-only thresholds (never sent over the network).
 * @param {object} [options] - Optional { includeNis2Mcp, fetchImpl, timeoutMs }.
 */
export async function screenVendorForAgent(domain, policy = {}, options = {}) {
  const baseAudit = await auditDomainTrust({ domain, includeOawProbe: true }, options);
  if (!baseAudit.ok) {
    return {
      ok: false,
      decision: "BLOCK",
      reason: baseAudit.reason,
      privateSlyDataBytesSent: 0,
    };
  }

  let nis2 = null;
  if (options.includeNis2Mcp) {
    nis2 = await runEuCompliancePillar("nis2", baseAudit.domain, options);
  }

  const combinedScore = nis2?.ok && Number.isFinite(Number(nis2.score))
    ? Math.round((baseAudit.overallScore + Number(nis2.score)) / 2)
    : baseAudit.overallScore;

  const gate = evaluateLocalPolicyGate(
    {
      overallScore: combinedScore,
      dns: baseAudit.dns,
      rdap: baseAudit.rdap,
      ed25519: nis2?.ed25519 || null,
    },
    policy,
  );

  const decisionMap = {
    APPROVED: "ALLOW",
    CONDITIONAL: "CAUTION",
    BLOCKED: "BLOCK",
  };

  return {
    ok: true,
    domain: baseAudit.domain,
    decision: decisionMap[gate.verdict] || "CAUTION",
    verdict: gate.verdict,
    score: combinedScore,
    grade: baseAudit.overallGrade,
    dmarcPolicy: baseAudit.dns.dmarc.policy,
    spfStrength: baseAudit.dns.spf.strength,
    dnssecValidated: baseAudit.dns.dnssecValidated,
    rdapAgeDays: baseAudit.rdap.ageDays,
    openAgenticSiteDetected: Boolean(baseAudit.oaw?.detected),
    ed25519Verified: nis2?.ed25519?.valid === true,
    blockers: gate.blockers,
    warnings: gate.warnings,
    privateSlyDataBytesSent: 0,
    originsContacted: baseAudit.egressPrivacy.originsContacted,
  };
}
