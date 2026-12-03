// Unit + cryptographic negative-control + live protocol verification tests.
// Run: node --test "tests/*.test.mjs"

import assert from "node:assert/strict";
import test from "node:test";
import {
  canonicalAttestedPayloadString,
  computeAttestedPayloadSha256,
  sealCompliancePassport,
  tamperReportForDemo,
  verifyCompliancePassport,
  verifyLiebreichAttestation,
} from "../js/crypto-verify.js";
import {
  evaluateLocalPolicyGate,
  normalizePublicDomain,
  validatePillarTarget,
} from "../js/frameworks.js";
import {
  auditDomainTrust,
  inspectDomainDns,
  runEuCompliancePillar,
} from "../js/live-protocols.js";
import { screenVendorForAgent } from "../sdk/eutrust-guard.mjs";

test("canonicalAttestedPayloadString strips proof & cached, sorts nested keys, normalizes -0", () => {
  const a = {
    z: 1,
    proof: { alg: "Ed25519", signatureB64u: "abc" },
    cached: true,
    nested: { b: -0, a: "ümlaut" },
  };
  const b = {
    nested: { a: "ümlaut", b: 0 },
    z: 1,
    cached: false,
  };
  assert.equal(canonicalAttestedPayloadString(a), canonicalAttestedPayloadString(b));
  assert.equal(canonicalAttestedPayloadString(a), '{"nested":{"a":"ümlaut","b":0},"z":1}');
});

test("normalizePublicDomain blocks localhost, private IPs, and malformed hosts", () => {
  assert.equal(normalizePublicDomain("https://LiebreichSoftware.com/tools/").domain, "liebreichsoftware.com");
  assert.equal(normalizePublicDomain("example.com").ok, true);
  assert.equal(normalizePublicDomain("localhost").ok, false);
  assert.equal(normalizePublicDomain("127.0.0.1").ok, false);
  assert.equal(normalizePublicDomain("192.168.1.10").ok, false);
  assert.equal(normalizePublicDomain("internal.local").ok, false);
  assert.equal(normalizePublicDomain("ftp://example.com").ok, false);
});

test("validatePillarTarget enforces strict CVE, EU VAT/LEI, and URL/domain schemas", () => {
  assert.equal(validatePillarTarget("cve", "cve-2021-44228").normalizedTarget, "CVE-2021-44228");
  assert.equal(validatePillarTarget("cve", "not-a-cve").ok, false);
  assert.equal(validatePillarTarget("vat_lei", "529900G3SW56SHYNPR95").normalizedTarget, "529900G3SW56SHYNPR95");
  assert.equal(validatePillarTarget("vat_lei", "DE143593636").normalizedTarget, "DE143593636");
  assert.equal(validatePillarTarget("vat_lei", "123").ok, false);
  assert.equal(validatePillarTarget("dsgvo", "example.com").mcpArgs.url, "https://example.com/");
  assert.equal(validatePillarTarget("nis2", "https://example.com/about").mcpArgs.domain, "example.com");
});

test("evaluateLocalPolicyGate enforces deterministic APPROVED / CONDITIONAL / BLOCKED tiers", () => {
  const strongAudit = {
    overallScore: 90,
    dns: { dmarc: { policy: "reject" } },
    rdap: { ageDays: 1000 },
    ed25519: { valid: true },
  };
  assert.equal(evaluateLocalPolicyGate(strongAudit, { criticalityTier: "CRITICAL_DORA", minScore: 80, requireDmarcEnforced: true, requireEd25519Proof: true }).verdict, "APPROVED");

  // Missing Ed25519 when required -> BLOCKED
  assert.equal(evaluateLocalPolicyGate({ ...strongAudit, ed25519: null }, { requireEd25519Proof: true }).verdict, "BLOCKED");

  // DMARC none under CRITICAL_DORA -> BLOCKED; under STANDARD low deal -> CONDITIONAL
  const weakDmarc = { ...strongAudit, dns: { dmarc: { policy: "none" } } };
  assert.equal(evaluateLocalPolicyGate(weakDmarc, { criticalityTier: "CRITICAL_DORA", requireDmarcEnforced: true }).verdict, "BLOCKED");
  assert.equal(evaluateLocalPolicyGate(weakDmarc, { criticalityTier: "STANDARD", annualDealEur: 10000, requireDmarcEnforced: true }).verdict, "CONDITIONAL");
});

test("local ECDSA P-256 hash-chained Compliance Passport verifies and detects 1-bit tampering", async () => {
  const p1 = await sealCompliancePassport({ domain: "example.com", verdict: "APPROVED", score: 85 }, "GENESIS");
  const p2 = await sealCompliancePassport({ domain: "liebreichsoftware.com", verdict: "APPROVED", score: 94 }, p1.seal.chainHash);

  assert.equal(p2.seal.previousChainHash, p1.seal.chainHash);
  assert.equal((await verifyCompliancePassport(p1)).valid, true);
  assert.equal((await verifyCompliancePassport(p2)).valid, true);

  // 1-bit tamper on sealed passport MUST fail closed
  const tampered = structuredClone(p2);
  tampered.score = 95;
  const badVerdict = await verifyCompliancePassport(tampered);
  assert.equal(badVerdict.valid, false);
  assert.equal(badVerdict.status, "TAMPERED");
});

test("live Ed25519 attestation verification + negative controls (tampered payload, forged hash, unknown kid)", async () => {
  const live = await runEuCompliancePillar("dsgvo", "liebreichsoftware.com");
  assert.equal(live.ok, true, `Live MCP failed: ${live.reason}`);
  assert.equal(live.ed25519?.valid, true, "Live Ed25519 attestation must verify VALID against JWKS");
  assert.equal(live.ed25519?.status, "VALID");

  // Negative Control 1: 1-bit payload tampering
  const tampered = tamperReportForDemo(live.rawReport);
  const v1 = await verifyLiebreichAttestation(tampered);
  assert.equal(v1.valid, false);
  assert.equal(v1.status, "TAMPERED");
  assert.equal(v1.hashMatch, false);

  // Negative Control 2: Attacker tampers payload AND recomputes payloadSha256 (forged hash, stale signature)
  const forged = structuredClone(tampered);
  forged.proof.payloadSha256 = await computeAttestedPayloadSha256(forged);
  const v2 = await verifyLiebreichAttestation(forged);
  assert.equal(v2.valid, false);
  assert.equal(v2.status, "TAMPERED");
  assert.equal(v2.hashMatch, true);
  assert.equal(v2.signatureValid, false);

  // Negative Control 3: Unknown Key ID
  const unknownKey = structuredClone(live.rawReport);
  unknownKey.proof.kid = "lb-ed25519-0000000000000000";
  const v3 = await verifyLiebreichAttestation(unknownKey);
  assert.equal(v3.valid, false);
  assert.equal(v3.status, "UNKNOWN_KEY");
});

test("offline deterministic DoH scoring + live SDK screenVendorForAgent check", async () => {
  // Deterministic mock fetch test (verifies scoring math independent of network)
  const mockFetch = async (url) => {
    const u = String(url);
    let Answer = [];
    let AD = true;
    if (u.includes("name=good.example&type=TXT")) Answer = [{ data: '"v=spf1 -all"' }];
    else if (u.includes("name=_dmarc.good.example&type=TXT")) Answer = [{ data: '"v=DMARC1; p=reject; rua=mailto:dmarc@good.example"' }];
    else if (u.includes("name=good.example&type=CAA")) Answer = [{ data: '0 issue "letsencrypt.org"' }];
    else if (u.includes("name=_mta-sts.good.example&type=TXT")) Answer = [{ data: '"v=STSv1; id=2026"' }];
    else if (u.includes("name=_smtp._tls.good.example&type=TXT")) Answer = [{ data: '"v=TLSRPTv1; rua=mailto:tls@good.example"' }];
    else if (u.includes("name=good.example&type=DNSKEY")) Answer = [{ data: "257 3 13 key" }];
    return {
      ok: true,
      status: 200,
      json: async () => ({ Status: 0, AD, Answer }),
    };
  };
  const dns = await inspectDomainDns("good.example", { fetchImpl: mockFetch });
  assert.equal(dns.score, 100);
  assert.equal(dns.grade, "A+");
  assert.equal(dns.spf.strength, "strict");
  assert.equal(dns.dmarc.policy, "reject");
  assert.equal(dns.dnssecValidated, true);

  // Live auditDomainTrust + SDK guard on real public domains
  const liveExample = await auditDomainTrust({ domain: "example.com", includeOawProbe: false });
  assert.equal(liveExample.ok, true);
  assert.equal(liveExample.dns.dmarc.policy, "reject");
  assert.equal(liveExample.rdap.ok, true);

  const guard = await screenVendorForAgent("example.com", { minScore: 70, requireDmarcEnforced: true });
  assert.equal(guard.ok, true);
  assert.equal(guard.decision, "ALLOW");
  assert.equal(guard.privateSlyDataBytesSent, 0);
});
