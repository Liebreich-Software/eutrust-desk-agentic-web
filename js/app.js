// Main EUTrust Desk page controller.
// Exports a single shared `App.page` instance so the visible workbench buttons/forms
// and the Open Agentic Web `website_*` tools execute the exact same business logic,
// validation rules, version counters, and sly_data privacy boundary.

import {
  CRITICALITY_TIERS,
  EU_FRAMEWORKS,
  PARTNER_DIRECTORY,
  PUBLIC_LINKS,
  RISK_VERDICTS,
  currentDateFacts,
  evaluateLocalPolicyGate,
  normalizePublicDomain,
  scoreToGrade,
  validatePillarTarget,
} from "./frameworks.js";
import {
  sealCompliancePassport,
  tamperReportForDemo,
  verifyCompliancePassport,
  verifyLiebreichAttestation,
} from "./crypto-verify.js";
import {
  auditDomainTrust,
  runEuCompliancePillar,
} from "./live-protocols.js";

function isBrowserDom() {
  return typeof document !== "undefined" && typeof document.getElementById === "function";
}

function el(id) {
  return isBrowserDom() ? document.getElementById(id) : null;
}

function clearElement(node) {
  if (!node) return;
  if (typeof node.replaceChildren === "function") {
    node.replaceChildren();
  } else {
    node.textContent = "";
    if (Array.isArray(node.children)) node.children.length = 0;
  }
}

export class ComplianceDeskPage {
  constructor() {
    this.version = 0;
    this.lastAudit = null;
    this.lastPillarReports = {};
    this.activeSignedReport = null;
    this.activeCryptoVerdict = null;
    this.isTamperSimulated = false;
    this.stagedDossier = null;
    this.sealedPassports = [];
    this.egressLog = [];
    this.lastChainHash = "GENESIS";

    // Strictly browser-local sly_data procurement policy (NEVER returned to agents or sent over network!)
    this._localPolicy = {
      criticalityTier: "IMPORTANT_NIS2",
      minScore: 75,
      requireDmarcEnforced: true,
      requireEd25519Proof: false,
      annualDealEur: 48000,
      internalDealCode: "VND-EU-2026-PRIVATE",
      dpoEmail: "dpo-internal@example.invalid",
    };

    // Optional date override hook for deterministic Node tests.
    this.nowProvider = () => new Date();
  }

  /**
   * Non-sensitive public state returned to `website_get_desk_state`.
   * STRICT PRIVACY INVARIANT: Never includes private sly_data fields
   * (`annualDealEur`, `internalDealCode`, `dpoEmail`) or third-party credentials.
   */
  getState() {
    const dates = currentDateFacts(this.nowProvider());
    const scopeNote = el("desk-scope-note")?.textContent?.trim()
      || "Not supported here: legal representation, penetration testing, private-network scanning, or automated contract signing.";

    const links = {
      liebreichHome: el("link-liebreich-home")?.href || PUBLIC_LINKS.liebreichHome,
      liebreichAgents: el("link-liebreich-agents")?.href || PUBLIC_LINKS.liebreichAgents,
      liebreichVerify: el("link-liebreich-verify")?.href || PUBLIC_LINKS.liebreichVerify,
      liebreichJwks: el("link-jwks")?.href || PUBLIC_LINKS.liebreichJwks,
      pinnedPage: el("link-pinned")?.href || PUBLIC_LINKS.pinnedPage,
      trustdeskPage: el("link-trustdesk")?.href || PUBLIC_LINKS.trustdeskPage,
      oawSpec: el("link-oaw-spec")?.href || PUBLIC_LINKS.oawSpec,
    };

    return {
      ...dates,
      version: this.version,
      scopeNote,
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
      links,
      activePolicyRuleSummary: {
        criticalityTier: this._localPolicy.criticalityTier,
        minScore: this._localPolicy.minScore,
        requireDmarcEnforced: this._localPolicy.requireDmarcEnforced,
        requireEd25519Proof: this._localPolicy.requireEd25519Proof,
        privateSlyDataProtected: true,
      },
      lastAuditSummary: this.lastAudit
        ? {
            domain: this.lastAudit.domain,
            overallScore: this.lastAudit.overallScore,
            overallGrade: this.lastAudit.overallGrade,
            policyVerdict: this.lastAudit.policyGate?.verdict || null,
            ed25519Valid: this.lastAudit.ed25519?.valid ?? null,
            openAgenticDetected: Boolean(this.lastAudit.oaw?.detected),
          }
        : null,
      stagedDossier: this.stagedDossier ? structuredClone(this.stagedDossier) : null,
      sealedPassportCount: this.sealedPassports.length,
      latestPassport: this.sealedPassports.length
        ? {
            passportId: this.sealedPassports[0].passportId,
            domain: this.sealedPassports[0].domain,
            riskVerdict: this.sealedPassports[0].riskVerdict,
            overallScore: this.sealedPassports[0].overallScore,
            issuedAtIso: this.sealedPassports[0].issuedAtIso,
            chainHash: this.sealedPassports[0].seal.chainHash,
          }
        : null,
      egressSummary: {
        totalCalls: this.egressLog.length,
        privateSlyDataBytesSent: 0,
      },
    };
  }

  /**
   * Update browser-local sly_data policy thresholds from manual UI form.
   */
  updateLocalPolicy(nextPolicy) {
    const tier = CRITICALITY_TIERS.includes(nextPolicy?.criticalityTier)
      ? nextPolicy.criticalityTier
      : this._localPolicy.criticalityTier;
    const minScore = Number(nextPolicy?.minScore);
    if (!Number.isFinite(minScore) || minScore < 0 || minScore > 100) {
      return { ok: false, field: "policy-min-score", reason: "Minimum score must be between 0 and 100." };
    }
    const dealEur = Number(nextPolicy?.annualDealEur ?? 0);
    if (!Number.isFinite(dealEur) || dealEur < 0) {
      return { ok: false, field: "policy-deal-eur", reason: "Deal value must be 0 or greater." };
    }
    this._localPolicy = {
      criticalityTier: tier,
      minScore: Math.round(minScore),
      requireDmarcEnforced: Boolean(nextPolicy?.requireDmarcEnforced),
      requireEd25519Proof: Boolean(nextPolicy?.requireEd25519Proof),
      annualDealEur: Math.round(dealEur),
      internalDealCode: String(nextPolicy?.internalDealCode || "").trim().slice(0, 60),
      dpoEmail: String(nextPolicy?.dpoEmail || "").trim().slice(0, 100),
    };
    if (this.lastAudit) {
      this.lastAudit.policyGate = evaluateLocalPolicyGate(this.lastAudit, this._localPolicy);
      this.renderAuditResults();
    }
    const status = el("policy-status");
    if (status) {
      status.textContent = `Local policy active (${tier}, min score ${this._localPolicy.minScore}/100). Confidential fields stay in browser RAM (0 bytes transmitted).`;
    }
    return { ok: true, tier, minScore: this._localPolicy.minScore };
  }

  recordEgress(origin, actionLabel) {
    if (!origin) return;
    this.egressLog.unshift({
      atIso: this.nowProvider().toISOString().replace(/\.\d{3}Z$/, "Z"),
      origin,
      actionLabel,
      privateSlyDataBytesSent: 0,
    });
    if (this.egressLog.length > 40) this.egressLog.length = 40;
    this.renderEgressMonitor();
  }

  /**
   * Pure read-only validation of `stageVendorDossier` inputs.
   */
  checkStageDossier(args) {
    if (!args || typeof args !== "object") {
      return { ok: false, field: "domain", reason: "Provide dossier fields (domain, euFrameworkScope, riskVerdict, overallScore)." };
    }
    const domCheck = normalizePublicDomain(args.domain);
    if (!domCheck.ok) {
      return { ok: false, field: "domain", reason: domCheck.reason };
    }
    const scope = String(args.euFrameworkScope || "").trim();
    if (scope.length < 3 || scope.length > 160) {
      return { ok: false, field: "euFrameworkScope", reason: "Framework scope must be between 3 and 160 characters." };
    }
    const verdict = String(args.riskVerdict || "").trim().toUpperCase();
    if (!RISK_VERDICTS.includes(verdict)) {
      return { ok: false, field: "riskVerdict", reason: `Risk verdict must be one of: ${RISK_VERDICTS.join(", ")}.` };
    }
    const score = Number(args.overallScore);
    if (!Number.isFinite(score) || score < 0 || score > 100) {
      return { ok: false, field: "overallScore", reason: "Overall score must be a number between 0 and 100." };
    }
    const notes = String(args.summaryNotes || "").trim();
    if (notes.length > 400) {
      return { ok: false, field: "summaryNotes", reason: "Summary notes must be at most 400 characters." };
    }
    return {
      ok: true,
      normalized: {
        domain: domCheck.domain,
        euFrameworkScope: scope,
        riskVerdict: verdict,
        overallScore: Math.round(score),
        overallGrade: scoreToGrade(score),
        summaryNotes: notes || "Staged from live browser audit telemetry.",
      },
    };
  }

  /**
   * Reversible write operation: stages a vendor compliance dossier onto the visible
   * workbench, evaluates local policy thresholds without exposing sly_data, and
   * increments `this.version`. Never moves focus.
   */
  stageVendorDossier(args) {
    const check = this.checkStageDossier(args);
    if (!check.ok) {
      return check;
    }
    const norm = check.normalized;
    const sameDomainAudit = this.lastAudit && this.lastAudit.domain === norm.domain ? this.lastAudit : null;
    const ed25519Status = sameDomainAudit?.ed25519
      ? (sameDomainAudit.ed25519.valid ? "VALID" : sameDomainAudit.ed25519.status)
      : (this.activeCryptoVerdict ? this.activeCryptoVerdict.status : "NOT_RUN");

    const localGate = evaluateLocalPolicyGate(
      {
        overallScore: norm.overallScore,
        dns: sameDomainAudit?.dns || null,
        rdap: sameDomainAudit?.rdap || null,
        ed25519: sameDomainAudit?.ed25519 || null,
      },
      this._localPolicy,
    );

    this.version += 1;
    this.stagedDossier = {
      ...norm,
      version: this.version,
      stagedAtIso: this.nowProvider().toISOString().replace(/\.\d{3}Z$/, "Z"),
      ed25519Status,
      localPolicyGateVerdict: localGate.verdict,
      localPolicyBlockers: localGate.blockers,
      localPolicyWarnings: localGate.warnings,
    };

    // Clear previous passport error without moving focus.
    const errEl = el("passport-error");
    if (errEl) {
      errEl.textContent = "";
      errEl.hidden = true;
    }
    this.renderStagedDossier();

    return {
      ok: true,
      version: this.version,
      stagedDossier: structuredClone(this.stagedDossier),
    };
  }

  /**
   * Pure read-only validation for the irreversible `issueCompliancePassport` operation.
   * Called FIRST by both `site.js`'s `reviewDetails()` and `issueCompliancePassport()`.
   */
  checkIssuePassport(args) {
    if (!this.stagedDossier) {
      return { ok: false, field: "domain", reason: "No vendor dossier is staged yet. Run an audit or stage a vendor dossier first." };
    }
    if (!args || typeof args !== "object") {
      return { ok: false, field: "reviewerName", reason: "Provide reviewerName, reviewPurpose, and expectedVersion." };
    }
    const reviewerName = String(args.reviewerName || "").trim();
    if (reviewerName.length < 2 || reviewerName.length > 80) {
      return { ok: false, field: "reviewerName", reason: "Reviewer name must be between 2 and 80 characters." };
    }
    const reviewPurpose = String(args.reviewPurpose || "").trim();
    if (reviewPurpose.length < 4 || reviewPurpose.length > 140) {
      return { ok: false, field: "reviewPurpose", reason: "Review purpose must be between 4 and 140 characters." };
    }
    const expectedVersion = Number(args.expectedVersion);
    if (!Number.isInteger(expectedVersion) || expectedVersion !== this.version) {
      return {
        ok: false,
        field: "expectedVersion",
        reason: `Staged dossier changed (expected version ${args.expectedVersion}, current version is ${this.version}). Read the current state and review the updated dossier before sealing.`,
      };
    }
    return {
      ok: true,
      reviewerName,
      reviewPurpose,
      expectedVersion,
      dossier: structuredClone(this.stagedDossier),
    };
  }

  /**
   * Irreversible operation: seals the staged compliance dossier into an immutable
   * Web Crypto ECDSA P-256 + SHA-256 hash-chained Compliance Passport.
   * Never moves focus.
   */
  async issueCompliancePassport(args) {
    const check = this.checkIssuePassport(args);
    if (!check.ok) {
      return check;
    }

    const passportBody = {
      schema: "eutrust-compliance-passport/v1",
      domain: check.dossier.domain,
      euFrameworkScope: check.dossier.euFrameworkScope,
      riskVerdict: check.dossier.riskVerdict,
      localPolicyGateVerdict: check.dossier.localPolicyGateVerdict,
      overallScore: check.dossier.overallScore,
      overallGrade: check.dossier.overallGrade,
      ed25519Status: check.dossier.ed25519Status,
      summaryNotes: check.dossier.summaryNotes,
      reviewerName: check.reviewerName,
      reviewPurpose: check.reviewPurpose,
      dossierVersion: check.expectedVersion,
      privateSlyDataDisclosedBytes: 0,
      issuedAtIso: this.nowProvider().toISOString().replace(/\.\d{3}Z$/, "Z"),
    };

    const sealed = await sealCompliancePassport(passportBody, this.lastChainHash);
    this.lastChainHash = sealed.seal.chainHash;
    this.sealedPassports.unshift(sealed);
    this.version += 1;

    const errEl = el("passport-error");
    if (errEl) {
      errEl.textContent = "";
      errEl.hidden = true;
    }
    const statusEl = el("passport-status");
    if (statusEl) {
      statusEl.textContent = `Sealed ${sealed.passportId} for ${sealed.domain} (ES256 chain ${sealed.seal.chainHash.slice(0, 14)}…).`;
    }
    this.renderStagedDossier();
    this.renderPassportLedger();

    return {
      ok: true,
      version: this.version,
      passportId: sealed.passportId,
      domain: sealed.domain,
      riskVerdict: sealed.riskVerdict,
      overallScore: sealed.overallScore,
      ed25519Status: sealed.ed25519Status,
      issuedAtIso: sealed.issuedAtIso,
      chainHash: sealed.seal.chainHash,
      payloadSha256: sealed.seal.payloadSha256,
      privateSlyDataDisclosedBytes: 0,
    };
  }

  /**
   * Manual workbench live audit runner (zero AI key needed).
   */
  async runWorkbenchAudit(rawTarget, scope) {
    const errEl = el("audit-error");
    const statusEl = el("audit-status");
    const submitBtn = el("audit-submit-btn");
    const pillEl = el("workbench-mode-pill");
    if (errEl) {
      errEl.textContent = "";
      errEl.hidden = true;
    }

    const trimmed = String(rawTarget || "").trim();
    if (!trimmed) {
      if (errEl) {
        errEl.textContent = "Enter a public domain, URL, EU VAT/LEI, or CVE ID.";
        errEl.hidden = false;
      }
      return { ok: false, reason: "Missing target." };
    }

    // Direct targeted pillar (including VAT/LEI and CVE)
    if (scope !== "full" && scope !== "open_only") {
      const valid = validatePillarTarget(scope, trimmed);
      if (!valid.ok) {
        if (errEl) {
          errEl.textContent = valid.reason;
          errEl.hidden = false;
        }
        return valid;
      }
      if (submitBtn) submitBtn.disabled = true;
      if (pillEl) pillEl.textContent = "Running Live EU MCP Pillar…";
      if (statusEl) statusEl.textContent = `Querying live Liebreich EU Compliance MCP (${valid.framework.name}) for ${valid.normalizedTarget}…`;

      try {
        const res = await runEuCompliancePillar(scope, trimmed);
        if (res.egressPrivacy?.originContacted) {
          this.recordEgress(res.egressPrivacy.originContacted, `MCP ${valid.framework.mcpTool}(${valid.normalizedTarget})`);
        }
        if (!res.ok) {
          if (errEl) {
            errEl.textContent = res.reason;
            errEl.hidden = false;
          }
          if (statusEl) statusEl.textContent = "Live pillar check failed closed.";
          return res;
        }

        const displayScore = res.score ?? 100;
        this.lastAudit = {
          domain: valid.domain || valid.normalizedTarget,
          target: valid.normalizedTarget,
          scope,
          overallScore: displayScore,
          overallGrade: res.grade || scoreToGrade(displayScore),
          dns: null,
          rdap: null,
          oaw: null,
          pillars: { [scope]: res },
          ed25519: res.ed25519 || null,
          policyGate: evaluateLocalPolicyGate(
            { overallScore: displayScore, ed25519: res.ed25519 },
            this._localPolicy,
          ),
        };
        if (res.rawReport?.proof) {
          this.loadSignedReport(res.rawReport, res.ed25519);
        }
        this.renderAuditResults();
        if (statusEl) statusEl.textContent = `Completed live ${valid.framework.name} in ${res.elapsedMs} ms (0 bytes private sly_data sent).`;
        if (pillEl) pillEl.textContent = `Live Verified · ${res.elapsedMs} ms`;
        return { ok: true, audit: this.lastAudit };
      } finally {
        if (submitBtn) submitBtn.disabled = false;
      }
    }

    // Domain-based Open Protocols or Full 360° Audit
    const domCheck = normalizePublicDomain(trimmed);
    if (!domCheck.ok) {
      if (errEl) {
        errEl.textContent = domCheck.reason;
        errEl.hidden = false;
      }
      return domCheck;
    }

    if (submitBtn) submitBtn.disabled = true;
    if (pillEl) pillEl.textContent = "Running Live Browser Telemetry…";
    if (statusEl) {
      statusEl.textContent = scope === "full"
        ? `Running live Cloudflare DoH, ICANN RDAP, Open Agentic Web probe & EU Compliance MCP for ${domCheck.domain}…`
        : `Running live Cloudflare DoH, ICANN RDAP & Open Agentic Web manifest probe for ${domCheck.domain}…`;
    }

    try {
      const basePromise = auditDomainTrust({ domain: trimmed, includeOawProbe: true });
      let dsgvoPromise = Promise.resolve(null);
      let bfsgPromise = Promise.resolve(null);
      let nis2Promise = Promise.resolve(null);

      if (scope === "full") {
        dsgvoPromise = runEuCompliancePillar("dsgvo", domCheck.url);
        bfsgPromise = runEuCompliancePillar("bfsg", domCheck.url);
        nis2Promise = runEuCompliancePillar("nis2", domCheck.domain);
      }

      const [base, dsgvo, bfsg, nis2] = await Promise.all([basePromise, dsgvoPromise, bfsgPromise, nis2Promise]);
      for (const origin of base.egressPrivacy?.originsContacted || []) {
        this.recordEgress(origin, `Browser open-protocol probe (${domCheck.domain})`);
      }

      const pillars = {};
      let firstSigned = null;
      let firstEd25519 = null;
      const numericScores = [base.overallScore];

      for (const [id, result] of [["dsgvo", dsgvo], ["bfsg", bfsg], ["nis2", nis2]]) {
        if (!result) continue;
        pillars[id] = result;
        if (result.egressPrivacy?.originContacted) {
          this.recordEgress(result.egressPrivacy.originContacted, `MCP ${id}(${domCheck.domain})`);
        }
        if (result.ok && Number.isFinite(Number(result.score))) {
          numericScores.push(Number(result.score));
        }
        if (result.ok && result.rawReport?.proof && !firstSigned) {
          firstSigned = result.rawReport;
          firstEd25519 = result.ed25519;
        }
      }

      const overallScore = Math.round(numericScores.reduce((a, b) => a + b, 0) / numericScores.length);
      this.lastAudit = {
        domain: base.domain,
        url: base.url,
        scope,
        overallScore,
        overallGrade: scoreToGrade(overallScore),
        dns: base.dns,
        rdap: base.rdap,
        oaw: base.oaw,
        pillars,
        ed25519: firstEd25519,
        policyGate: evaluateLocalPolicyGate(
          { overallScore, dns: base.dns, rdap: base.rdap, ed25519: firstEd25519 },
          this._localPolicy,
        ),
      };

      if (firstSigned) {
        this.loadSignedReport(firstSigned, firstEd25519);
      }
      this.renderAuditResults();
      if (statusEl) {
        statusEl.textContent = `Live audit completed for ${base.domain}: ${overallScore}/100 (${this.lastAudit.overallGrade}), local policy gate ${this.lastAudit.policyGate.verdict}.`;
      }
      if (pillEl) pillEl.textContent = `Live Verified · ${base.domain}`;
      return { ok: true, audit: this.lastAudit };
    } finally {
      if (submitBtn) submitBtn.disabled = false;
    }
  }

  loadSignedReport(reportObj, verdict = null) {
    this.activeSignedReport = structuredClone(reportObj);
    this.isTamperSimulated = false;
    this.activeCryptoVerdict = verdict;
    const area = el("crypto-json-input");
    if (area) area.value = JSON.stringify(reportObj, null, 2);
    this.renderCryptoStatus();
  }

  async verifyCryptoFromTextarea() {
    const area = el("crypto-json-input");
    const raw = area?.value?.trim() || "";
    if (!raw) {
      this.activeCryptoVerdict = { valid: false, status: "MISSING_PROOF", reason: "Paste a Liebreich Ed25519-signed JSON report first." };
      this.renderCryptoStatus();
      return this.activeCryptoVerdict;
    }
    const result = await verifyLiebreichAttestation(raw);
    this.activeCryptoVerdict = result;
    this.renderCryptoStatus();
    return result;
  }

  async simulateTamper() {
    if (!this.activeSignedReport) return null;
    const tampered = tamperReportForDemo(this.activeSignedReport);
    this.isTamperSimulated = true;
    const area = el("crypto-json-input");
    if (area) area.value = JSON.stringify(tampered, null, 2);
    this.activeCryptoVerdict = await verifyLiebreichAttestation(tampered);
    this.renderCryptoStatus();
    return this.activeCryptoVerdict;
  }

  async restoreAuthenticReport() {
    if (!this.activeSignedReport) return null;
    this.isTamperSimulated = false;
    const area = el("crypto-json-input");
    if (area) area.value = JSON.stringify(this.activeSignedReport, null, 2);
    this.activeCryptoVerdict = await verifyLiebreichAttestation(this.activeSignedReport);
    this.renderCryptoStatus();
    return this.activeCryptoVerdict;
  }

  renderAuditResults() {
    const audit = this.lastAudit;
    const strip = el("audit-summary-strip");
    const wrap = el("audit-results-wrap");
    if (!audit || !strip || !wrap) return;

    strip.hidden = false;
    wrap.hidden = false;

    const scoreEl = el("res-score");
    const gradeEl = el("res-grade");
    if (scoreEl) scoreEl.textContent = `${audit.overallScore}/100`;
    if (gradeEl) {
      gradeEl.textContent = `Grade ${audit.overallGrade}`;
      gradeEl.className = `pill ${audit.overallScore >= 80 ? "pill-ok" : audit.overallScore >= 60 ? "pill-warn" : "pill-danger"}`;
    }

    const verdict = audit.policyGate?.verdict || "CONDITIONAL";
    const verdictEl = el("res-verdict");
    const verdictSub = el("res-verdict-sub");
    if (verdictEl) verdictEl.textContent = verdict;
    if (verdictSub) {
      const reasons = [...(audit.policyGate?.blockers || []), ...(audit.policyGate?.warnings || [])];
      verdictSub.textContent = reasons.length ? reasons[0] : `Passed ${audit.policyGate?.criticalityTier} local policy`;
    }

    const edEl = el("res-ed25519");
    const edSub = el("res-ed25519-sub");
    if (edEl && edSub) {
      if (audit.ed25519?.valid) {
        edEl.textContent = "VALID (Ed25519)";
        edSub.textContent = `kid ${audit.ed25519.kid}`;
      } else if (audit.ed25519) {
        edEl.textContent = audit.ed25519.status;
        edSub.textContent = audit.ed25519.reason || "Verification failed";
      } else {
        edEl.textContent = "Open Telemetry";
        edSub.textContent = "Run Full 360° or GDPR/BFSG/NIS2 for Ed25519";
      }
    }

    const oawEl = el("res-oaw");
    const oawSub = el("res-oaw-sub");
    if (oawEl && oawSub) {
      if (audit.oaw?.detected) {
        oawEl.textContent = `${audit.oaw.passedChecks}/${audit.oaw.totalChecks} Checks`;
        oawSub.textContent = `${audit.oaw.agentCount} agent(s) · peer_policy=${audit.oaw.peerPolicyMode}`;
      } else if (audit.oaw) {
        oawEl.textContent = "Not Published";
        oawSub.textContent = "Standard website (no agent-manifest.json)";
      } else {
        oawEl.textContent = "Skipped";
        oawSub.textContent = "Targeted regulatory lookup";
      }
    }

    const tbody = el("evidence-tbody");
    if (!tbody) return;
    clearElement(tbody);

    const rows = [];
    if (audit.dns) {
      rows.push([
        "DNS Email Auth & DNSSEC",
        `${audit.dns.score}/100 (${audit.dns.grade})`,
        audit.dns.source,
        `SPF: ${audit.dns.spf.strength}${audit.dns.spf.allQualifier ? ` (${audit.dns.spf.allQualifier})` : ""} · DMARC: ${audit.dns.dmarc.policy} · CAA: ${audit.dns.caa.count} · DNSSEC AD: ${audit.dns.dnssecValidated ? "yes" : "no"} · MTA-STS: ${audit.dns.mtaSts.present ? "yes" : "no"}`,
      ]);
    }
    if (audit.rdap) {
      rows.push([
        "ICANN RDAP Domain Identity",
        audit.rdap.ok ? `${audit.rdap.ageDays ?? "?"} days old` : "Unavailable",
        audit.rdap.source,
        audit.rdap.ok
          ? `Registrar: ${audit.rdap.registrar || "undisclosed"} · Registered: ${audit.rdap.createdIso?.slice(0, 10) || "n/a"} · Locks: ${(audit.rdap.statuses || []).slice(0, 2).join(", ") || "none"}`
          : audit.rdap.error,
      ]);
    }
    if (audit.oaw) {
      rows.push([
        "Open Agentic Web MVP 0.3",
        audit.oaw.detected ? `${audit.oaw.passedChecks}/${audit.oaw.totalChecks} Pass` : "Not Found",
        "Direct Browser Probe",
        audit.oaw.detected
          ? `${audit.oaw.brand} (${audit.oaw.agentCount} agents, front: ${audit.oaw.frontMan}) · SHA-256 ${(audit.oaw.networkSha256 || audit.oaw.manifestSha256 || "").slice(0, 16)}…`
          : audit.oaw.summary,
      ]);
    }
    for (const [id, pillar] of Object.entries(audit.pillars || {})) {
      rows.push([
        pillar.frameworkName || id.toUpperCase(),
        pillar.ok ? (pillar.score !== null ? `${pillar.score}/100 (${pillar.grade})` : "Completed") : "Error",
        `${pillar.source}${pillar.ed25519?.valid ? " · Ed25519 VALID" : ""}`,
        pillar.ok ? pillar.summary : pillar.reason,
      ]);
    }

    for (const cols of rows) {
      const tr = document.createElement("tr");
      for (const cellText of cols) {
        const td = document.createElement("td");
        td.textContent = String(cellText);
        tr.append(td);
      }
      tbody.append(tr);
    }
  }

  renderCryptoStatus() {
    const v = this.activeCryptoVerdict;
    const pill = el("crypto-verdict-pill");
    const status = el("crypto-status");
    const kid = el("crypto-kid");
    const exp = el("crypto-expected-sha");
    const comp = el("crypto-computed-sha");
    const tamperBtn = el("tamper-crypto-btn");
    const restoreBtn = el("restore-crypto-btn");

    if (tamperBtn) tamperBtn.disabled = !this.activeSignedReport || this.isTamperSimulated;
    if (restoreBtn) restoreBtn.disabled = !this.activeSignedReport || !this.isTamperSimulated;
    if (!v) return;

    if (pill) {
      pill.textContent = v.valid ? "CRYPTOGRAPHICALLY VALID" : v.status;
      pill.className = `pill ${v.valid ? "pill-ok" : "pill-danger"}`;
    }
    if (status) status.textContent = v.reason || v.status;
    if (kid) kid.textContent = v.kid || "—";
    if (exp) exp.textContent = v.expectedPayloadSha256 || "—";
    if (comp) comp.textContent = v.computedPayloadSha256 || "—";
  }

  renderEgressMonitor() {
    const countEl = el("egress-count");
    const bytesEl = el("egress-sly-bytes");
    const heroBytes = el("hero-sly-bytes");
    const listEl = el("egress-list");
    if (countEl) countEl.textContent = String(this.egressLog.length);
    if (bytesEl) bytesEl.textContent = "0 B";
    if (heroBytes) heroBytes.textContent = `0 Bytes (${this.egressLog.length} calls)`;
    if (!listEl) return;
    clearElement(listEl);
    if (!this.egressLog.length) {
      const li = document.createElement("li");
      li.className = "egress-empty";
      li.textContent = "No external origins contacted yet.";
      listEl.append(li);
      return;
    }
    for (const entry of this.egressLog.slice(0, 12)) {
      const li = document.createElement("li");
      li.textContent = `[${entry.atIso.slice(11, 19)}Z] ${entry.origin} — ${entry.actionLabel} (sly_data: 0 B)`;
      listEl.append(li);
    }
  }

  renderStagedDossier() {
    const vPill = el("dossier-version-pill");
    if (vPill) vPill.textContent = `Dossier v${this.version}`;
    const d = this.stagedDossier;
    const set = (id, text) => {
      const node = el(id);
      if (node) node.textContent = text;
    };
    if (!d) {
      set("staged-domain", "None staged yet");
      set("staged-scope", "—");
      set("staged-verdict", "—");
      set("staged-score", "—");
      set("staged-notes", "—");
      return;
    }
    set("staged-domain", d.domain);
    set("staged-scope", d.euFrameworkScope);
    set("staged-verdict", `${d.riskVerdict} (Local policy gate: ${d.localPolicyGateVerdict})`);
    set("staged-score", `${d.overallScore}/100 (${d.overallGrade}) · Ed25519: ${d.ed25519Status}`);
    set("staged-notes", d.summaryNotes);
  }

  renderPassportLedger() {
    const countEl = el("passport-count");
    const container = el("passport-ledger");
    if (countEl) countEl.textContent = String(this.sealedPassports.length);
    if (!container) return;
    clearElement(container);

    if (!this.sealedPassports.length) {
      const p = document.createElement("p");
      p.className = "egress-empty";
      p.textContent = "No compliance passports sealed in this session yet.";
      container.append(p);
      return;
    }

    for (const passport of this.sealedPassports) {
      const card = document.createElement("article");
      card.className = "ledger-item";

      const head = document.createElement("div");
      head.className = "ledger-item-head";
      const title = document.createElement("strong");
      title.textContent = `${passport.passportId} · ${passport.domain}`;
      const badge = document.createElement("span");
      badge.className = `pill ${passport.riskVerdict === "APPROVED" ? "pill-ok" : passport.riskVerdict === "CONDITIONAL" ? "pill-warn" : "pill-danger"}`;
      badge.textContent = `${passport.riskVerdict} · ${passport.overallScore}/100`;
      head.append(title, badge);

      const meta = document.createElement("p");
      meta.className = "ledger-item-meta";
      meta.textContent = `Reviewer: ${passport.reviewerName} | Purpose: ${passport.reviewPurpose} | Ed25519: ${passport.ed25519Status} | ES256 Chain: ${passport.seal.chainHash.slice(0, 18)}… | sly_data leaked: 0 B`;

      const actions = document.createElement("div");
      actions.className = "ledger-actions";

      const verifyBtn = document.createElement("button");
      verifyBtn.type = "button";
      verifyBtn.className = "btn btn-secondary";
      verifyBtn.textContent = "Verify ES256 Seal";
      verifyBtn.addEventListener("click", async () => {
        const res = await verifyCompliancePassport(passport);
        verifyBtn.textContent = res.valid ? "Seal VALID (ES256)" : `Seal ${res.status}`;
      });

      const jsonBtn = document.createElement("button");
      jsonBtn.type = "button";
      jsonBtn.className = "btn btn-secondary";
      jsonBtn.textContent = "Download JSON";
      jsonBtn.addEventListener("click", () => {
        this.downloadTextFile(`${passport.passportId}-${passport.domain}.json`, `${JSON.stringify(passport, null, 2)}\n`, "application/json");
      });

      const mdBtn = document.createElement("button");
      mdBtn.type = "button";
      mdBtn.className = "btn btn-secondary";
      mdBtn.textContent = "Download Markdown";
      mdBtn.addEventListener("click", () => {
        const md = [
          `# EU Compliance Passport — ${passport.passportId}`,
          "",
          `- **Domain:** ${passport.domain}`,
          `- **Framework Scope:** ${passport.euFrameworkScope}`,
          `- **Risk Verdict:** ${passport.riskVerdict} (Local policy gate: ${passport.localPolicyGateVerdict})`,
          `- **Composite Score:** ${passport.overallScore}/100 (${passport.overallGrade})`,
          `- **Upstream Ed25519 Proof:** ${passport.ed25519Status}`,
          `- **Reviewer:** ${passport.reviewerName}`,
          `- **Purpose:** ${passport.reviewPurpose}`,
          `- **Issued (UTC):** ${passport.issuedAtIso}`,
          `- **Private sly_data Transmitted:** 0 bytes`,
          `- **SHA-256 Payload Hash:** \`${passport.seal.payloadSha256}\``,
          `- **SHA-256 Ledger Chain Hash:** \`${passport.seal.chainHash}\``,
          `- **ES256 Signature:** \`${passport.seal.signatureB64u}\``,
          "",
          "## Audit Summary",
          passport.summaryNotes,
          "",
        ].join("\n");
        this.downloadTextFile(`${passport.passportId}-${passport.domain}.md`, md, "text/markdown");
      });

      actions.append(verifyBtn, jsonBtn, mdBtn);
      card.append(head, meta, actions);
      container.append(card);
    }
  }

  downloadTextFile(filename, content, mimeType) {
    if (typeof Blob === "undefined" || typeof URL === "undefined" || !isBrowserDom()) return;
    const blob = new Blob([content], { type: mimeType });
    const href = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = href;
    a.download = filename;
    document.body.append(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(href), 1500);
  }

  bindDom() {
    if (!isBrowserDom()) return;

    const auditForm = el("audit-form");
    if (auditForm) {
      auditForm.addEventListener("submit", async (event) => {
        event.preventDefault();
        const target = el("audit-target")?.value || "";
        const scope = el("audit-pillar")?.value || "full";
        await this.runWorkbenchAudit(target, scope);
      });
    }

    const presets = [
      ["preset-liebreich", "liebreichsoftware.com", "full"],
      ["preset-example", "example.com", "open_only"],
      ["preset-pinned", "kaushik-srinivasan.github.io/pinned", "open_only"],
      ["preset-trustdesk", "ghea12.github.io/trustdesk", "open_only"],
      ["preset-cve", "CVE-2021-44228", "cve"],
      ["preset-lei", "529900G3SW56SHYNPR95", "vat_lei"],
    ];
    for (const [btnId, targetVal, scopeVal] of presets) {
      const btn = el(btnId);
      if (btn) {
        btn.addEventListener("click", () => {
          const t = el("audit-target");
          const p = el("audit-pillar");
          if (t) t.value = targetVal;
          if (p) p.value = scopeVal;
          void this.runWorkbenchAudit(targetVal, scopeVal);
        });
      }
    }

    const stageBtn = el("stage-from-audit-btn");
    if (stageBtn) {
      stageBtn.addEventListener("click", () => {
        const fb = el("stage-feedback");
        if (!this.lastAudit) {
          if (fb) fb.textContent = "Run a live audit first.";
          return;
        }
        const pillarsUsed = Object.keys(this.lastAudit.pillars || {});
        const scopeLabel = pillarsUsed.length
          ? `DoH + RDAP + OAW + ${pillarsUsed.map((p) => p.toUpperCase()).join("/")}`
          : "DNS-over-HTTPS + ICANN RDAP + OAW MVP 0.3";
        const res = this.stageVendorDossier({
          domain: this.lastAudit.domain,
          euFrameworkScope: scopeLabel,
          riskVerdict: this.lastAudit.policyGate?.verdict || "CONDITIONAL",
          overallScore: this.lastAudit.overallScore,
          summaryNotes: `Live browser audit: ${this.lastAudit.overallScore}/100 (${this.lastAudit.overallGrade}), Ed25519: ${this.lastAudit.ed25519?.status || "open-telemetry"}.`,
        });
        if (fb) {
          fb.textContent = res.ok
            ? `Staged ${res.stagedDossier.domain} (Dossier v${res.version}). Ready to seal below.`
            : res.reason;
        }
      });
    }

    const verifyBtn = el("verify-crypto-btn");
    if (verifyBtn) verifyBtn.addEventListener("click", () => void this.verifyCryptoFromTextarea());
    const tamperBtn = el("tamper-crypto-btn");
    if (tamperBtn) tamperBtn.addEventListener("click", () => void this.simulateTamper());
    const restoreBtn = el("restore-crypto-btn");
    if (restoreBtn) restoreBtn.addEventListener("click", () => void this.restoreAuthenticReport());

    const policyForm = el("policy-form");
    if (policyForm) {
      policyForm.addEventListener("submit", (event) => {
        event.preventDefault();
        this.updateLocalPolicy({
          criticalityTier: el("policy-tier")?.value,
          minScore: el("policy-min-score")?.value,
          annualDealEur: el("policy-deal-eur")?.value,
          internalDealCode: el("policy-deal-code")?.value,
          dpoEmail: el("policy-dpo-email")?.value,
          requireDmarcEnforced: el("policy-req-dmarc")?.checked,
          requireEd25519Proof: el("policy-req-ed25519")?.checked,
        });
      });
    }

    const passportForm = el("passport-form");
    if (passportForm) {
      passportForm.addEventListener("submit", async (event) => {
        event.preventDefault();
        const errEl = el("passport-error");
        if (errEl) {
          errEl.textContent = "";
          errEl.hidden = true;
        }
        const res = await this.issueCompliancePassport({
          reviewerName: el("reviewer-name")?.value || "",
          reviewPurpose: el("review-purpose")?.value || "",
          expectedVersion: this.version,
        });
        if (!res.ok) {
          if (errEl) {
            errEl.textContent = res.reason;
            errEl.hidden = false;
          }
          const focusTarget = res.field === "reviewerName"
            ? el("reviewer-name")
            : res.field === "reviewPurpose"
              ? el("review-purpose")
              : null;
          focusTarget?.focus?.();
        }
      });
    }

    this.renderStagedDossier();
    this.renderEgressMonitor();
    this.renderPassportLedger();
  }
}

export class App {
  static page = new ComplianceDeskPage();
}

App.page.bindDom();
