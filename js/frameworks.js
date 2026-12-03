// EU compliance framework catalog, strict input validation, and browser-local
// procurement policy evaluation (sly_data boundary: never leaves the tab).

export const LIEBREICH_MCP_URL = "https://liebreichsoftware.com/api/v1/mcp";
export const LIEBREICH_JWKS_URL = "https://liebreichsoftware.com/.well-known/jwks.json";
export const LIEBREICH_VERIFY_URL = "https://liebreichsoftware.com/verify/";

export const PARTNER_DIRECTORY = Object.freeze([
  {
    id: "pinned",
    name: "Pinned",
    networkUrl: "https://kaushik-srinivasan.github.io/pinned/pinned_index",
    pageUrl: "https://kaushik-srinivasan.github.io/pinned/",
    role: "Checks published Open Agentic Web network fingerprints, vetting reports, and drift history across origins.",
  },
  {
    id: "trustdesk",
    name: "TrustDesk",
    networkUrl: "https://ghea12.github.io/trustdesk/trustdesk",
    pageUrl: "https://ghea12.github.io/trustdesk/",
    role: "Cross-checks an agentic website's page claims against its published manifest and network files.",
  },
]);

export const PUBLIC_LINKS = Object.freeze({
  liebreichHome: "https://liebreichsoftware.com/",
  liebreichAgents: "https://liebreichsoftware.com/agents/",
  liebreichVerify: "https://liebreichsoftware.com/verify/",
  liebreichJwks: "https://liebreichsoftware.com/.well-known/jwks.json",
  liebreichMcp: "https://liebreichsoftware.com/api/v1/mcp",
  pinnedPage: "https://kaushik-srinivasan.github.io/pinned/",
  trustdeskPage: "https://ghea12.github.io/trustdesk/",
  oawSpec: "https://github.com/cognizant-ai-labs/agentic-web/blob/main/docs/worldwide_agentic_web_mvp_spec.md",
});

export const EU_FRAMEWORKS = Object.freeze([
  {
    id: "nis2",
    name: "NIS2 & EU DORA Supplier KYB",
    citation: "Directive (EU) 2022/2555 Art. 21(2)(d), § 30 BSIG & Reg. (EU) 2022/2554",
    mcpTool: "audit_nis2_supplier",
    argKey: "domain",
    inputKind: "domain",
    ed25519Signed: true,
    summary: "4-layer supplier cyber hygiene (SPF/DMARC/TLS/headers), DACH legal notice, EU VIES VAT, and GLEIF LEI risk dossier.",
  },
  {
    id: "dsgvo",
    name: "GDPR / DSGVO & § 25 TDDDG Privacy",
    citation: "Reg. (EU) 2016/679 Art. 6, 13 & German § 25 TDDDG",
    mcpTool: "audit_gdpr_dsgvo_trackers",
    argKey: "url",
    inputKind: "url",
    ed25519Signed: true,
    summary: "Detects pre-consent tracking cookies, remote Google Fonts IP leaks, eager US trackers, CMP banners, and privacy links.",
  },
  {
    id: "bfsg",
    name: "WCAG 2.2 AA / EAA / BFSG § 14 Accessibility",
    citation: "Directive (EU) 2019/882 (EAA), EN 301 549 & German BFSG § 14",
    mcpTool: "audit_bfsg_accessibility",
    argKey: "url",
    inputKind: "url",
    ed25519Signed: true,
    summary: "26 deterministic WCAG 2.2 AA accessibility rules including contrast math, semantic landmarks, form labels, and statement check.",
  },
  {
    id: "domain",
    name: "Domain Security, Email Auth & Tech Stack",
    citation: "RFC 7208 (SPF), RFC 7489 (DMARC), RFC 8659 (CAA), RFC 8461 (MTA-STS), RFC 9116 (security.txt)",
    mcpTool: "audit_domain_security",
    argKey: "domain",
    inputKind: "domain",
    ed25519Signed: false,
    summary: "Grades SPF, DMARC, CAA, TLS version/expiry, HTTP security headers, RDAP age, and 89 B2B technology fingerprint rules.",
  },
  {
    id: "impressum",
    name: "DACH Legal Notice (Impressum § 5 DDG)",
    citation: "German § 5 DDG (formerly § 5 TMG) & Austrian § 5 ECG",
    mcpTool: "extract_dach_impressum",
    argKey: "domain",
    inputKind: "domain",
    ed25519Signed: false,
    summary: "Extracts legal entity name, corporate form, executives, VAT ID, and commercial register court from public legal notices.",
  },
  {
    id: "vat_lei",
    name: "Official EU VIES VAT & GLEIF LEI",
    citation: "EU VIES (§ 6a UStG) & ISO 17442 GLEIF (EU DORA Register of Information)",
    mcpTool: "verify_eu_vat_lei",
    argKey: "query",
    inputKind: "vat_or_lei",
    ed25519Signed: false,
    summary: "Verifies EU VAT numbers against the European Commission VIES service and 20-char LEIs against GLEIF v1.",
  },
  {
    id: "cve",
    name: "CISA KEV, FIRST EPSS & NIST NVD CVE Triage",
    citation: "NIS2 Art. 21(2)(e) Vulnerability Handling & CISA KEV / FIRST EPSS",
    mcpTool: "triage_cve_kev_epss",
    argKey: "cve_id",
    inputKind: "cve",
    ed25519Signed: false,
    summary: "Maps any CVE identifier into a deterministic patch SLA tier (FIX_NOW_24H, FIX_7D, FIX_30D, MONITOR) with ransomware flags.",
  },
]);

export const PILLAR_IDS = Object.freeze(EU_FRAMEWORKS.map((f) => f.id));
export const RISK_VERDICTS = Object.freeze(["APPROVED", "CONDITIONAL", "BLOCKED"]);
export const CRITICALITY_TIERS = Object.freeze(["STANDARD", "IMPORTANT_NIS2", "CRITICAL_DORA"]);

const FRAMEWORK_BY_ID = new Map(EU_FRAMEWORKS.map((f) => [f.id, f]));

export function getFrameworkById(id) {
  return FRAMEWORK_BY_ID.get(String(id || "").trim().toLowerCase()) || null;
}

/**
 * Normalize and validate a public domain or HTTPS URL.
 * Rejects localhost, loopback, private RFC1918 IP ranges, and malformed labels.
 */
export function normalizePublicDomain(raw) {
  const text = String(raw || "").trim();
  if (!text) {
    return { ok: false, field: "domain", reason: "Enter a public domain name such as liebreichsoftware.com or example.com." };
  }
  if (text.length > 253) {
    return { ok: false, field: "domain", reason: "Domain input is too long (maximum 253 characters)." };
  }
  let candidate = text;
  let pathHint = "";
  if (/^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//.test(candidate)) {
    let parsed;
    try {
      parsed = new URL(candidate);
    } catch {
      return { ok: false, field: "domain", reason: "Enter a valid public domain or HTTPS URL." };
    }
    if (parsed.protocol !== "https:" && parsed.protocol !== "http:") {
      return { ok: false, field: "domain", reason: "Only http:// or https:// web targets are supported." };
    }
    candidate = parsed.hostname;
    pathHint = parsed.pathname && parsed.pathname !== "/" ? parsed.pathname.replace(/\/+$/, "") : "";
  } else {
    const slashIdx = candidate.indexOf("/");
    if (slashIdx > 0) {
      pathHint = candidate.slice(slashIdx).replace(/\/+$/, "");
      candidate = candidate.slice(0, slashIdx);
    }
    candidate = candidate.replace(/:\d+$/, "");
  }

  const host = candidate.toLowerCase().replace(/\.$/, "");
  if (
    host === "localhost" ||
    host.endsWith(".localhost") ||
    host.endsWith(".local") ||
    host.endsWith(".internal") ||
    /^\d{1,3}(\.\d{1,3}){3}$/.test(host) ||
    host.includes(":")
  ) {
    return { ok: false, field: "domain", reason: "Private IP addresses, loopback hosts, and local domains are blocked for security." };
  }

  const labels = host.split(".");
  if (labels.length < 2 || labels[labels.length - 1].length < 2) {
    return { ok: false, field: "domain", reason: ` "${host}" is not a valid public domain (example: liebreichsoftware.com).`.trim() };
  }
  for (const label of labels) {
    if (!/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(label)) {
      return { ok: false, field: "domain", reason: `Domain label "${label}" contains unsupported characters.` };
    }
  }

  const normalizedUrl = pathHint ? `https://${host}${pathHint}/` : `https://${host}/`;
  return { ok: true, domain: host, pathHint, url: normalizedUrl };
}

/**
 * Validate target input according to the selected compliance pillar.
 */
export function validatePillarTarget(pillarId, rawTarget) {
  const fw = getFrameworkById(pillarId);
  if (!fw) {
    return { ok: false, field: "pillar", reason: `Unknown compliance pillar "${pillarId}". Choose one of: ${PILLAR_IDS.join(", ")}.` };
  }
  const trimmed = String(rawTarget || "").trim();
  if (!trimmed) {
    return { ok: false, field: "target", reason: `Provide a target value for ${fw.name}.` };
  }
  if (fw.inputKind === "cve") {
    const normalized = trimmed.toUpperCase();
    if (!/^CVE-\d{4}-\d{4,}$/.test(normalized)) {
      return { ok: false, field: "target", reason: 'Enter a standard CVE ID such as "CVE-2021-44228" or "CVE-2024-3094".' };
    }
    return { ok: true, framework: fw, normalizedTarget: normalized, mcpArgs: { cve_id: normalized } };
  }
  if (fw.inputKind === "vat_or_lei") {
    const cleaned = trimmed.replace(/\s+/g, "").toUpperCase();
    const isVat = /^[A-Z]{2}[A-Z0-9]{4,14}$/.test(cleaned);
    const isLei = /^[A-Z0-9]{20}$/.test(cleaned);
    if (!isVat && !isLei) {
      return {
        ok: false,
        field: "target",
        reason: 'Enter an EU VAT ID with 2-letter prefix (e.g. "DE143593636") or a 20-character LEI (e.g. "529900G3SW56SHYNPR95").',
      };
    }
    return { ok: true, framework: fw, normalizedTarget: cleaned, mcpArgs: { query: cleaned } };
  }
  const dom = normalizePublicDomain(trimmed);
  if (!dom.ok) {
    return { ok: false, field: "target", reason: dom.reason };
  }
  if (fw.inputKind === "url") {
    return { ok: true, framework: fw, normalizedTarget: dom.url, domain: dom.domain, mcpArgs: { url: dom.url } };
  }
  return { ok: true, framework: fw, normalizedTarget: dom.domain, domain: dom.domain, mcpArgs: { domain: dom.domain } };
}

/**
 * Format a numeric 0-100 score into a letter grade.
 */
export function scoreToGrade(score) {
  const n = Number(score);
  if (!Number.isFinite(n)) return "N/A";
  if (n >= 93) return "A+";
  if (n >= 85) return "A";
  if (n >= 78) return "B+";
  if (n >= 70) return "B";
  if (n >= 60) return "C";
  if (n >= 45) return "D";
  return "F";
}

/**
 * Evaluate a public audit snapshot against strictly browser-local procurement
 * policy thresholds (sly_data). Never outputs private notes, emails, or deal IDs.
 */
export function evaluateLocalPolicyGate(audit, localPolicy) {
  const policy = {
    criticalityTier: CRITICALITY_TIERS.includes(localPolicy?.criticalityTier) ? localPolicy.criticalityTier : "IMPORTANT_NIS2",
    minScore: Number.isFinite(Number(localPolicy?.minScore)) ? Math.max(0, Math.min(100, Number(localPolicy.minScore))) : 75,
    requireDmarcEnforced: Boolean(localPolicy?.requireDmarcEnforced ?? true),
    requireEd25519Proof: Boolean(localPolicy?.requireEd25519Proof ?? false),
    annualDealEur: Number.isFinite(Number(localPolicy?.annualDealEur)) ? Math.max(0, Number(localPolicy.annualDealEur)) : 0,
  };

  const score = Number.isFinite(Number(audit?.overallScore)) ? Number(audit.overallScore) : null;
  const dmarcPolicy = String(audit?.dns?.dmarc?.policy || "").toLowerCase();
  const ed25519Valid = audit?.ed25519?.valid === true;
  const blockers = [];
  const warnings = [];

  if (score === null) {
    blockers.push("No live score available yet.");
  } else if (score < policy.minScore) {
    const gap = policy.minScore - score;
    if (gap >= 15 || policy.criticalityTier === "CRITICAL_DORA") {
      blockers.push(`Composite trust score ${score}/100 is below the local policy minimum of ${policy.minScore}/100.`);
    } else {
      warnings.push(`Composite trust score ${score}/100 is ${gap} points below the target of ${policy.minScore}/100.`);
    }
  }

  if (policy.requireDmarcEnforced && dmarcPolicy !== "reject" && dmarcPolicy !== "quarantine") {
    const msg = `DMARC policy is "${dmarcPolicy || "missing"}" (local policy requires "quarantine" or "reject").`;
    if (policy.criticalityTier === "CRITICAL_DORA" || policy.annualDealEur >= 50000) {
      blockers.push(msg);
    } else {
      warnings.push(msg);
    }
  }

  if (policy.requireEd25519Proof && !ed25519Valid) {
    blockers.push("Local policy requires a browser-verified Ed25519 compliance attestation.");
  }

  if (audit?.rdap?.ageDays !== null && audit?.rdap?.ageDays !== undefined && audit.rdap.ageDays < 90) {
    warnings.push(`Newly registered domain (${audit.rdap.ageDays} days old) warrants enhanced NIS2/DORA KYB review.`);
  }

  let verdict = "APPROVED";
  if (blockers.length > 0) {
    verdict = "BLOCKED";
  } else if (warnings.length > 0) {
    verdict = "CONDITIONAL";
  }

  return {
    verdict,
    criticalityTier: policy.criticalityTier,
    minScoreApplied: policy.minScore,
    blockers,
    warnings,
    privateContextDisclosedBytes: 0,
  };
}

/**
 * Format today's UTC date in both ISO and readable weekday form so agents never guess dates.
 */
export function currentDateFacts(now = new Date()) {
  const iso = now.toISOString().slice(0, 10);
  const display = now.toLocaleDateString("en-US", {
    weekday: "short",
    month: "short",
    day: "numeric",
    year: "numeric",
    timeZone: "UTC",
  });
  return { todayIso: iso, todayDisplay: `${display} (UTC)` };
}
