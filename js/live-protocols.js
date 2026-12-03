// Live browser-native protocol clients:
// 1. Cloudflare DNS-over-HTTPS (+ automatic Google DoH fallback)
// 2. ICANN / IANA RDAP domain registration lookup
// 3. Open Agentic Web MVP Profile 0.3 manifest & SHA-256 integrity probe
// 4. Liebreich Software Streamable HTTP MCP (JSON-RPC 2.0) + client Ed25519 verification

import {
  LIEBREICH_MCP_URL,
  normalizePublicDomain,
  scoreToGrade,
  validatePillarTarget,
} from "./frameworks.js";
import { sha256Hex, verifyLiebreichAttestation } from "./crypto-verify.js";

const CLOUDFLARE_DOH = "https://cloudflare-dns.com/dns-query";
const GOOGLE_DOH = "https://dns.google/resolve";
const RDAP_BOOTSTRAP = "https://rdap.org/domain/";
const DIRECT_RDAP_SERVERS = Object.freeze({
  com: "https://rdap.verisign.com/com/v1/domain/",
  net: "https://rdap.verisign.com/net/v1/domain/",
  org: "https://rdap.publicinterestregistry.org/rdap/domain/",
  dev: "https://pubapi.registry.google/rdap/domain/",
  app: "https://pubapi.registry.google/rdap/domain/",
  page: "https://pubapi.registry.google/rdap/domain/",
  ai: "https://rdap.identitydigital.services/rdap/domain/",
  info: "https://rdap.identitydigital.services/rdap/domain/",
  uk: "https://rdap.nominet.uk/uk/domain/",
});
const DEFAULT_TIMEOUT_MS = 10000;

async function fetchWithTimeout(fetchImpl, url, options = {}, timeoutMs = DEFAULT_TIMEOUT_MS) {
  const controller = typeof AbortController !== "undefined" ? new AbortController() : null;
  const timer = controller ? setTimeout(() => controller.abort(), timeoutMs) : null;
  try {
    return await fetchImpl(url, controller ? { ...options, signal: controller.signal } : options);
  } finally {
    if (timer) clearTimeout(timer);
  }
}

function stripTxtQuotes(raw) {
  return String(raw || "").trim().replace(/^"(.*)"$/, "$1").replace(/"\s+"/g, "");
}

/**
 * Query DNS-over-HTTPS via Cloudflare JSON API, falling back to Google DoH.
 */
export async function queryDnsOverHttps(name, type, { fetchImpl = globalThis.fetch, timeoutMs = DEFAULT_TIMEOUT_MS } = {}) {
  const encodedName = encodeURIComponent(name);
  const encodedType = encodeURIComponent(type);
  const attempts = [
    {
      provider: "Cloudflare DoH",
      url: `${CLOUDFLARE_DOH}?name=${encodedName}&type=${encodedType}`,
      headers: { Accept: "application/dns-json" },
    },
    {
      provider: "Google DoH",
      url: `${GOOGLE_DOH}?name=${encodedName}&type=${encodedType}`,
      headers: { Accept: "application/json" },
    },
  ];
  let lastError = null;
  for (const attempt of attempts) {
    try {
      const resp = await fetchWithTimeout(fetchImpl, attempt.url, { method: "GET", headers: attempt.headers }, timeoutMs);
      if (!resp.ok) {
        lastError = new Error(`${attempt.provider} HTTP ${resp.status}`);
        continue;
      }
      const data = await resp.json();
      const answers = Array.isArray(data.Answer) ? data.Answer.map((a) => stripTxtQuotes(a.data)) : [];
      return {
        ok: true,
        provider: attempt.provider,
        origin: new URL(attempt.url).origin,
        status: data.Status ?? 0,
        ad: Boolean(data.AD),
        answers,
      };
    } catch (error) {
      lastError = error;
    }
  }
  return {
    ok: false,
    provider: "DoH unavailable",
    origin: null,
    status: -1,
    ad: false,
    answers: [],
    error: lastError ? lastError.message : "DNS query failed",
  };
}

/**
 * Inspect SPF, DMARC, CAA, MX, MTA-STS, TLS-RPT, and DNSSEC via live DoH.
 */
export async function inspectDomainDns(domain, { fetchImpl = globalThis.fetch, timeoutMs = DEFAULT_TIMEOUT_MS } = {}) {
  const [txtRes, dmarcRes, caaRes, mxRes, mtaStsRes, tlsRptRes, dnskeyRes] = await Promise.all([
    queryDnsOverHttps(domain, "TXT", { fetchImpl, timeoutMs }),
    queryDnsOverHttps(`_dmarc.${domain}`, "TXT", { fetchImpl, timeoutMs }),
    queryDnsOverHttps(domain, "CAA", { fetchImpl, timeoutMs }),
    queryDnsOverHttps(domain, "MX", { fetchImpl, timeoutMs }),
    queryDnsOverHttps(`_mta-sts.${domain}`, "TXT", { fetchImpl, timeoutMs }),
    queryDnsOverHttps(`_smtp._tls.${domain}`, "TXT", { fetchImpl, timeoutMs }),
    queryDnsOverHttps(domain, "DNSKEY", { fetchImpl, timeoutMs }),
  ]);

  const providersUsed = Array.from(new Set(
    [txtRes, dmarcRes, caaRes, mxRes, mtaStsRes, tlsRptRes, dnskeyRes]
      .map((r) => r.origin)
      .filter(Boolean),
  ));

  const spfRecord = txtRes.answers.find((r) => /^v=spf1(\s|$)/i.test(r)) || null;
  let spfStrength = "missing";
  let spfAll = null;
  if (spfRecord) {
    if (/(?:^|\s)-all(?:\s|$)/i.test(spfRecord)) {
      spfStrength = "strict";
      spfAll = "-all";
    } else if (/(?:^|\s)~all(?:\s|$)/i.test(spfRecord)) {
      spfStrength = "softfail";
      spfAll = "~all";
    } else if (/(?:^|\s)\+all(?:\s|$)/i.test(spfRecord)) {
      spfStrength = "permissive-unsafe";
      spfAll = "+all";
    } else {
      spfStrength = "neutral";
      spfAll = "?all";
    }
  }

  const dmarcRecord = dmarcRes.answers.find((r) => /^v=DMARC1\b/i.test(r)) || null;
  let dmarcPolicy = "missing";
  let dmarcRua = false;
  if (dmarcRecord) {
    const pMatch = /(?:^|[;\s])p=([a-z]+)/i.exec(dmarcRecord);
    dmarcPolicy = pMatch ? pMatch[1].toLowerCase() : "unknown";
    dmarcRua = /(?:^|[;\s])rua=/i.test(dmarcRecord);
  }

  const caaRecords = caaRes.answers.filter(Boolean);
  const mxRecords = mxRes.answers.filter(Boolean);
  const nullMx = mxRecords.some((m) => /^0\s+\.$/.test(m.trim()));
  const mtaStsRecord = mtaStsRes.answers.find((r) => /^v=STSv1\b/i.test(r)) || null;
  const tlsRptRecord = tlsRptRes.answers.find((r) => /^v=TLSRPTv1\b/i.test(r)) || null;
  const dnssecValidated = Boolean(txtRes.ad || dnskeyRes.ad || dnskeyRes.answers.length > 0);

  // Deterministic 0-100 DNS & Email Transport Trust Score
  let score = 20;
  const findings = [];

  if (spfStrength === "strict") {
    score += 20;
  } else if (spfStrength === "softfail") {
    score += 15;
    findings.push({ severity: "low", code: "SPF_SOFTFAIL", message: "SPF uses ~all (softfail) rather than strict -all (RFC 7208)." });
  } else if (spfStrength === "permissive-unsafe") {
    findings.push({ severity: "high", code: "SPF_PLUS_ALL", message: "SPF allows +all, permitting arbitrary sender spoofing." });
  } else {
    findings.push({ severity: "high", code: "SPF_MISSING", message: "No SPF TXT record found at apex domain (RFC 7208)." });
  }

  if (dmarcPolicy === "reject") {
    score += 25;
  } else if (dmarcPolicy === "quarantine") {
    score += 20;
  } else if (dmarcPolicy === "none") {
    score += 8;
    findings.push({ severity: "medium", code: "DMARC_MONITOR_ONLY", message: "DMARC policy is p=none (monitoring only, does not block spoofed mail)." });
  } else {
    findings.push({ severity: "high", code: "DMARC_MISSING", message: "No _dmarc TXT record published (RFC 7489 / NIS2 email hygiene gap)." });
  }
  if (dmarcRecord && !dmarcRua) {
    findings.push({ severity: "low", code: "DMARC_NO_RUA", message: "DMARC record lacks aggregate reporting (rua=)." });
  }

  if (caaRecords.length > 0) {
    score += 10;
  } else {
    findings.push({ severity: "low", code: "CAA_MISSING", message: "No CAA record restricts which Certificate Authorities may issue TLS certificates (RFC 8659)." });
  }

  if (dnssecValidated) {
    score += 15;
  } else {
    findings.push({ severity: "medium", code: "DNSSEC_UNSIGNED", message: "DNSSEC Authenticated Data (AD) flag not set for this domain." });
  }

  if (mtaStsRecord) {
    score += 5;
  }
  if (tlsRptRecord) {
    score += 5;
  }

  score = Math.max(0, Math.min(100, score));
  const ok = txtRes.ok || dmarcRes.ok;

  return {
    ok,
    source: txtRes.provider || "DNS-over-HTTPS",
    originsContacted: providersUsed,
    score,
    grade: scoreToGrade(score),
    dnssecValidated,
    spf: { present: Boolean(spfRecord), strength: spfStrength, allQualifier: spfAll, record: spfRecord },
    dmarc: { present: Boolean(dmarcRecord), policy: dmarcPolicy, hasRua: dmarcRua, record: dmarcRecord },
    caa: { present: caaRecords.length > 0, count: caaRecords.length, records: caaRecords.slice(0, 6) },
    mx: { count: mxRecords.length, nullMx, records: mxRecords.slice(0, 6) },
    mtaSts: { present: Boolean(mtaStsRecord), record: mtaStsRecord },
    tlsRpt: { present: Boolean(tlsRptRecord), record: tlsRptRecord },
    findings,
  };
}

function extractRegistrar(rdapData) {
  const entities = Array.isArray(rdapData?.entities) ? rdapData.entities : [];
  for (const ent of entities) {
    const roles = Array.isArray(ent.roles) ? ent.roles : [];
    if (roles.includes("registrar")) {
      const vcard = Array.isArray(ent.vcardArray) && Array.isArray(ent.vcardArray[1]) ? ent.vcardArray[1] : [];
      const fn = vcard.find((entry) => Array.isArray(entry) && entry[0] === "fn");
      if (fn && fn[3]) return String(fn[3]);
      if (ent.handle) return String(ent.handle);
    }
  }
  return null;
}

/**
 * Query live ICANN/IANA RDAP registration data using direct authoritative TLD RDAP
 * endpoints first (CORS-enabled) with rdap.org bootstrap fallback.
 */
export async function queryRdap(domain, { fetchImpl = globalThis.fetch, timeoutMs = DEFAULT_TIMEOUT_MS, now = new Date() } = {}) {
  const apexParts = domain.split(".");
  const lookupDomain = apexParts.length > 2 ? apexParts.slice(-2).join(".") : domain;
  const tld = apexParts[apexParts.length - 1]?.toLowerCase() || "";
  if (!Object.hasOwn(DIRECT_RDAP_SERVERS, tld)) {
    return {
      ok: false,
      source: "IANA RDAP Bootstrap",
      lookupDomain,
      origin: null,
      error: `TLD ".${tld}" does not publish an IANA browser-CORS RDAP endpoint (use the Domain Security or NIS2 MCP pillar for server-side registry checks).`,
      registrar: null,
      createdIso: null,
      expiresIso: null,
      ageDays: null,
      statuses: [],
      dnssecDelegationSigned: null,
    };
  }
  const endpoints = [`${DIRECT_RDAP_SERVERS[tld]}${encodeURIComponent(lookupDomain)}`];

  let lastError = "RDAP unavailable";
  let lastOrigin = "https://rdap.org";
  for (const url of endpoints) {
    lastOrigin = new URL(url).origin;
    try {
      const resp = await fetchWithTimeout(fetchImpl, url, {
        method: "GET",
        headers: { Accept: "application/rdap+json, application/json" },
      }, timeoutMs);
      if (!resp.ok) {
        lastError = `RDAP returned HTTP ${resp.status} for ${lookupDomain}`;
        continue;
      }
      const data = await resp.json();
      const events = Array.isArray(data.events) ? data.events : [];
      const createdEvent = events.find((e) => e.eventAction === "registration");
      const expiryEvent = events.find((e) => e.eventAction === "expiration");
      const createdIso = createdEvent?.eventDate || null;
      const expiresIso = expiryEvent?.eventDate || null;
      let ageDays = null;
      if (createdIso) {
        const ts = Date.parse(createdIso);
        if (Number.isFinite(ts)) {
          ageDays = Math.max(0, Math.floor((now.getTime() - ts) / 86400000));
        }
      }
      return {
        ok: true,
        source: "ICANN RDAP",
        lookupDomain,
        origin: lastOrigin,
        registrar: extractRegistrar(data),
        createdIso,
        expiresIso,
        ageDays,
        statuses: Array.isArray(data.status) ? data.status.slice(0, 8) : [],
        dnssecDelegationSigned: typeof data?.secureDNS?.delegationSigned === "boolean"
          ? data.secureDNS.delegationSigned
          : null,
      };
    } catch (error) {
      lastError = error.message;
    }
  }
  return {
    ok: false,
    source: "ICANN RDAP",
    lookupDomain,
    origin: lastOrigin,
    error: `${lastError} (some ccTLDs such as .de do not serve public browser CORS RDAP).`,
    registrar: null,
    createdIso: null,
    expiresIso: null,
    ageDays: null,
    statuses: [],
    dnssecDelegationSigned: null,
  };
}

/**
 * Probe whether a public origin/subpath publishes a conforming Open Agentic Web
 * MVP Profile 0.3 site (agent-manifest.json, .network.json, links.json, bridge, A2A card).
 */
export async function probeOpenAgenticSite(baseUrl, { fetchImpl = globalThis.fetch, timeoutMs = DEFAULT_TIMEOUT_MS } = {}) {
  const normalizedBase = baseUrl.endsWith("/") ? baseUrl : `${baseUrl}/`;
  const manifestUrl = new URL("agent-manifest.json", normalizedBase).href;
  const origin = new URL(normalizedBase).origin;
  const checks = [];

  try {
    const manifestResp = await fetchWithTimeout(fetchImpl, manifestUrl, { method: "GET" }, timeoutMs);
    if (!manifestResp.ok) {
      return {
        detected: false,
        origin,
        manifestUrl,
        summary: `No public Open Agentic Web manifest found at ${manifestUrl} (HTTP ${manifestResp.status}).`,
        checks: [{ check: "agent-manifest.json", passed: false, detail: `HTTP ${manifestResp.status}` }],
      };
    }
    const manifestText = await manifestResp.text();
    const manifest = JSON.parse(manifestText);
    const manifestSha256 = await sha256Hex(manifestText);
    checks.push({ check: "agent-manifest.json", passed: true, detail: `200 OK (SHA-256 ${manifestSha256.slice(0, 12)}…)` });

    const netEntry = Array.isArray(manifest.networks) ? manifest.networks[0] : null;
    const peerPolicyMode = manifest.peer_policy?.mode || "unspecified";
    const allowedPeers = Array.isArray(manifest.allowed_peers) ? manifest.allowed_peers : [];
    const byokRouter = manifest.llm_router?.byok_router || manifest.llm_router?.base_url || null;

    checks.push({
      check: "peer_policy.mode",
      passed: peerPolicyMode === "closed",
      detail: peerPolicyMode === "closed" ? `closed (${allowedPeers.length} allowed peers)` : `mode="${peerPolicyMode}" (closed recommended)`,
    });
    checks.push({
      check: "BYOK / pluggable inference",
      passed: Boolean(byokRouter),
      detail: byokRouter ? `router ${byokRouter}` : "no llm_router configured",
    });

    let networkSha256 = null;
    let agentCount = 0;
    let frontMan = netEntry?.front_man || null;
    let networkUrl = null;
    if (netEntry?.hocon) {
      networkUrl = new URL(netEntry.hocon, normalizedBase).href;
      try {
        const netResp = await fetchWithTimeout(fetchImpl, networkUrl, { method: "GET" }, timeoutMs);
        if (netResp.ok) {
          const netText = await netResp.text();
          networkSha256 = await sha256Hex(netText);
          const netJson = JSON.parse(netText);
          agentCount = Array.isArray(netJson.tools) ? netJson.tools.length : 0;
          checks.push({
            check: "Resolved .network.json",
            passed: agentCount > 0,
            detail: `${agentCount} agent(s), SHA-256 ${networkSha256.slice(0, 12)}…`,
          });
        } else {
          checks.push({ check: "Resolved .network.json", passed: false, detail: `HTTP ${netResp.status}` });
        }
      } catch (error) {
        checks.push({ check: "Resolved .network.json", passed: false, detail: error.message });
      }
    }

    const bridgeRel = manifest.actions?.bridge || null;
    let bridgeReachable = false;
    if (bridgeRel) {
      try {
        const bridgeUrl = new URL(bridgeRel, normalizedBase).href;
        const bResp = await fetchWithTimeout(fetchImpl, bridgeUrl, { method: "GET" }, timeoutMs);
        bridgeReachable = bResp.ok;
        checks.push({ check: "Action bridge", passed: bridgeReachable, detail: bResp.ok ? `${bridgeRel} reachable` : `HTTP ${bResp.status}` });
      } catch (error) {
        checks.push({ check: "Action bridge", passed: false, detail: error.message });
      }
    }

    const passedCount = checks.filter((c) => c.passed).length;
    return {
      detected: true,
      origin,
      brand: manifest.brand || netEntry?.name || origin,
      networkName: netEntry?.name || null,
      frontMan,
      agentCount,
      peerPolicyMode,
      allowedPeers,
      byokRouter,
      bridgeReachable,
      manifestUrl,
      networkUrl,
      manifestSha256,
      networkSha256,
      passedChecks: passedCount,
      totalChecks: checks.length,
      summary: `Open Agentic Website detected (${manifest.brand || netEntry?.name}): ${passedCount}/${checks.length} MVP 0.3 checks passed, ${agentCount} agent(s), peer_policy=${peerPolicyMode}.`,
      checks,
    };
  } catch (error) {
    return {
      detected: false,
      origin,
      manifestUrl,
      summary: `No public CORS-readable Open Agentic Web manifest at ${manifestUrl} (${error.message}).`,
      checks: [{ check: "agent-manifest.json", passed: false, detail: error.message }],
    };
  }
}

/**
 * Call a live tool on Liebreich Software's CORS-enabled Streamable HTTP MCP server
 * (JSON-RPC 2.0, zero auth free tier) and automatically verify any Ed25519 proof in browser.
 */
export async function callLiebreichMcpTool(toolName, args, {
  mcpUrl = LIEBREICH_MCP_URL,
  fetchImpl = globalThis.fetch,
  timeoutMs = 15000,
  verifyProof = true,
  jwks = null,
} = {}) {
  const started = Date.now();
  try {
    const resp = await fetchWithTimeout(fetchImpl, mcpUrl, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Accept: "application/json, text/event-stream",
        "MCP-Protocol-Version": "2025-03-26",
      },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: Date.now(),
        method: "tools/call",
        params: { name: toolName, arguments: args || {} },
      }),
    }, timeoutMs);

    const elapsedMs = Date.now() - started;
    if (!resp.ok) {
      const errText = await resp.text().catch(() => "");
      return {
        ok: false,
        source: "Liebreich Live MCP",
        origin: new URL(mcpUrl).origin,
        toolName,
        status: resp.status,
        elapsedMs,
        error: `MCP HTTP ${resp.status}${errText ? `: ${errText.slice(0, 180)}` : ""}`,
      };
    }

    const rawBody = await resp.text();
    let rpc;
    if (rawBody.trim().startsWith("{")) {
      rpc = JSON.parse(rawBody);
    } else {
      const dataLine = rawBody.split("\n").map((l) => l.trim()).find((l) => l.startsWith("data:") && l.includes("{"));
      if (!dataLine) {
        throw new Error("Unparseable MCP response payload.");
      }
      rpc = JSON.parse(dataLine.slice(5).trim());
    }

    if (rpc.error) {
      return {
        ok: false,
        source: "Liebreich Live MCP",
        origin: new URL(mcpUrl).origin,
        toolName,
        elapsedMs,
        error: `MCP error ${rpc.error.code}: ${rpc.error.message}`,
      };
    }

    const content = rpc.result?.content || [];
    const textPart = content.map((c) => (c.type === "text" ? c.text : JSON.stringify(c))).join("\n");
    let parsedData = null;
    try {
      parsedData = JSON.parse(textPart);
    } catch {
      parsedData = { rawText: textPart };
    }

    if (rpc.result?.isError) {
      return {
        ok: false,
        source: "Liebreich Live MCP",
        origin: new URL(mcpUrl).origin,
        toolName,
        elapsedMs,
        error: parsedData?.error || textPart.slice(0, 220),
        data: parsedData,
      };
    }

    let ed25519 = null;
    if (verifyProof && parsedData && typeof parsedData === "object" && parsedData.proof) {
      ed25519 = await verifyLiebreichAttestation(parsedData, { jwks, fetchImpl });
    }

    return {
      ok: true,
      source: "Liebreich Live MCP (EU)",
      origin: new URL(mcpUrl).origin,
      toolName,
      elapsedMs,
      data: parsedData,
      ed25519,
    };
  } catch (error) {
    return {
      ok: false,
      source: "Liebreich Live MCP",
      origin: new URL(mcpUrl).origin,
      toolName,
      elapsedMs: Date.now() - started,
      error: error.name === "AbortError" ? "Liebreich MCP request timed out." : error.message,
    };
  }
}

/**
 * Run a single EU Compliance Pillar against Liebreich Live MCP with strict validation
 * and automatic client-side Ed25519 signature verification.
 */
export async function runEuCompliancePillar(pillarId, target, options = {}) {
  const checked = validatePillarTarget(pillarId, target);
  if (!checked.ok) {
    return { ok: false, reason: checked.reason, field: checked.field };
  }
  const mcpResult = await callLiebreichMcpTool(checked.framework.mcpTool, checked.mcpArgs, options);
  if (!mcpResult.ok) {
    return {
      ok: false,
      pillar: checked.framework.id,
      frameworkName: checked.framework.name,
      citation: checked.framework.citation,
      target: checked.normalizedTarget,
      source: mcpResult.source,
      reason: mcpResult.error,
      elapsedMs: mcpResult.elapsedMs,
    };
  }
  const d = mcpResult.data || {};
  const score =
    d.overallScore ??
    d.privacyScore ??
    d.accessibilityScore ??
    d.cyberHygieneScore ??
    d.score ??
    d.grades?.securityScore ??
    (typeof d.overallRiskScore === "number" ? Math.max(0, 100 - d.overallRiskScore) : null);
  const grade =
    d.overallGrade ??
    d.grade ??
    d.grades?.securityGrade ??
    (score !== null ? scoreToGrade(score) : null);

  let summary = d.summary || d.kybSummary || "";
  if (!summary) {
    if (checked.framework.id === "dsgvo" && score !== null) {
      summary = `GDPR/DSGVO ${score}/100 (${grade}) — ${d.abmahnRisk || "assessed"}, ${d.trackingCookieCount ?? 0} tracking cookies, ${d.externalFontCount ?? 0} external fonts, ${d.eagerTrackerCount ?? 0} eager trackers.`;
    } else if (checked.framework.id === "bfsg" && score !== null) {
      summary = `WCAG 2.2 AA / BFSG ${score}/100 (${grade}) — ${d.bfsgComplianceStatus || "assessed"}, ${d.findingCount ?? 0} finding(s), accessibility statement: ${d.hasAccessibilityStatement ? "present" : "missing"}.`;
    } else if (checked.framework.id === "nis2") {
      summary = `NIS2/DORA Supplier KYB: decision ${d.onboardingDecision || "assessed"}, cyber hygiene ${d.cyberHygieneScore ?? "N/A"}/100, KYB identity ${d.kybIdentityScore ?? "N/A"}/100, TLS ${d.tlsVersion || "unknown"}.`;
    } else {
      summary = d.onboardingDecision || d.decision || d.status || `${checked.framework.name} completed for ${checked.normalizedTarget}.`;
    }
  }

  return {
    ok: true,
    pillar: checked.framework.id,
    frameworkName: checked.framework.name,
    citation: checked.framework.citation,
    target: checked.normalizedTarget,
    source: mcpResult.source,
    elapsedMs: mcpResult.elapsedMs,
    score,
    grade,
    summary,
    ed25519: mcpResult.ed25519,
    rawReport: d,
    egressPrivacy: {
      originContacted: mcpResult.origin,
      privateSlyDataBytesSent: 0,
    },
  };
}

/**
 * Complete live open-protocol trust audit (Cloudflare/Google DoH + ICANN RDAP +
 * optional Open Agentic Web MVP 0.3 probe). Runs 100% client-side with zero AI key.
 */
export async function auditDomainTrust({ domain, includeOawProbe = true }, options = {}) {
  const checked = normalizePublicDomain(domain);
  if (!checked.ok) {
    return { ok: false, reason: checked.reason, field: checked.field };
  }

  const startedAtIso = new Date().toISOString();
  const [dns, rdap, oaw] = await Promise.all([
    inspectDomainDns(checked.domain, options),
    queryRdap(checked.domain, options),
    includeOawProbe ? probeOpenAgenticSite(checked.url, options) : Promise.resolve(null),
  ]);

  // Weighted composite score from live verified telemetry
  let overallScore = dns.score;
  if (rdap.ok) {
    let rdapBonus = 0;
    if (rdap.ageDays !== null && rdap.ageDays >= 365) rdapBonus += 5;
    else if (rdap.ageDays !== null && rdap.ageDays < 90) rdapBonus -= 10;
    if (rdap.statuses.some((s) => /transferprohibited/i.test(s))) rdapBonus += 3;
    overallScore = Math.max(0, Math.min(100, overallScore + rdapBonus));
  }

  const originsContacted = Array.from(new Set([
    ...(dns.originsContacted || []),
    rdap.origin,
    oaw ? oaw.origin : null,
  ].filter(Boolean)));

  return {
    ok: true,
    domain: checked.domain,
    url: checked.url,
    auditedAtIso: startedAtIso,
    overallScore,
    overallGrade: scoreToGrade(overallScore),
    dns,
    rdap,
    oaw,
    egressPrivacy: {
      originsContacted,
      privateSlyDataBytesSent: 0,
    },
  };
}
