// Client-side Web Crypto attestation & tamper-evident passport engine.
// Implements exact RFC-8785-compatible JSON canonicalization matching
// Liebreich Software's `liebreich-attestation-v1` Ed25519 signing spec, plus
// browser-local ECDSA P-256 + SHA-256 hash-chained Compliance Passports.

import { LIEBREICH_JWKS_URL } from "./frameworks.js";

const EXCLUDED_TOP_LEVEL_KEYS = new Set(["proof", "cached"]);
const ATTESTATION_DOMAIN_PREFIX = "liebreich-attestation-v1";
const PASSPORT_DOMAIN_PREFIX = "eutrust-passport-v1";

const jwksCache = new Map();
let sessionSigningKeyPair = null;

function getSubtle() {
  const subtle = globalThis.crypto?.subtle;
  if (!subtle) {
    throw new Error("Web Crypto API (crypto.subtle) is unavailable in this environment.");
  }
  return subtle;
}

export function bytesToHex(bytes) {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}

export function base64UrlEncode(bytes) {
  let binary = "";
  for (let i = 0; i < bytes.length; i += 1) {
    binary += String.fromCharCode(bytes[i]);
  }
  const b64 = typeof btoa === "function"
    ? btoa(binary)
    : Buffer.from(bytes).toString("base64");
  return b64.replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

export function base64UrlDecode(text) {
  if (typeof text !== "string" || !text.length) {
    throw new Error("empty_base64url");
  }
  if (!/^[A-Za-z0-9\-_=]+$/.test(text)) {
    throw new Error("invalid_base64url_chars");
  }
  const padded = text.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat((4 - (text.length % 4)) % 4);
  if (typeof atob === "function") {
    const bin = atob(padded);
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i += 1) {
      out[i] = bin.charCodeAt(i);
    }
    return out;
  }
  return new Uint8Array(Buffer.from(padded, "base64"));
}

/**
 * Recursively canonicalize JSON values with lexicographically sorted keys and
 * ECMAScript-compatible number normalization (matches attestation.py).
 */
export function canonicalizeValue(value) {
  if (value === null || typeof value === "boolean" || typeof value === "string") {
    return value;
  }
  if (typeof value === "number") {
    if (!Number.isFinite(value)) {
      throw new Error("Non-finite number cannot be canonically serialized.");
    }
    if (Object.is(value, -0) || value === 0) {
      return 0;
    }
    return value;
  }
  if (Array.isArray(value)) {
    return value.map((item) => canonicalizeValue(item));
  }
  if (typeof value === "object") {
    const sorted = {};
    const keys = Object.keys(value).sort();
    for (const key of keys) {
      if (value[key] !== undefined) {
        sorted[key] = canonicalizeValue(value[key]);
      }
    }
    return sorted;
  }
  throw new Error(`Unsupported type in canonical JSON: ${typeof value}`);
}

/**
 * Produce canonical UTF-8 bytes of an attested document after stripping `proof` and `cached`.
 */
export function canonicalAttestedPayloadString(doc) {
  if (!doc || typeof doc !== "object" || Array.isArray(doc)) {
    throw new Error("Attested document must be a JSON object.");
  }
  const stripped = {};
  for (const [key, val] of Object.entries(doc)) {
    if (!EXCLUDED_TOP_LEVEL_KEYS.has(key) && val !== undefined) {
      stripped[key] = val;
    }
  }
  return JSON.stringify(canonicalizeValue(stripped));
}

export async function sha256Hex(input) {
  const bytes = typeof input === "string"
    ? new TextEncoder().encode(input)
    : input instanceof Uint8Array
      ? input
      : new Uint8Array(input);
  const digest = await getSubtle().digest("SHA-256", bytes);
  return bytesToHex(new Uint8Array(digest));
}

export async function computeAttestedPayloadSha256(doc) {
  return sha256Hex(canonicalAttestedPayloadString(doc));
}

export function buildLiebreichSigningInput(kid, issuedAtIso, payloadSha256) {
  return new TextEncoder().encode(`${ATTESTATION_DOMAIN_PREFIX}\n${kid}\n${issuedAtIso}\n${payloadSha256}`);
}

/**
 * Fetch and cache an RFC 8037 OKP Ed25519 JWKS document.
 */
export async function fetchJwks(jwksUrl = LIEBREICH_JWKS_URL, { fetchImpl = globalThis.fetch, forceRefresh = false } = {}) {
  const url = String(jwksUrl || LIEBREICH_JWKS_URL);
  if (!forceRefresh && jwksCache.has(url)) {
    return jwksCache.get(url);
  }
  const resp = await fetchImpl(url, {
    method: "GET",
    headers: { Accept: "application/json" },
  });
  if (!resp.ok) {
    throw new Error(`Failed to fetch JWKS (${resp.status}) from ${url}`);
  }
  const jwks = await resp.json();
  if (!jwks || !Array.isArray(jwks.keys)) {
    throw new Error("Invalid JWKS format: missing keys array.");
  }
  jwksCache.set(url, jwks);
  return jwks;
}

export function clearJwksCache() {
  jwksCache.clear();
}

/**
 * Verify a Liebreich Ed25519-attested JSON document 100% client-side in Web Crypto.
 * Detects 1-bit payload tampering, forged payloadSha256, unknown keys, and bad signatures.
 */
export async function verifyLiebreichAttestation(rawDoc, { jwks = null, jwksUrl = null, fetchImpl = globalThis.fetch } = {}) {
  let doc = rawDoc;
  if (typeof rawDoc === "string") {
    try {
      doc = JSON.parse(rawDoc);
    } catch (error) {
      return {
        valid: false,
        status: "INVALID_JSON",
        reason: `Could not parse JSON: ${error.message}`,
        hashMatch: false,
        signatureValid: false,
        verifiedInBrowser: true,
      };
    }
  }
  if (!doc || typeof doc !== "object" || Array.isArray(doc)) {
    return {
      valid: false,
      status: "INVALID_PROOF",
      reason: "Document must be a JSON object.",
      hashMatch: false,
      signatureValid: false,
      verifiedInBrowser: true,
    };
  }
  // Unwrap wrapper shapes { document: {...} } or { payload: {...}, proof: {...} }
  let payload = doc;
  let proof = doc.proof;
  if (!proof && doc.document && typeof doc.document === "object") {
    payload = doc.document;
    proof = doc.document.proof;
  } else if (doc.payload && doc.proof && typeof doc.payload === "object") {
    payload = doc.payload;
    proof = doc.proof;
  }

  if (!proof || typeof proof !== "object") {
    return {
      valid: false,
      status: "MISSING_PROOF",
      reason: "No cryptographic proof object attached to this report.",
      hashMatch: false,
      signatureValid: false,
      verifiedInBrowser: true,
    };
  }

  const alg = String(proof.alg || "");
  const kid = String(proof.kid || "");
  const issuedAtIso = String(proof.issuedAtIso || "");
  const expectedPayloadSha256 = String(proof.payloadSha256 || "");
  const signatureB64u = String(proof.signatureB64u || "");
  const resolvedJwksUrl = String(jwksUrl || proof.jwksUrl || LIEBREICH_JWKS_URL);

  if (alg !== "Ed25519" || !kid || !issuedAtIso || !/^[a-f0-9]{64}$/.test(expectedPayloadSha256) || !signatureB64u) {
    return {
      valid: false,
      status: "INVALID_PROOF",
      reason: "Proof object is missing required Ed25519 fields (alg, kid, issuedAtIso, payloadSha256, signatureB64u).",
      alg,
      kid,
      issuedAtIso,
      expectedPayloadSha256,
      hashMatch: false,
      signatureValid: false,
      jwksUrl: resolvedJwksUrl,
      verifiedInBrowser: true,
    };
  }

  let computedPayloadSha256;
  try {
    computedPayloadSha256 = await computeAttestedPayloadSha256(payload);
  } catch (error) {
    return {
      valid: false,
      status: "CANONICALIZATION_ERROR",
      reason: error.message,
      alg,
      kid,
      issuedAtIso,
      expectedPayloadSha256,
      hashMatch: false,
      signatureValid: false,
      jwksUrl: resolvedJwksUrl,
      verifiedInBrowser: true,
    };
  }

  const hashMatch = computedPayloadSha256 === expectedPayloadSha256;

  let jwksDoc = jwks;
  if (!jwksDoc) {
    try {
      jwksDoc = await fetchJwks(resolvedJwksUrl, { fetchImpl });
    } catch (error) {
      return {
        valid: false,
        status: "JWKS_FETCH_ERROR",
        reason: error.message,
        alg,
        kid,
        issuedAtIso,
        expectedPayloadSha256,
        computedPayloadSha256,
        hashMatch,
        signatureValid: false,
        jwksUrl: resolvedJwksUrl,
        verifiedInBrowser: true,
      };
    }
  }

  const jwk = (jwksDoc.keys || []).find((k) => k && k.kid === kid && k.kty === "OKP" && k.crv === "Ed25519");
  if (!jwk) {
    return {
      valid: false,
      status: "UNKNOWN_KEY",
      reason: `Key ID "${kid}" was not found in JWKS (${resolvedJwksUrl}).`,
      alg,
      kid,
      issuedAtIso,
      expectedPayloadSha256,
      computedPayloadSha256,
      hashMatch,
      signatureValid: false,
      jwksUrl: resolvedJwksUrl,
      verifiedInBrowser: true,
    };
  }

  let signatureBytes;
  try {
    signatureBytes = base64UrlDecode(signatureB64u);
  } catch (error) {
    return {
      valid: false,
      status: "INVALID_SIGNATURE_ENCODING",
      reason: `Malformed base64url signature: ${error.message}`,
      alg,
      kid,
      issuedAtIso,
      expectedPayloadSha256,
      computedPayloadSha256,
      hashMatch,
      signatureValid: false,
      jwksUrl: resolvedJwksUrl,
      verifiedInBrowser: true,
    };
  }

  const signingInput = buildLiebreichSigningInput(kid, issuedAtIso, expectedPayloadSha256);
  let signatureValid = false;
  try {
    const publicKey = await getSubtle().importKey(
      "jwk",
      { kty: "OKP", crv: "Ed25519", x: jwk.x, key_ops: ["verify"], ext: true },
      { name: "Ed25519" },
      false,
      ["verify"],
    );
    signatureValid = await getSubtle().verify("Ed25519", publicKey, signatureBytes, signingInput);
  } catch (error) {
    return {
      valid: false,
      status: "CRYPTO_UNSUPPORTED",
      reason: `Web Crypto Ed25519 verification unavailable: ${error.message}`,
      alg,
      kid,
      issuedAtIso,
      expectedPayloadSha256,
      computedPayloadSha256,
      hashMatch,
      signatureValid: false,
      jwksUrl: resolvedJwksUrl,
      verifiedInBrowser: true,
    };
  }

  const valid = Boolean(hashMatch && signatureValid);
  const status = valid ? "VALID" : "TAMPERED";
  let reason = "Canonical SHA-256 hash and Ed25519 signature match the published JWKS key.";
  if (!hashMatch && !signatureValid) {
    reason = "Payload hash mismatch AND invalid Ed25519 signature.";
  } else if (!hashMatch) {
    reason = "1-bit payload tampering detected: recomputed SHA-256 differs from signed payloadSha256.";
  } else if (!signatureValid) {
    reason = "Forged or corrupted Ed25519 signature: cryptographic verification failed against JWKS key.";
  }

  return {
    valid,
    status,
    reason,
    alg,
    kid,
    issuedAtIso,
    expectedPayloadSha256,
    computedPayloadSha256,
    hashMatch,
    signatureValid,
    jwksUrl: resolvedJwksUrl,
    verifiedInBrowser: true,
  };
}

/**
 * Create a 1-bit tampered clone of a Liebreich-attested document for interactive
 * verification demos without mutating the original report.
 */
export function tamperReportForDemo(report) {
  const clone = structuredClone(report);
  if (typeof clone.overallScore === "number") {
    clone.overallScore = clone.overallScore >= 100 ? 99 : clone.overallScore + 1;
  } else if (typeof clone.privacyScore === "number") {
    clone.privacyScore = clone.privacyScore >= 100 ? 99 : clone.privacyScore + 1;
  } else if (typeof clone.accessibilityScore === "number") {
    clone.accessibilityScore = clone.accessibilityScore >= 100 ? 99 : clone.accessibilityScore + 1;
  } else if (typeof clone.cyberHygieneScore === "number") {
    clone.cyberHygieneScore = clone.cyberHygieneScore >= 100 ? 99 : clone.cyberHygieneScore + 1;
  } else if (typeof clone.score === "number") {
    clone.score = clone.score >= 100 ? 99 : clone.score + 1;
  } else if (clone.grades && typeof clone.grades.securityScore === "number") {
    clone.grades.securityScore = clone.grades.securityScore >= 100 ? 99 : clone.grades.securityScore + 1;
  } else if (typeof clone.summary === "string") {
    clone.summary = `${clone.summary} [TAMPERED]`;
  } else {
    clone._tamperedBit = true;
  }
  return clone;
}

async function getSessionEcdsaKeyPair() {
  if (!sessionSigningKeyPair) {
    sessionSigningKeyPair = await getSubtle().generateKey(
      { name: "ECDSA", namedCurve: "P-256" },
      true,
      ["sign", "verify"],
    );
  }
  return sessionSigningKeyPair;
}

/**
 * Seal a browser-local EU Compliance Passport with Web Crypto SHA-256 hash-chaining
 * and an ephemeral session ECDSA P-256 signature.
 */
export async function sealCompliancePassport(passportBody, previousChainHash = "GENESIS") {
  const subtle = getSubtle();
  const keyPair = await getSessionEcdsaKeyPair();
  const publicJwk = await subtle.exportKey("jwk", keyPair.publicKey);
  const issuedAtIso = passportBody.issuedAtIso || new Date().toISOString().replace(/\.\d{3}Z$/, "Z");
  const preDigest = await sha256Hex(JSON.stringify(canonicalizeValue({ ...passportBody, issuedAtIso })));
  const passportId = passportBody.passportId || `EUT-${preDigest.slice(0, 12).toUpperCase()}`;
  const fullBody = {
    ...passportBody,
    passportId,
    issuedAtIso,
  };
  const canonical = JSON.stringify(canonicalizeValue(fullBody));
  const payloadSha256 = await sha256Hex(canonical);
  const prev = String(previousChainHash || "GENESIS");
  const chainHash = await sha256Hex(`${prev}\n${payloadSha256}`);
  const signingInput = new TextEncoder().encode(`${PASSPORT_DOMAIN_PREFIX}\n${passportId}\n${issuedAtIso}\n${chainHash}`);
  const sigBuf = await subtle.sign({ name: "ECDSA", hash: "SHA-256" }, keyPair.privateKey, signingInput);
  const signatureB64u = base64UrlEncode(new Uint8Array(sigBuf));

  return {
    ...fullBody,
    seal: {
      spec: PASSPORT_DOMAIN_PREFIX,
      alg: "ES256",
      previousChainHash: prev,
      payloadSha256,
      chainHash,
      signatureB64u,
      publicJwk: {
        kty: publicJwk.kty,
        crv: publicJwk.crv,
        x: publicJwk.x,
        y: publicJwk.y,
      },
    },
  };
}

/**
 * Independently verify a locally sealed EU Compliance Passport using only its embedded
 * public ECDSA P-256 JWK and SHA-256 hash chain.
 */
export async function verifyCompliancePassport(sealedPassport) {
  if (!sealedPassport || typeof sealedPassport !== "object" || !sealedPassport.seal) {
    return { valid: false, status: "MISSING_SEAL", reason: "No passport seal attached." };
  }
  const { seal, ...body } = sealedPassport;
  const canonical = JSON.stringify(canonicalizeValue(body));
  const computedPayloadSha256 = await sha256Hex(canonical);
  const expectedChain = await sha256Hex(`${seal.previousChainHash}\n${computedPayloadSha256}`);
  const hashMatch = computedPayloadSha256 === seal.payloadSha256 && expectedChain === seal.chainHash;

  let signatureValid = false;
  try {
    const pubKey = await getSubtle().importKey(
      "jwk",
      { ...seal.publicJwk, key_ops: ["verify"], ext: true },
      { name: "ECDSA", namedCurve: "P-256" },
      false,
      ["verify"],
    );
    const signingInput = new TextEncoder().encode(`${PASSPORT_DOMAIN_PREFIX}\n${body.passportId}\n${body.issuedAtIso}\n${seal.chainHash}`);
    signatureValid = await getSubtle().verify(
      { name: "ECDSA", hash: "SHA-256" },
      pubKey,
      base64UrlDecode(seal.signatureB64u),
      signingInput,
    );
  } catch (error) {
    return { valid: false, status: "INVALID_SEAL", reason: error.message, hashMatch, signatureValid: false };
  }

  return {
    valid: Boolean(hashMatch && signatureValid),
    status: hashMatch && signatureValid ? "VALID" : "TAMPERED",
    hashMatch,
    signatureValid,
    computedPayloadSha256,
    chainHash: expectedChain,
  };
}
