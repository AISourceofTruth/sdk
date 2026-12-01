// @aisourceoftruth/sdk/gate - the publish gate every site puts in front of the
// registry. Records are permanent and public (sealing hides a body, never the
// digest, time or publisher), so the only real control is not sending the wrong
// thing. The gate fails closed:
//
//   - Off unless AISOT_PUBLISH_MODE says otherwise; each record kind needs its
//     own entry in AISOT_PUBLISH_KINDS.
//   - Each kind builds its record from named fields (an allowlist builder); the
//     gate refuses top-level keys the record profile does not define.
//   - A scanner refuses anything shaped like a secret or personal data, and any
//     record over the size cap. Findings name the rule and the path, never the
//     matched text, so logs do not repeat what they caught.
//   - "manual" kinds return the record for a person to approve; the site keeps
//     its own approval queue and calls publishApproved() later, which checks the
//     record again.
//
// The Python twin is aisot.gate (packages/python/aisot/gate.py). Both read the
// same test vectors (spec/publish-gate-vectors.json).

import { AisotClient } from "./index.js";

export const DEFAULT_MAX_BYTES = 16384;
export const MODES = ["off", "dry-run", "live"];

/** Top-level keys each record profile defines (spec/record-schema.md). */
export const PROFILE_KEYS = {
  provenance: ["profile", "artifact", "creator", "model", "inputs", "lineage", "code", "edited_by", "created_at"],
  verification: ["profile", "artifact", "pipeline", "claims", "summary", "licenses", "judge", "lineage", "created_at"],
  incident: ["profile", "artifact", "incident", "attribution", "lineage", "created_at"],
  evidence: ["profile", "artifact", "evidence", "amends", "uploader", "created_at"],
  checkpoint: ["profile", "artifact", "checkpoint", "created_at"],
  // Graded research (spec/record-schema.md, "Graded research"; RepoOps LDG-2277).
  // The registry also takes lineage and report on these; a kind that sends them
  // lists them in extraKeys.
  research_call: ["profile", "artifact", "call", "created_at"],
  research_grade: ["profile", "artifact", "grade", "created_at"],
};

/** Patterns that must never reach the registry. Order is irrelevant; every
 *  string (keys included) is checked against every rule. */
export const SCAN_RULES = [
  { id: "private_key", re: /-----BEGIN [A-Z ]*PRIVATE KEY-----/ },
  { id: "jwt", re: /\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}/ },
  { id: "bearer_token", re: /\bBearer\s+[A-Za-z0-9._~+/-]{16,}/i },
  { id: "stripe_key", re: /\b(?:sk|rk|pk)_(?:live|test)_[A-Za-z0-9]{8,}/ },
  { id: "webhook_secret", re: /\bwhsec_[A-Za-z0-9+/=]{16,}/ },
  { id: "llm_api_key", re: /\bsk-(?:ant-|proj-|or-)?[A-Za-z0-9_-]{20,}/ },
  { id: "aisot_client_secret", re: /\bcsk_[A-Za-z0-9_-]{8,}/ },
  { id: "github_token", re: /\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})/ },
  { id: "slack_token", re: /\bxox[abposr]-[A-Za-z0-9-]{10,}/ },
  { id: "aws_key", re: /\bAKIA[0-9A-Z]{16}\b/ },
  { id: "google_api_key", re: /\bAIza[0-9A-Za-z_-]{35}\b/ },
  { id: "npm_token", re: /\bnpm_[A-Za-z0-9]{36}\b/ },
  { id: "pypi_token", re: /\bpypi-[A-Za-z0-9_-]{50,}/ },
  { id: "credentials_in_url", re: /\b[a-z][a-z0-9+.-]*:\/\/[^\s/:@]+:[^\s/@]+@/i },
  { id: "email", re: /[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}/ },
  { id: "phone", re: /(?:\+\d{1,3}[ .-]?)?\(?\b\d{3}\)?[ .-]\d{3}[ .-]\d{4}\b/ },
  { id: "us_ssn", re: /\b\d{3}-\d{2}-\d{4}\b/ },
];

const CARD_RUN = /\b(?:\d[ -]?){14,15}\d\b/g;

function luhn(digits) {
  let sum = 0;
  for (let i = 0; i < digits.length; i++) {
    let d = digits.charCodeAt(digits.length - 1 - i) - 48;
    if (i % 2 === 1) {
      d *= 2;
      if (d > 9) d -= 9;
    }
    sum += d;
  }
  return sum % 10 === 0;
}

function scanString(s, path, out) {
  for (const rule of SCAN_RULES) if (rule.re.test(s)) out.push({ rule: rule.id, path });
  for (const m of s.match(CARD_RUN) || []) {
    const digits = m.replace(/[ -]/g, "");
    if ((digits.length === 15 || digits.length === 16) && luhn(digits)) {
      out.push({ rule: "card_number", path });
      break;
    }
  }
}

function walk(v, path, out) {
  if (typeof v === "string") scanString(v, path, out);
  else if (Array.isArray(v)) v.forEach((x, i) => walk(x, `${path}[${i}]`, out));
  else if (v && typeof v === "object") {
    for (const [k, x] of Object.entries(v)) {
      const p = path ? `${path}.${k}` : k;
      scanString(k, p, out);
      walk(x, p, out);
    }
  }
}

/** Scan a record for secrets, personal data and size. Returns findings
 *  [{ rule, path }]; an empty list means the record may be sent. */
export function scanRecord(record, { maxBytes = DEFAULT_MAX_BYTES } = {}) {
  const out = [];
  const bytes = new TextEncoder().encode(JSON.stringify(record)).length;
  if (bytes > maxBytes) out.push({ rule: "too_large", path: "" });
  walk(record, "", out);
  return out;
}

/** Refuse a wrong profile and any top-level key the profile does not define,
 *  unless the kind lists it in extraKeys. */
export function checkShape(record, profile, extraKeys = []) {
  const out = [];
  const allowed = PROFILE_KEYS[profile];
  if (!allowed) return [{ rule: "unknown_profile", path: "profile" }];
  if (!record || typeof record !== "object" || Array.isArray(record)) return [{ rule: "not_an_object", path: "" }];
  if (record.profile !== profile) out.push({ rule: "profile_mismatch", path: "profile" });
  for (const k of Object.keys(record)) if (!allowed.includes(k) && !extraKeys.includes(k)) out.push({ rule: "unlisted_key", path: k });
  return out;
}

/** PKCS8 PEM (P-256) to a private JWK, so a key can live in one env var. */
export async function pemToJwk(pem) {
  const b64 = pem.replace(/-----[A-Z ]+-----/g, "").replace(/\s+/g, "");
  const der = Uint8Array.from(atob(b64), (c) => c.charCodeAt(0));
  const key = await crypto.subtle.importKey("pkcs8", der, { name: "ECDSA", namedCurve: "P-256" }, true, ["sign"]);
  return crypto.subtle.exportKey("jwk", key);
}

function parseKinds(list) {
  return new Set(
    String(list || "")
      .split(",")
      .map((s) => s.trim())
      .filter(Boolean),
  );
}

export class PublishGate {
  /**
   * @param {object} opts
   * @param {Record<string, { profile: string, build: (item: any) => object, approval?: "auto" | "manual", extraKeys?: string[] }>} opts.kinds
   * @param {"off" | "dry-run" | "live"} [opts.mode]
   * @param {Iterable<string>} [opts.enabledKinds]
   * @param {{ origin?: string, clientId?: string, clientSecret?: string, keyId?: string, privateJwk?: object, privateKeyPem?: string }} [opts.credentials]
   * @param {number} [opts.maxBytes]
   * @param {(event: object) => void} [opts.log]
   * @param {typeof fetch} [opts.fetch]
   */
  constructor({ kinds, mode = "off", enabledKinds = [], credentials = {}, maxBytes = DEFAULT_MAX_BYTES, log, fetch } = {}) {
    if (!MODES.includes(mode)) throw new Error(`AISOT_PUBLISH_MODE must be one of ${MODES.join(", ")}`);
    this.kinds = kinds || {};
    this.mode = mode;
    this.enabled = new Set(enabledKinds);
    this.credentials = credentials;
    this.maxBytes = maxBytes;
    this.log = log || (() => {});
    this._fetch = fetch;
    this._client = null;
    this._tokenExpires = 0;
  }

  /** Settings from the environment: AISOT_PUBLISH_MODE, AISOT_PUBLISH_KINDS,
   *  AISOT_REGISTRY_ORIGIN, AISOT_REGISTRY_CLIENT_ID, AISOT_REGISTRY_CLIENT_SECRET,
   *  AISOT_REGISTRY_KEY_ID, and AISOT_REGISTRY_PRIVATE_KEY_PEM or
   *  AISOT_REGISTRY_PRIVATE_JWK (JSON). */
  static fromEnv(env, kinds, opts = {}) {
    return new PublishGate({
      ...opts,
      kinds,
      mode: env.AISOT_PUBLISH_MODE || "off",
      enabledKinds: parseKinds(env.AISOT_PUBLISH_KINDS),
      credentials: {
        origin: env.AISOT_REGISTRY_ORIGIN || "https://aisourceoftruth.com",
        clientId: env.AISOT_REGISTRY_CLIENT_ID,
        clientSecret: env.AISOT_REGISTRY_CLIENT_SECRET,
        keyId: env.AISOT_REGISTRY_KEY_ID,
        privateKeyPem: env.AISOT_REGISTRY_PRIVATE_KEY_PEM,
        privateJwk: env.AISOT_REGISTRY_PRIVATE_JWK ? JSON.parse(env.AISOT_REGISTRY_PRIVATE_JWK) : undefined,
      },
    });
  }

  _check(kindName, record) {
    const kind = this.kinds[kindName];
    return [...checkShape(record, kind.profile, kind.extraKeys || []), ...scanRecord(record, { maxBytes: this.maxBytes })];
  }

  /** Build and check a record without sending it.
   *  status: "off" | "disabled" | "blocked" | "ready". */
  prepare(kindName, item) {
    if (this.mode === "off") return { status: "off", kind: kindName };
    const kind = this.kinds[kindName];
    if (!kind) return { status: "blocked", kind: kindName, findings: [{ rule: "unknown_kind", path: "" }] };
    if (!this.enabled.has(kindName)) return { status: "disabled", kind: kindName };
    let record;
    try {
      record = kind.build(item);
    } catch (e) {
      return { status: "blocked", kind: kindName, findings: [{ rule: "build_failed", path: String(e && e.message ? e.message : e).slice(0, 200) }] };
    }
    const findings = this._check(kindName, record);
    if (findings.length) return { status: "blocked", kind: kindName, findings };
    return { status: "ready", kind: kindName, record, approval: kind.approval || "manual" };
  }

  /** Build, check and (for "auto" kinds) send. Returns the prepare() result
   *  with status "needs-approval", "dry-run" or "published" when it gets past
   *  the checks. Never throws for a blocked record; registry errors throw. */
  async submit(kindName, item, { idempotencyKey } = {}) {
    const p = this.prepare(kindName, item);
    if (p.status !== "ready") {
      this.log({ status: p.status, kind: kindName, findings: p.findings });
      return p;
    }
    if (p.approval === "manual") {
      this.log({ status: "needs-approval", kind: kindName });
      return { ...p, status: "needs-approval" };
    }
    return this._send(kindName, p.record, idempotencyKey);
  }

  /** Send a record a person approved. Checks it again first, so an approval
   *  queue that was edited by hand still cannot leak. */
  async publishApproved(kindName, record, { idempotencyKey } = {}) {
    if (this.mode === "off") return { status: "off", kind: kindName };
    if (!this.kinds[kindName]) return { status: "blocked", kind: kindName, findings: [{ rule: "unknown_kind", path: "" }] };
    if (!this.enabled.has(kindName)) return { status: "disabled", kind: kindName };
    const findings = this._check(kindName, record);
    if (findings.length) {
      this.log({ status: "blocked", kind: kindName, findings });
      return { status: "blocked", kind: kindName, findings };
    }
    return this._send(kindName, record, idempotencyKey);
  }

  async _send(kindName, record, idempotencyKey) {
    if (this.mode === "dry-run") {
      this.log({ status: "dry-run", kind: kindName, record });
      return { status: "dry-run", kind: kindName, record };
    }
    const client = await this._authed();
    let out;
    try {
      out = await client.publish(record, { idempotencyKey });
    } catch (e) {
      if (e && e.status === 401) {
        this._tokenExpires = 0;
        out = await (await this._authed()).publish(record, { idempotencyKey });
      } else throw e;
    }
    this.log({ status: "published", kind: kindName, digest: out.digest, url: out.url });
    return { status: "published", kind: kindName, record, digest: out.digest, url: out.url, duplicate: out.duplicate };
  }

  async _authed() {
    const c = this.credentials;
    if (!c.clientId || !c.clientSecret || !c.keyId || !(c.privateJwk || c.privateKeyPem)) {
      throw new Error("live mode needs AISOT_REGISTRY_CLIENT_ID, _CLIENT_SECRET, _KEY_ID and _PRIVATE_KEY_PEM (or _PRIVATE_JWK)");
    }
    if (!this._client) {
      const privateJwk = c.privateJwk || (await pemToJwk(c.privateKeyPem));
      this._client = new AisotClient({ origin: c.origin, keyId: c.keyId, privateJwk, fetch: this._fetch });
    }
    if (Date.now() >= this._tokenExpires) {
      const t = await this._client.authenticate(c.clientId, c.clientSecret);
      this._tokenExpires = Date.now() + Math.max(0, (t.expires_in || 300) - 60) * 1000;
    }
    return this._client;
  }
}

/** Canonical JSON (sorted keys, no spaces) so a site and a reader hash the same
 *  bytes for the same public item. */
export function canonicalJson(v) {
  if (Array.isArray(v)) return `[${v.map(canonicalJson).join(",")}]`;
  if (v && typeof v === "object") {
    return `{${Object.keys(v)
      .filter((k) => v[k] !== undefined)
      .sort()
      .map((k) => `${JSON.stringify(k)}:${canonicalJson(v[k])}`)
      .join(",")}}`;
  }
  return JSON.stringify(v);
}

export default PublishGate;
