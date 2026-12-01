// @aisourceoftruth/sdk/c2pa - read a C2PA manifest store from a local file and
// fill a provenance record's `c2pa` block (add-c2pa-lookup).
//
// Runs on the publisher's machine, never on the registry: the registry only
// ever receives the digests and ids this module extracts (covenant: no content
// hosting). Dependency-free ESM on the platform WebCrypto, like the rest of the
// SDK. Hand-rolled JUMBF (ISO 19566-5) and CBOR (RFC 8949) readers, bounded
// for untrusted input.
//
// Follows C2PA Technical Specification 2.4 (spec.c2pa.org): the manifest
// store is a JUMBF superbox labelled "c2pa"; each manifest is a superbox whose
// last instance in the store is the active manifest (section 2.3.7); the
// claim (c2pa.claim.v2, or c2pa.claim) and the claim signature
// (c2pa.signature, a COSE_Sign1 with detached payload) are CBOR content boxes.
// Containers: JPEG (APP11 segments, JPEG XT), PNG ('caBX' chunk) and a raw
// .c2pa sidecar. BMFF (MP4, HEIF) and other formats are not read here.
//
// The manifest digest is SHA-256 over the active manifest superbox's contents
// (its description box and content boxes, not its own header), the hashing
// rule of section 8.4.2.3, so it equals the hash an ingredient's activeManifest
// hashed_uri carries.
//
// Validation is reported the way C2PA validators label it, but only for what
// this reader checks: the claim signature against the certificate in x5chain
// (claimSignature.validated or claimSignature.mismatch), the hashed URI of
// every referenced assertion, and a c2pa.hash.data hard binding against the
// file. It does not check timestamps, revocation or the trust list, so it
// reports "Valid" at most and never "Trusted".

const enc = new TextEncoder();
const dec = new TextDecoder("utf-8", { fatal: false });

/** The C2PA soft binding algorithm list, pinned at commit
 *  1ba294fee150f2973e1329f5b6814bacca008f88 of
 *  github.com/c2pa-org/softbinding-algorithm-list (2026-10-28). The registry
 *  pins the same list (src/constants.ts C2PA_SOFT_BINDING_ALGS; a test keeps
 *  them equal) and refuses any other algorithm name. */
export const C2PA_SOFT_BINDING_ALGS = Object.freeze([
  "com.digimarc.validate.1", "org.atsc.a336", "io.iscc.v0", "com.adobe.trustmark.Q", "com.adobe.trustmark.C", "com.adobe.icn.dense",
  "ai.steg.api", "ai.trufo.pawprint.watermark", "ai.trufo.pawprint.fingerprint", "app.overlai.watermark.1", "tv.kinetiq.watercast.48.1",
  "castLabs.watermark.1", "com.adobe.trustmark.P", "com.imatag.lamark.v1", "com.nagra.nexguard.watermark.1", "com.mentaport.watermark.1",
  "com.digicaps.fingerprint.1", "com.sonicorigin.watermark.1", "com.microsoft.invismark.1", "com.microsoft.wavmark.1",
  "ai.contentlens.image.basewmk", "ai.contentlens.image.ensemblewmk", "ai.contentlens.image.customwmk", "ai.contentlens.audio.mono",
  "ai.contentlens.audio.stereo", "es.lumatrace", "com.markany.watermark.1", "com.verimatrix.watermark.1", "com.writerslogic.zwc-watermark.1",
  "com.aiwatermark.videoseal.1", "com.aiwatermark.pixelseal.1", "com.aiwatermark.audioseal.1", "eu.sasha.softbinding.v1",
  "ai.verda.watermark.image.1", "ai.verda.watermark.video.1", "ai.verda.watermark.audio.1", "com.evixar.eaw.1", "com.evixar.efp.type3.1",
  "com.cognitive-proof.vsrmark.1", "me.deepmark.audio.vigil.128", "com.writerslogic.text-fingerprint.1", "com.writerslogic.zwc-watermark.2",
  "com.writerslogic.text-structure.1", "com.writerslogic.text-minhash.1", "io.blockfact.audio.watermark.32", "com.doverunner.watermark.1",
  "com.writerslogic.text-watermark-semantic.1", "com.joinmonolith.sha256", "com.museblossom.contentsdefence.1", "me.reconize.videoseal.1",
  "io.diker.sigi.v1", "com.adobe.hiermark.A", "com.adobe.flowmark.A", "be.immostory.videoseal.1", "com.adobe.trustmark.F",
  "com.quatvision.quatmark.1", "studio.aidr.silentcipher.1",
]);

/** The registry's caps on the c2pa block (src/constants.ts). */
export const C2PA_SOFT_BINDINGS_MAX = 16;
export const C2PA_SOFT_BINDING_VALUE_MAX_BYTES = 512;

/** JUMBF type UUIDs (C2PA 11.1.4): the first four bytes name the type. */
const TYPE = { store: "63327061", manifest: ["63326d61", "6332636d", "6332756d"], assertions: "63326173", claim: "6332636c", signature: "63326373" };

/** Bounds for untrusted input. */
const MAX_DEPTH = 32;
const MAX_ITEMS = 100000;

export class C2paError extends Error {
  /** @param {string} message */
  constructor(message) {
    super(`c2pa: ${message}`);
    this.name = "C2paError";
  }
}

function hex(b) {
  let s = "";
  for (const x of b) s += x.toString(16).padStart(2, "0");
  return s;
}
function b64(bytes) {
  let s = "";
  for (const x of bytes) s += String.fromCharCode(x);
  return btoa(s);
}
function u32(b, at) {
  return ((b[at] << 24) >>> 0) + (b[at + 1] << 16) + (b[at + 2] << 8) + b[at + 3];
}
function ascii(b, at, n) {
  return String.fromCharCode(...b.subarray(at, at + n));
}
function concat(parts) {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let at = 0;
  for (const p of parts) {
    out.set(p, at);
    at += p.length;
  }
  return out;
}

// --- containers ------------------------------------------------------------

/** The manifest store bytes inside a JPEG, PNG or raw .c2pa file, or null
 *  when the file carries none. Throws for a container this reader does not
 *  know. */
export function extractManifestStore(file) {
  const b = file instanceof Uint8Array ? file : new Uint8Array(file);
  if (b.length >= 2 && b[0] === 0xff && b[1] === 0xd8) return fromJpeg(b);
  if (b.length >= 8 && hex(b.subarray(0, 8)) === "89504e470d0a1a0a") return fromPng(b);
  if (b.length >= 8 && ascii(b, 4, 4) === "jumb") return b;
  throw new C2paError("unsupported container: this reader handles JPEG, PNG and raw .c2pa manifest stores");
}

// JPEG XT (ISO/IEC 18477-3) APP11 segments: FFEB, Lp, CI "JP", En (box
// instance), Z (packet sequence), then the JUMBF box. Every packet after the
// first repeats the box's LBox and TBox (and XLBox when LBox is 1), which
// are dropped when the packets are joined (ISO 19566-5 D.2).
function fromJpeg(b) {
  /** @type {Map<number, {z: number, data: Uint8Array}[]>} */
  const byInstance = new Map();
  let at = 2;
  while (at + 4 <= b.length) {
    if (b[at] !== 0xff) throw new C2paError("malformed JPEG segment");
    const marker = b[at + 1];
    if (marker === 0xd9 || marker === 0xda) break;
    if (marker === 0x01 || (marker >= 0xd0 && marker <= 0xd7)) {
      at += 2;
      continue;
    }
    const len = (b[at + 2] << 8) | b[at + 3];
    if (len < 2 || at + 2 + len > b.length) throw new C2paError("JPEG segment runs past the end of the file");
    if (marker === 0xeb && len >= 2 + 8 + 8 && b[at + 4] === 0x4a && b[at + 5] === 0x50) {
      const en = (b[at + 6] << 8) | b[at + 7];
      const z = u32(b, at + 8);
      const data = b.subarray(at + 12, at + 2 + len);
      const list = byInstance.get(en) ?? [];
      list.push({ z, data });
      byInstance.set(en, list);
    }
    at += 2 + len;
  }
  for (const list of byInstance.values()) {
    list.sort((x, y) => x.z - y.z);
    const first = list[0].data;
    if (first.length < 8 || ascii(first, 4, 4) !== "jumb") continue;
    const head = u32(first, 0) === 1 ? 16 : 8;
    const store = concat([first, ...list.slice(1).map((p) => p.data.subarray(head))]);
    if (isStore(store)) return store;
  }
  return null;
}

function fromPng(b) {
  let at = 8;
  while (at + 12 <= b.length) {
    const len = u32(b, at);
    const type = ascii(b, at + 4, 4);
    if (at + 12 + len > b.length) throw new C2paError("PNG chunk runs past the end of the file");
    if (type === "caBX") return b.subarray(at + 8, at + 8 + len);
    if (type === "IEND") break;
    at += 12 + len;
  }
  return null;
}

// --- JUMBF -----------------------------------------------------------------

/** One ISO BMFF style box: [start, end) in the buffer, header length and type. */
function box(b, at, limit) {
  if (at + 8 > limit) throw new C2paError("box header runs past its parent");
  let size = u32(b, at);
  const type = ascii(b, at + 4, 4);
  let head = 8;
  if (size === 1) {
    if (at + 16 > limit) throw new C2paError("box header runs past its parent");
    const hi = u32(b, at + 8);
    if (hi !== 0) throw new C2paError("box larger than 4 GiB");
    size = u32(b, at + 12);
    head = 16;
  } else if (size === 0) size = limit - at;
  if (size < head || at + size > limit) throw new C2paError(`box ${JSON.stringify(type)} runs past its parent`);
  return { start: at, end: at + size, head, type };
}

/** A JUMBF superbox: its description (type UUID, label) and child boxes. */
function superbox(b, bx, depth = 0) {
  if (depth > MAX_DEPTH) throw new C2paError("JUMBF nested too deep");
  if (bx.type !== "jumb") throw new C2paError("expected a JUMBF superbox");
  const kids = [];
  for (let at = bx.start + bx.head; at < bx.end; ) {
    const k = box(b, at, bx.end);
    kids.push(k);
    at = k.end;
    if (kids.length > MAX_ITEMS) throw new C2paError("too many boxes");
  }
  const d = kids[0];
  if (!d || d.type !== "jumd") throw new C2paError("a JUMBF superbox must start with a description box");
  const p = d.start + d.head;
  if (p + 17 > d.end) throw new C2paError("short JUMBF description box");
  const uuid = hex(b.subarray(p, p + 16));
  const toggles = b[p + 16];
  let label = "";
  if (toggles & 0x02) {
    let q = p + 17;
    while (q < d.end && b[q] !== 0) q++;
    if (q >= d.end) throw new C2paError("unterminated JUMBF label");
    label = dec.decode(b.subarray(p + 17, q));
  }
  return { box: bx, uuid, type4: uuid.slice(0, 8), label, children: kids.slice(1) };
}

function isStore(bytes) {
  try {
    const sb = superbox(bytes, box(bytes, 0, bytes.length));
    return sb.type4 === TYPE.store && sb.label === "c2pa";
  } catch {
    return false;
  }
}

/** The content of a superbox: the box contents after its header, which is
 *  what a JUMBF hashed URI covers (C2PA 8.4.2.3). */
function contents(b, sb) {
  return b.subarray(sb.box.start + sb.box.head, sb.box.end);
}

/** The data of the first content box of a type (cbor, json) in a superbox. */
function contentOf(b, sb, type) {
  const k = sb.children.find((c) => c.type === type);
  return k ? b.subarray(k.start + k.head, k.end) : null;
}

function subSuperboxes(b, sb, depth) {
  return sb.children.filter((c) => c.type === "jumb").map((c) => superbox(b, c, depth + 1));
}

// --- CBOR (lenient on key order, for outside producers; bounded) ------------

export class CborTag {
  constructor(tag, value) {
    this.tag = tag;
    this.value = value;
  }
}

/** Decode one CBOR item from bytes; trailing bytes are refused. Maps become
 *  Map, byte strings Uint8Array, tags CborTag. Indefinite lengths are
 *  accepted for strings, arrays and maps, as outside encoders may use them. */
export function decodeCbor(bytes) {
  let at = 0;
  let items = 0;
  const need = (n) => {
    if (at + n > bytes.length) throw new C2paError("CBOR runs past the end of its input");
  };
  const arg = (info) => {
    if (info < 24) return info;
    if (info === 24) { need(1); return bytes[at++]; }
    if (info === 25) { need(2); const v = (bytes[at] << 8) | bytes[at + 1]; at += 2; return v; }
    if (info === 26) { need(4); const v = u32(bytes, at); at += 4; return v; }
    if (info === 27) {
      need(8);
      const hi = u32(bytes, at), lo = u32(bytes, at + 4);
      at += 8;
      const v = hi * 2 ** 32 + lo;
      if (!Number.isSafeInteger(v)) throw new C2paError("CBOR integer too large");
      return v;
    }
    throw new C2paError("CBOR reserved additional information");
  };
  const item = (depth) => {
    if (depth > MAX_DEPTH) throw new C2paError("CBOR nested too deep");
    if (++items > MAX_ITEMS) throw new C2paError("CBOR has too many items");
    need(1);
    const ib = bytes[at++];
    const major = ib >> 5, info = ib & 31;
    if (major === 7) {
      if (info === 20) return false;
      if (info === 21) return true;
      if (info === 22) return null;
      if (info === 23) return undefined;
      if (info === 25) { need(2); const h = (bytes[at] << 8) | bytes[at + 1]; at += 2; return half(h); }
      if (info === 26) { need(4); const v = new DataView(bytes.buffer, bytes.byteOffset + at, 4).getFloat32(0); at += 4; return v; }
      if (info === 27) { need(8); const v = new DataView(bytes.buffer, bytes.byteOffset + at, 8).getFloat64(0); at += 8; return v; }
      if (info < 24) return { simple: info };
      if (info === 24) { need(1); return { simple: bytes[at++] }; }
      throw new C2paError("CBOR unexpected break");
    }
    if (info === 31) {
      if (major === 2 || major === 3) {
        const parts = [];
        for (;;) {
          need(1);
          if (bytes[at] === 0xff) { at++; break; }
          const p = item(depth + 1);
          if (!(p instanceof Uint8Array) && typeof p !== "string") throw new C2paError("bad indefinite string chunk");
          parts.push(p);
        }
        return major === 2 ? concat(parts) : parts.join("");
      }
      if (major === 4 || major === 5) {
        const arr = [];
        const map = new Map();
        for (;;) {
          need(1);
          if (bytes[at] === 0xff) { at++; break; }
          if (major === 4) arr.push(item(depth + 1));
          else map.set(item(depth + 1), item(depth + 1));
        }
        return major === 4 ? arr : map;
      }
      throw new C2paError("CBOR indefinite length on a type that has none");
    }
    const n = arg(info);
    switch (major) {
      case 0: return n;
      case 1: return -1 - n;
      case 2: { need(n); const v = bytes.slice(at, at + n); at += n; return v; }
      case 3: { need(n); const v = dec.decode(bytes.subarray(at, at + n)); at += n; return v; }
      case 4: { if (n > MAX_ITEMS) throw new C2paError("CBOR array too long"); const a = []; for (let i = 0; i < n; i++) a.push(item(depth + 1)); return a; }
      case 5: {
        if (n > MAX_ITEMS) throw new C2paError("CBOR map too long");
        const m = new Map();
        for (let i = 0; i < n; i++) {
          const k = item(depth + 1);
          if (m.has(k)) throw new C2paError("CBOR duplicate map key");
          m.set(k, item(depth + 1));
        }
        return m;
      }
      default: return new CborTag(n, item(depth + 1));
    }
  };
  const v = item(0);
  if (at !== bytes.length) throw new C2paError("trailing bytes after the CBOR item");
  return v;
}

function half(h) {
  const sign = h & 0x8000 ? -1 : 1, e = (h >> 10) & 0x1f, f = h & 0x3ff;
  if (e === 0) return sign * f * 2 ** -24;
  if (e === 31) return f ? NaN : sign * Infinity;
  return sign * (1 + f / 1024) * 2 ** (e - 15);
}

function get(m, k) {
  return m instanceof Map ? m.get(k) : undefined;
}

// --- COSE claim signature ---------------------------------------------------

const COSE_ALGS = {
  [-7]: { name: "ES256", key: { name: "ECDSA", namedCurve: "P-256" }, verify: { name: "ECDSA", hash: "SHA-256" } },
  [-35]: { name: "ES384", key: { name: "ECDSA", namedCurve: "P-384" }, verify: { name: "ECDSA", hash: "SHA-384" } },
  [-36]: { name: "ES512", key: { name: "ECDSA", namedCurve: "P-521" }, verify: { name: "ECDSA", hash: "SHA-512" } },
  [-8]: { name: "EdDSA", key: { name: "Ed25519" }, verify: { name: "Ed25519" } },
  [-37]: { name: "PS256", key: { name: "RSA-PSS", hash: "SHA-256" }, verify: { name: "RSA-PSS", saltLength: 32 } },
  [-38]: { name: "PS384", key: { name: "RSA-PSS", hash: "SHA-384" }, verify: { name: "RSA-PSS", saltLength: 48 } },
  [-39]: { name: "PS512", key: { name: "RSA-PSS", hash: "SHA-512" }, verify: { name: "RSA-PSS", saltLength: 64 } },
};

function cborHead(major, n) {
  if (n < 24) return [(major << 5) | n];
  if (n < 0x100) return [(major << 5) | 24, n];
  if (n < 0x10000) return [(major << 5) | 25, n >> 8, n & 0xff];
  return [(major << 5) | 26, (n >>> 24) & 0xff, (n >> 16) & 0xff, (n >> 8) & 0xff, n & 0xff];
}
function bstr(b) {
  return concat([Uint8Array.from(cborHead(2, b.length)), b]);
}

/** The COSE Sig_structure for a COSE_Sign1 (RFC 9052 section 4.4). */
export function sigStructure(protectedBytes, payload) {
  const ctx = enc.encode("Signature1");
  return concat([Uint8Array.of(0x84), Uint8Array.from(cborHead(3, ctx.length)), ctx, bstr(protectedBytes), bstr(new Uint8Array()), bstr(payload)]);
}

// Minimal DER walk to the leaf certificate's SubjectPublicKeyInfo.
function der(b, at) {
  if (at + 2 > b.length) throw new C2paError("short DER");
  const tag = b[at];
  let len = b[at + 1];
  let head = 2;
  if (len & 0x80) {
    const n = len & 0x7f;
    if (n < 1 || n > 4 || at + 2 + n > b.length) throw new C2paError("bad DER length");
    len = 0;
    for (let i = 0; i < n; i++) len = len * 256 + b[at + 2 + i];
    head = 2 + n;
  }
  if (at + head + len > b.length) throw new C2paError("DER runs past its end");
  return { tag, start: at, body: at + head, end: at + head + len };
}
function spkiOf(cert) {
  const c = der(cert, 0);
  const tbs = der(cert, c.body);
  let at = tbs.body;
  let n = der(cert, at);
  if (n.tag === 0xa0) n = der(cert, (at = n.end)); // [0] version
  // serial, signature, issuer, validity, subject, then the SPKI
  for (let i = 0; i < 5; i++) n = der(cert, (at = n.end));
  if (n.tag !== 0x30) throw new C2paError("certificate has no SubjectPublicKeyInfo");
  const spki = cert.slice(n.start, n.end);
  // WebCrypto imports an RSA-PSS key only under the rsaEncryption algorithm
  // identifier; an id-RSASSA-PSS SPKI carries the same RSAPublicKey bits.
  const algId = der(spki, der(spki, 0).body);
  const oid = der(spki, algId.body);
  if (hex(spki.subarray(oid.body, oid.end)) === RSASSA_PSS_OID) {
    const bits = spki.subarray(algId.end, der(spki, 0).end);
    return derSeq(concat([RSA_ENCRYPTION_ALG_ID, bits]));
  }
  return spki;
}

const RSASSA_PSS_OID = "2a864886f70d01010a";
// SEQUENCE { OID 1.2.840.113549.1.1.1, NULL }
const RSA_ENCRYPTION_ALG_ID = Uint8Array.of(0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01, 0x05, 0x00);
function derSeq(body) {
  const n = body.length;
  const len = n < 0x80 ? [n] : n < 0x100 ? [0x81, n] : n < 0x10000 ? [0x82, n >> 8, n & 0xff] : [0x83, n >> 16, (n >> 8) & 0xff, n & 0xff];
  return concat([Uint8Array.of(0x30, ...len), body]);
}

async function checkSignature(sigBytes, claimBytes) {
  const out = { alg: null, claim_signature: null, detail: "" };
  let top;
  try {
    top = decodeCbor(sigBytes);
  } catch (e) {
    out.detail = `claim signature is not CBOR (${e instanceof Error ? e.message : e})`;
    return out;
  }
  const arr = top instanceof CborTag ? top.value : top;
  if (!Array.isArray(arr) || arr.length !== 4 || !(arr[0] instanceof Uint8Array) || !(arr[3] instanceof Uint8Array)) {
    out.detail = "claim signature is not a COSE_Sign1";
    return out;
  }
  const [protectedBytes, unprotected, payload, signature] = arr;
  const prot = protectedBytes.length ? decodeCbor(protectedBytes) : new Map();
  const alg = get(prot, 1);
  const algInfo = typeof alg === "number" ? COSE_ALGS[alg] : undefined;
  out.alg = algInfo ? algInfo.name : typeof alg === "number" ? String(alg) : null;
  const chain = get(prot, 33) ?? get(unprotected, 33);
  const leaf = chain instanceof Uint8Array ? chain : Array.isArray(chain) && chain[0] instanceof Uint8Array ? chain[0] : null;
  if (!algInfo) {
    out.detail = `COSE algorithm ${String(alg)} is not one this reader checks`;
    return out;
  }
  if (!leaf) {
    out.detail = "no x5chain certificate in the claim signature";
    return out;
  }
  let key;
  try {
    key = await crypto.subtle.importKey("spki", spkiOf(leaf), algInfo.key, false, ["verify"]);
  } catch (e) {
    out.detail = `could not read the signing certificate's key (${e instanceof Error ? e.message : e})`;
    return out;
  }
  let ok = false;
  try {
    ok = await crypto.subtle.verify(algInfo.verify, key, signature, sigStructure(protectedBytes, payload instanceof Uint8Array ? payload : claimBytes));
  } catch {
    ok = false;
  }
  out.claim_signature = ok ? "claimSignature.validated" : "claimSignature.mismatch";
  return out;
}

// --- the reader ---------------------------------------------------------------

const HASH_ALGS = { sha256: "SHA-256", sha384: "SHA-384", sha512: "SHA-512" };

async function digest(alg, bytes) {
  const name = HASH_ALGS[alg] ?? null;
  if (!name) return null;
  return new Uint8Array(await crypto.subtle.digest(name, bytes));
}

function equalBytes(a, b) {
  if (!a || !b || a.length !== b.length) return false;
  for (let i = 0; i < a.length; i++) if (a[i] !== b[i]) return false;
  return true;
}

/** Read the active manifest of a C2PA manifest store found in `file` (JPEG,
 *  PNG or raw .c2pa bytes). Resolves null when the file carries no manifest
 *  store. Nothing leaves this process. */
export async function readC2paManifest(file) {
  const bytes = file instanceof Uint8Array ? file : new Uint8Array(file);
  const store = extractManifestStore(bytes);
  if (!store) return null;
  const top = superbox(store, box(store, 0, store.length));
  if (top.type4 !== TYPE.store || top.label !== "c2pa") throw new C2paError("not a C2PA manifest store");
  const manifests = subSuperboxes(store, top, 0).filter((m) => TYPE.manifest.includes(m.type4));
  const active = manifests[manifests.length - 1];
  if (!active) throw new C2paError("the manifest store holds no manifest");
  const parts = subSuperboxes(store, active, 1);
  const claimBox = parts.find((p) => p.type4 === TYPE.claim && (p.label === "c2pa.claim.v2" || p.label === "c2pa.claim"));
  const sigBox = parts.find((p) => p.type4 === TYPE.signature && p.label === "c2pa.signature");
  const assertionStore = parts.find((p) => p.type4 === TYPE.assertions && p.label === "c2pa.assertions");
  if (!claimBox) throw new C2paError("the active manifest has no claim");
  const claimBytes = contentOf(store, claimBox, "cbor");
  if (!claimBytes) throw new C2paError("the claim has no CBOR content box");
  const claim = decodeCbor(claimBytes);
  if (!(claim instanceof Map)) throw new C2paError("the claim is not a CBOR map");

  const manifestDigest = `sha256:${hex(new Uint8Array(await crypto.subtle.digest("SHA-256", contents(store, active))))}`;
  const claimAlg = typeof get(claim, "alg") === "string" ? get(claim, "alg") : "sha256";

  // Assertions by label, and the hashed URIs the claim makes of them.
  const assertions = assertionStore ? subSuperboxes(store, assertionStore, 2) : [];
  const refs = [...(get(claim, "created_assertions") ?? []), ...(get(claim, "gathered_assertions") ?? []), ...(get(claim, "assertions") ?? [])].filter((r) => r instanceof Map);
  const mismatched = [];
  const referenced = new Set();
  for (const r of refs) {
    const url = String(get(r, "url") ?? "");
    const label = url.split("/").pop() ?? "";
    const a = assertions.find((x) => x.label === label);
    const want = get(r, "hash");
    const got = a ? await digest(String(get(r, "alg") ?? claimAlg), contents(store, a)) : null;
    if (a && equalBytes(got, want instanceof Uint8Array ? want : null)) referenced.add(label);
    else mismatched.push(label);
  }

  // Soft bindings (c2pa.soft-binding, with __n suffixes for more than one).
  const softBindings = [];
  const unreferenced = [];
  for (const a of assertions) {
    if (a.label !== "c2pa.soft-binding" && !a.label.startsWith("c2pa.soft-binding__")) continue;
    if (!referenced.has(a.label)) {
      unreferenced.push(a.label);
      continue;
    }
    const data = contentOf(store, a, "cbor");
    if (!data) continue;
    const sb = decodeCbor(data);
    const alg = get(sb, "alg") ?? get(claim, "alg_soft");
    if (typeof alg !== "string") continue;
    for (const blk of get(sb, "blocks") ?? []) {
      const v = get(blk, "value");
      if (v instanceof Uint8Array && v.length) softBindings.push({ alg, value: b64(v) });
    }
  }

  // Hard binding: c2pa.hash.data is checked against the file; the BMFF and
  // box hash forms are named but not checked here.
  let hardBinding = null;
  const hb = assertions.find((a) => /^c2pa\.hash\.(data|boxes|bmff(\.v2|\.v3)?|collection\.data)(__\d+)?$/.test(a.label));
  if (hb) {
    hardBinding = { label: hb.label, checked: false, matches: null };
    const data = contentOf(store, hb, "cbor");
    if (data && hb.label.startsWith("c2pa.hash.data") && store !== bytes) {
      const h = decodeCbor(data);
      const want = get(h, "hash");
      const ranges = (get(h, "exclusions") ?? []).map((e) => [Number(get(e, "start")), Number(get(e, "length"))]).sort((x, y) => x[0] - y[0]);
      const kept = [];
      let at = 0;
      for (const [s, n] of ranges) {
        if (s < at || s + n > bytes.length) {
          at = -1;
          break;
        }
        kept.push(bytes.subarray(at, s));
        at = s + n;
      }
      if (at >= 0) {
        kept.push(bytes.subarray(at));
        const got = await digest(String(get(h, "alg") ?? claimAlg), concat(kept));
        hardBinding = { label: hb.label, checked: true, matches: equalBytes(got, want instanceof Uint8Array ? want : null) };
      }
    }
  }

  const sig = sigBox ? contentOf(store, sigBox, "cbor") : null;
  const signature = sig ? await checkSignature(sig, claimBytes) : { alg: null, claim_signature: null, detail: "the active manifest has no claim signature" };
  const invalid = signature.claim_signature === "claimSignature.mismatch" || mismatched.length > 0 || hardBinding?.matches === false;
  const state = invalid ? "Invalid" : signature.claim_signature === "claimSignature.validated" ? "Valid" : "Unknown";

  const instanceId = get(claim, "instanceID");
  return {
    manifest_digest: manifestDigest,
    manifest_label: active.label,
    manifest_count: manifests.length,
    claim_version: claimBox.label === "c2pa.claim.v2" ? 2 : 1,
    instance_id: typeof instanceId === "string" ? instanceId : null,
    soft_bindings: softBindings,
    validation: {
      state,
      trusted: false,
      claim_signature: signature.claim_signature,
      signature_alg: signature.alg,
      assertion_hashes: { checked: refs.length, mismatched },
      unreferenced_soft_bindings: unreferenced,
      hard_binding: hardBinding,
      ...(signature.detail ? { detail: signature.detail } : {}),
      note: "Checks the claim signature against its own certificate, the assertion hashes and a c2pa.hash.data binding only. Timestamps, revocation and the C2PA trust list are not checked, so this reader never reports Trusted.",
    },
  };
}

/** Build a provenance record's `c2pa` block from readC2paManifest's result.
 *  `softBindings` adds values your own watermarking step produced
 *  ({ alg, value } with value as base64 or as bytes). Soft bindings with an
 *  algorithm off the pinned list are left out and listed in `skipped`. */
export function buildC2paBlock(manifest, opts = {}) {
  const extra = Array.isArray(opts.softBindings) ? opts.softBindings : [];
  const block = {};
  if (manifest?.manifest_digest) block.manifest_digest = manifest.manifest_digest;
  if (typeof manifest?.manifest_label === "string" && manifest.manifest_label.startsWith("urn:c2pa:")) block.manifest_label = manifest.manifest_label;
  if (typeof manifest?.instance_id === "string" && manifest.instance_id) block.instance_id = manifest.instance_id;
  const skipped = [];
  const seen = new Set();
  const out = [];
  for (const sb of [...(manifest?.soft_bindings ?? []), ...extra]) {
    const value = sb.value instanceof Uint8Array ? b64(sb.value) : String(sb.value ?? "");
    if (!C2PA_SOFT_BINDING_ALGS.includes(sb.alg)) {
      skipped.push({ alg: sb.alg, reason: "algorithm not on the pinned C2PA soft binding list" });
      continue;
    }
    if (!value || value.length > Math.ceil(C2PA_SOFT_BINDING_VALUE_MAX_BYTES / 3) * 4) {
      skipped.push({ alg: sb.alg, reason: `value empty or over ${C2PA_SOFT_BINDING_VALUE_MAX_BYTES} bytes` });
      continue;
    }
    const key = `${sb.alg} ${value}`;
    if (seen.has(key)) continue;
    seen.add(key);
    if (out.length >= C2PA_SOFT_BINDINGS_MAX) {
      skipped.push({ alg: sb.alg, reason: `more than ${C2PA_SOFT_BINDINGS_MAX} soft bindings` });
      continue;
    }
    out.push({ alg: sb.alg, value });
  }
  if (out.length) block.soft_bindings = out;
  if (!block.manifest_digest && !out.length) throw new C2paError("nothing to register: no manifest digest and no soft binding");
  return Object.defineProperty(block, "skipped", { value: skipped, enumerable: false });
}
