// aisot CLI command implementations. Kept pure-ish (take deps + args, return a
// result object) so they can be unit-tested without spawning a process.
import { readFileSync, existsSync, statSync, readdirSync } from "node:fs";
import { basename } from "node:path";
import { exec } from "node:child_process";
import { AisotClient, anchorChain, generateKey, sha256Hex } from "@aisourceoftruth/sdk";
import { loadConfig, saveConfig, requireConfig } from "./config.mjs";

const HEX64 = /^[0-9a-f]{64}$/;
/** aisot anchor: how long one --head-cmd run may take, and how much it may print. */
const HEAD_CMD_TIMEOUT_MS = 60_000;
const HEAD_CMD_MAX_OUTPUT_BYTES = 1 << 20;

function client(config) {
  return new AisotClient({ origin: config.origin, keyId: config.key_id, privateJwk: config.private_jwk });
}

/** A key added by rotate-key waits in aisot.json as pending_key until its
 *  active_from (the registry's rotation waiting period). Once that time has
 *  passed, make it the signing key and save. Returns the config to use. */
function promotePendingKey(config, cwd, now = Date.now()) {
  const p = config.pending_key;
  if (!p || Date.parse(p.active_from) > now) return config;
  const { pending_key: _done, ...rest } = config;
  const next = { ...rest, key_id: p.key_id, private_jwk: p.private_jwk };
  saveConfig(next, cwd);
  return next;
}

/** aisot init --id <slug> --name <name> [--origin URL] [--class verification] [--alg ES256|Ed25519]
 *  Local keygen (ES256 by default, or Ed25519) + publisher registration +
 *  writes aisot.json. The private key never leaves the machine. */
export async function init(flags, { cwd } = {}) {
  const id = flags.id;
  const name = flags.name || id;
  const origin = flags.origin || "https://aisourceoftruth.com";
  if (!id) throw new Error("aisot init requires --id <slug>");
  const alg = flags.alg || "ES256";
  if (alg !== "ES256" && alg !== "Ed25519") throw new Error("aisot init --alg must be ES256 or Ed25519");
  if (loadConfig(cwd)) throw new Error("aisot.json already exists here; refusing to overwrite.");

  const { publicJwk, privateJwk } = await generateKey({ alg });
  const c = new AisotClient({ origin });
  const reg = await c.registerPublisher({ id, name, publicJwk, privateJwk, klass: flags.class });
  const config = {
    origin,
    publisher_id: reg.publisher_id,
    key_id: reg.key_id,
    client_id: reg.client_id,
    client_secret: reg.client_secret,
    private_jwk: privateJwk,
  };
  saveConfig(config, cwd);
  return { publisher_id: reg.publisher_id, key_id: reg.key_id, class: reg.class, alg, config_written: true };
}

/** aisot rotate-key [--alg ES256|Ed25519]
 *  Local keygen + POST /v1/keys with the publisher token. The body is signed by
 *  the NEW key and by the current key in aisot.json. The alg defaults to the
 *  current key's type. The registry holds the new key as pending until
 *  active_from: aisot.json keeps signing with the current key and stores the
 *  new one as pending_key, which every later command switches to once
 *  active_from has passed. A key that is active at once (delay zero) replaces
 *  key_id and private_jwk now. */
export async function rotateKey(flags, { cwd } = {}) {
  const config = promotePendingKey(requireConfig(cwd), cwd);
  const alg = flags.alg || (config.private_jwk?.kty === "OKP" ? "Ed25519" : "ES256");
  if (alg !== "ES256" && alg !== "Ed25519") throw new Error("aisot rotate-key --alg must be ES256 or Ed25519");
  const { publicJwk, privateJwk } = await generateKey({ alg });
  const c = client(config);
  await c.authenticate(config.client_id, config.client_secret);
  const out = await c.rotateKey({ publicJwk, privateJwk });
  if (out.status === "pending") {
    saveConfig({ ...config, pending_key: { key_id: out.key_id, private_jwk: privateJwk, active_from: out.active_from } }, cwd);
  } else {
    const { pending_key: _gone, ...rest } = config;
    saveConfig({ ...rest, key_id: out.key_id, private_jwk: privateJwk }, cwd);
  }
  return {
    key_id: out.key_id,
    alg,
    status: out.status || "active",
    active_from: out.active_from || null,
    revoked: out.revoked || [],
    replaces: out.replaces || [],
    config_written: true,
  };
}

/** aisot recover-key            : ask for a one-time recovery TXT value.
 *  aisot recover-key --nonce N [--alg ES256|Ed25519]
 *                               : once the TXT is live, make a new key, add it
 *  by DNS proof, and update aisot.json. For a publisher with a verified domain
 *  that lost every active key. */
export async function recoverKey(flags, { cwd } = {}) {
  const config = requireConfig(cwd);
  const c = new AisotClient({ origin: config.origin });
  await c.authenticate(config.client_id, config.client_secret);
  if (!flags.nonce || flags.nonce === true) {
    const ch = await c.startKeyRecovery();
    return { step: "challenge", ...ch };
  }
  const alg = flags.alg || "Ed25519";
  if (alg !== "ES256" && alg !== "Ed25519") throw new Error("aisot recover-key --alg must be ES256 or Ed25519");
  const { publicJwk, privateJwk } = await generateKey({ alg });
  const out = await c.recoverKey({ publicJwk, privateJwk, nonce: String(flags.nonce) });
  // Recovery revokes every other key, a pending one included.
  const { pending_key: _gone, ...rest } = config;
  saveConfig({ ...rest, key_id: out.key_id, private_jwk: privateJwk }, cwd);
  return { step: "recovered", key_id: out.key_id, alg, revoked: out.revoked || [], config_written: true };
}

/** aisot revoke-key --key-id <publisher#version>
 *  Revoke one of the publisher's keys, active or pending (a pending one is a
 *  cancelled rotation). The body is signed by the signing key in aisot.json,
 *  which must be ANOTHER active key: a key never revokes itself, and a token
 *  alone revokes nothing. With no other active key, use recover-key. */
export async function revokeKey(flags, { cwd } = {}) {
  const config = promotePendingKey(requireConfig(cwd), cwd);
  const target = flags["key-id"];
  if (!target || target === true || !/#\d+$/.test(String(target))) throw new Error("aisot revoke-key requires --key-id <publisher>#<version>");
  if (String(target) === config.key_id) throw new Error("aisot revoke-key: that is the signing key in aisot.json, and a key cannot revoke itself; rotate-key first, or recover-key");
  const c = client(config);
  await c.authenticate(config.client_id, config.client_secret);
  const out = await c.revokeKey({ keyId: String(target) });
  if (config.pending_key?.key_id === String(target)) {
    const { pending_key: _gone, ...rest } = config;
    saveConfig(rest, cwd);
  }
  return { key_id: out.key_id, status: out.status, cancelled: !!out.cancelled, authorized_by: out.authorized_by };
}

/** aisot publish <path> [--model M] [--creator C] [--type MIME]
 *  Hash -> build record -> sign -> POST. */
export async function publish(positional, flags, { cwd } = {}) {
  const path = positional[0];
  if (!path) throw new Error("aisot publish requires a <path>");
  if (!existsSync(path)) throw new Error(`no such file: ${path}`);
  const config = promotePendingKey(requireConfig(cwd), cwd);
  const bytes = new Uint8Array(readFileSync(path));
  const artifactDigest = await sha256Hex(bytes);

  const c = client(config);
  await c.authenticate(config.client_id, config.client_secret);
  const record = c.provenanceRecord({
    artifactDigest,
    artifactType: flags.type || guessType(path),
    version: flags.version || "1",
    creator: flags.creator || config.publisher_id,
    model: flags.model || "unspecified",
  });
  const out = await c.publish(record);
  return { file: basename(path), artifact_digest: artifactDigest, ...out };
}

/** aisot verify <digest|path> */
export async function verify(positional, _flags, { cwd } = {}) {
  const arg = positional[0];
  if (!arg) throw new Error("aisot verify requires a <digest|path>");
  const config = loadConfig(cwd) || { origin: "https://aisourceoftruth.com" };
  const c = new AisotClient({ origin: config.origin });

  if (HEX64.test(arg)) {
    const res = await c.verify(arg);
    return { digest: arg, signature_verifies: res.signature_verifies, publisher: res.registry.publisher, profile: res.record?.profile };
  }
  if (existsSync(arg)) {
    const artifactDigest = await sha256Hex(new Uint8Array(readFileSync(arg)));
    const batch = await c.verifyBatch([]).catch(() => null); // noop guard
    void batch;
    // Look up the asset page for this content hash.
    const asset = await c._json(`/a/${artifactDigest}`, { headers: { accept: "application/json" } }).catch((e) => ({ error: e.status }));
    return { file: basename(arg), artifact_digest: artifactDigest, asset };
  }
  throw new Error("verify argument is neither a 64-char digest nor an existing file");
}

/** aisot watch <dir> [--interval ms] - publish each new file appearing in dir. */
export async function watch(positional, flags, { cwd, onPublish, poll } = {}) {
  const dir = positional[0];
  if (!dir || !existsSync(dir) || !statSync(dir).isDirectory()) throw new Error("aisot watch requires an existing <dir>");
  const config = promotePendingKey(requireConfig(cwd), cwd);
  const c = client(config);
  await c.authenticate(config.client_id, config.client_secret);

  const seen = new Set(readdirSync(dir));
  const interval = Number(flags.interval || 2000);
  const tick = async () => {
    for (const name of readdirSync(dir)) {
      if (seen.has(name)) continue;
      seen.add(name);
      const full = `${dir}/${name}`;
      if (!statSync(full).isFile()) continue;
      const artifactDigest = await sha256Hex(new Uint8Array(readFileSync(full)));
      const record = c.provenanceRecord({ artifactDigest, artifactType: guessType(name), creator: config.publisher_id, model: flags.model || "watch" });
      const out = await c.publish(record);
      if (onPublish) onPublish({ file: name, ...out });
    }
  };
  // `poll` injectable for tests; default is a real interval timer.
  if (poll === "once") {
    await tick();
    return { watched: dir };
  }
  return { watched: dir, stop: setInterval(() => tick().catch((e) => console.error(`[aisot] ${e.message}`)), interval) };
}

/** "30s", "5m", "1h", "500ms", or a bare number of seconds, to milliseconds. */
export function parseEvery(v) {
  const m = /^(\d+(?:\.\d+)?)(ms|s|m|h)?$/.exec(String(v).trim());
  if (!m) throw new Error(`aisot anchor --every must look like 30s, 5m, 1h or 500ms (got ${v})`);
  const unit = { ms: 1, s: 1000, m: 60_000, h: 3_600_000 }[m[2] || "s"];
  const ms = Math.round(Number(m[1]) * unit);
  if (ms < 1000) throw new Error("aisot anchor --every must be at least 1s");
  return ms;
}

/** The head a --head-cmd printed: JSON { size, headHash } (or head_hash, and
 *  an optional logId), or two words "<size> <head hash>". Empty output means
 *  the chain is empty. */
export function parseHead(text) {
  const s = String(text).trim();
  if (s === "") return null;
  if (s.startsWith("{")) {
    const j = JSON.parse(s);
    return { ...(j.logId || j.log_id ? { logId: j.logId || j.log_id } : {}), size: Number(j.size), headHash: String(j.headHash ?? j.head_hash ?? "") };
  }
  const [size, headHash] = s.split(/\s+/);
  return { size: Number(size), headHash: String(headHash ?? "").toLowerCase() };
}

/** aisot anchor --log-id <id> --head-cmd <cmd> [--every 5m] [--algorithm sha256-chain] [--once]
 *  Run <cmd> on a timer; it prints the outside chain's head (see parseHead).
 *  Each new head is posted as a checkpoint record (anchorChain in the SDK):
 *  an unchanged head posts nothing, and a rollback or fork refusal calls
 *  onAlarm once and stops. --once runs one round and returns its result. */
export async function anchor(flags, { cwd, runHead, onAnchor, onAlarm, onError } = {}) {
  const logId = flags["log-id"];
  const headCmd = flags["head-cmd"];
  if (!logId || logId === true) throw new Error("aisot anchor requires --log-id <id>");
  if (!headCmd || headCmd === true) throw new Error("aisot anchor requires --head-cmd <command that prints the chain head>");
  const everyMs = parseEvery(flags.every ?? "5m");
  const config = promotePendingKey(requireConfig(cwd), cwd);
  const run = runHead || ((c) => runShell(c, cwd));
  const a = anchorChain({
    logId: String(logId),
    algorithm: flags.algorithm && flags.algorithm !== true ? String(flags.algorithm) : "sha256-chain",
    getHead: async () => parseHead(await run(String(headCmd))),
    origin: config.origin,
    signer: { keyId: config.key_id, privateJwk: config.private_jwk },
    clientId: config.client_id,
    clientSecret: config.client_secret,
    intervalMs: flags.once ? 0 : everyMs,
    unref: false,
    onAnchor,
    onAlarm,
    onError,
  });
  if (flags.once) return { log_id: String(logId), result: await a.tick() };
  return { log_id: String(logId), every_ms: everyMs, anchor: a };
}

function runShell(command, cwd) {
  return new Promise((resolve, reject) => {
    exec(command, { cwd: cwd || process.cwd(), timeout: HEAD_CMD_TIMEOUT_MS, maxBuffer: HEAD_CMD_MAX_OUTPUT_BYTES }, (err, stdout) => (err ? reject(new Error(`--head-cmd failed: ${err.message}`)) : resolve(stdout)));
  });
}

function guessType(path) {
  const ext = (path.split(".").pop() || "").toLowerCase();
  const map = { md: "text/markdown", txt: "text/plain", json: "application/json", png: "image/png", jpg: "image/jpeg", pdf: "application/pdf", onnx: "model/onnx", wav: "audio/wav", mp4: "video/mp4" };
  return map[ext] || "application/octet-stream";
}
