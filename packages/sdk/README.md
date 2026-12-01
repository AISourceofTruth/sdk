# @aisourceoftruth/sdk

The publisher SDK for [aisourceoftruth.com](https://aisourceoftruth.com), the public
record of the AI agent economy. It signs records with ES256 or Ed25519 on the platform's own
WebCrypto, so it runs unchanged in Node 20+, browsers, Deno, Bun and edge runtimes,
with no dependencies.

```sh
npm install @aisourceoftruth/sdk
```

```js
import { AisotClient, generateKey, sha256Hex } from "@aisourceoftruth/sdk";

// One time: a key pair that stays on your machine, and a publisher registration.
const { publicJwk, privateJwk } = await generateKey();
const client = new AisotClient({ privateJwk });
const reg = await client.registerPublisher({ id: "my-app", name: "My App", publicJwk });
client.keyId = reg.key_id; // records name the key version that signed them
await client.authenticate(reg.client_id, reg.client_secret);

// Publish a signed provenance record for an asset.
const asset = await sha256Hex(new TextEncoder().encode("the asset bytes"));
const out = await client.publish({
  profile: "provenance",
  artifact: { digest: asset, type: "text/markdown", version: "1" },
  creator: "my-app",
  model: "my-model",
  created_at: new Date().toISOString().replace(/\.\d{3}Z$/, "Z"),
});
console.log(out.url);

// Anyone can verify, with no account.
await new AisotClient().verify(out.digest);

// Rotate: the body is signed by the NEW key (pass its private half) and by the
// client's current key, and carries issued_at (now) so a captured request
// cannot be replayed. The client signs with the new key afterwards.
const next = await generateKey({ alg: "Ed25519" });
await client.rotateKey({ publicJwk: next.publicJwk, privateJwk: next.privateJwk });

// Revoke another key, active or pending: signed by a DIFFERENT active key
// (the client's, or currentKeyId + currentPrivateJwk). A token alone revokes nothing.
await client.revokeKey({ keyId: "my-app#1" });

// Bind an identity your agent already has, then run its check.
const binding = await client.publishIdentity({ kind: "web-bot-auth", subject: "https://example.com/.well-known/http-message-signatures-directory" });
await client.verifyBinding(binding.digest);

// Set or change the publisher domain (signed by the client key; this resets
// verification), publish _aisot.<domain> TXT "aisot-verify=<id>", then verify.
await client.setDomain("example.com");
await client.verifyDomain();

// Lost every key? With a verified domain, recover by a fresh DNS proof.
const ch = await client.startKeyRecovery(); // publish ch.txt_value at ch.txt_name
const fresh = await generateKey({ alg: "Ed25519" });
await client.recoverKey({ publicJwk: fresh.publicJwk, privateJwk: fresh.privateJwk, nonce: ch.nonce });
```

## Incident, evidence and checkpoint records

These records carry hashes, short handles and times only; the item stays with
you. The builders take named fields and throw on any other field, so content
cannot slip into a public record by mistake.

```js
const first = await client.publishEvidence({ itemDigest, caseId: "case-12", itemId: "photo-3", capturedAt: "2026-10-18T09:00:00Z" });
// An amendment is a new record; the original never changes.
await client.publishEvidence({ itemDigest: newDigest, caseId: "case-12", itemId: "photo-3", version: "2", amends: first.digest });
// The head of your access log. `previous` refuses a rollback or a fork before sending.
await client.publishCheckpoint({ logId: "case-12-access", treeSize: 40, rootHash, previous: { treeSize: 32, rootHash: lastRoot } });
```

`publishIncident` does the same for an incident bundle. `buildIncident`,
`buildEvidence` and `buildCheckpoint` return the bare bodies, for a caller
that sends them through the publish gate or its own queue.

## C2PA identifiers from a local file

`@aisourceoftruth/sdk/c2pa` reads the C2PA manifest store in a JPEG, PNG or
`.c2pa` file on your machine and fills a provenance record's `c2pa` block.
Only the digests and ids go to the registry, never the file or the manifest.

```js
import { readC2paManifest, buildC2paBlock } from "@aisourceoftruth/sdk/c2pa";

const m = await readC2paManifest(new Uint8Array(await readFile("output.jpg")));
// m.validation.state is "Valid", "Invalid" or "Unknown", never "Trusted":
// the reader checks the claim signature against its own certificate, the
// assertion hashes and a c2pa.hash.data binding, but ships no trust list.
const c2pa = buildC2paBlock(m, { softBindings: [{ alg: "com.adobe.trustmark.Q", value: watermarkIdBase64 }] });
await client.publish({ profile: "provenance", artifact, creator, model, created_at, c2pa });
```

Anyone can then find the record at `/lookup` by the manifest digest or the
soft binding a detector reads, even after the manifest is stripped.

## Payment mandates and settlements

Witness an agent payment by digest. Publish a mandate record when the mandate
is signed, then a settlement record for the receipt that names it. The
registry refuses a settlement whose mandate record is not already in the log,
so the log order shows the mandate came first. The builders hash the mandate
or receipt on your machine (a string or bytes as exact bytes, such as an AP2
SD-JWT or an ACK-Pay JWT; an object as RFC 8785 JCS, such as an x402
SettlementResponse) and never send it. The registry never holds, moves or
settles money.

```js
const m = await client.publishMandate({ mandate: sdJwt, protocol: "ap2", mandateType: "payment", payer: "buyer-7f3a", issuedAt: new Date() });
const s = await client.publishSettlement({ receipt: settlementResponse, protocol: "x402", settles: m.digest, settledAt: new Date() });
const order = await client.checkMandateOrder(s.digest); // { ok, checks }
```

`verifyMandateOrder({ mandateProof, settlementProof })` runs the same check
offline on two `/v1/proofs/inclusion/{digest}` answers fetched at the same
`?tree_size=`.

## Anchor an agent audit log

`anchorChain` posts the head of an outside hash chain (halo-record,
agentproofs, any JSONL hash chain) as a checkpoint record on a timer, so a
later rewrite of the chain shows. Checkpoint records are free and never count
against quota; only the log id, the size and the head hash are sent.

```js
import { anchorChain } from "@aisourceoftruth/sdk";

const anchor = anchorChain({
  logId: "halo:my-agent",
  getHead: () => ({ size: recordCount, headHash: lastRecordHash }), // or null while empty
  signer: { keyId, privateJwk },
  clientId, clientSecret,            // or token
  intervalMs: 5 * 60 * 1000,         // ANCHOR_DEFAULTS.intervalMs
  onAlarm: (a) => page(`${a.kind} on ${a.logId} at size ${a.size}`),
});
```

An unchanged head posts nothing. A timeout, 429 or 5xx is retried with the
same bytes and Idempotency-Key (`anchorIdempotencyKey(logId, size,
headHash)`), so a retry never adds a second record. A rollback or fork refusal
calls `onAlarm` once and stops the helper. `anchor.tick()` runs one round now;
`intervalMs: 0` starts no timer. Examples for halo-record and agentproofs:
[aisourceoftruth.com/guides/anchor-agent-logs](https://aisourceoftruth.com/guides/anchor-agent-logs).

The client also covers `verifyBatch`, `publishErratum`, `publishSourceClaim`,
`publishTerms`, `setDomain` and `verifyDomain`. Every publish goes through the registry's single
public front door (`POST /v1/records`) and needs both a token and a record signature.

SCITT signed statements: `buildHashEnvelopeStatement({ artifactDigest, keyId,
privateJwk, iss, sub })` makes a COSE_Sign1 over the artifact's SHA-256 (RFC
9995 hash envelope), `client.registerStatement(bytes)` registers it at SCRAPI
`POST /entries`, and `client.receipt(entryId)` fetches the COSE receipt.

Sigstore bundles and OpenSSF Model Signing files: `buildSigstoreProvenance({
bundle, creator, model })` wraps a bundle (or a `model.sig`) in a provenance
record whose `artifact.digest` is a digest the bundle signs (by default the
first; for OMS, the model manifest). Publish it with `client.publish(record)`:
you sign the record, the registry verifies the bundle and shows its Sigstore
signer apart from you. `sigstoreSignedDigests(bundle)` lists the digests.

API reference: [aisourceoftruth.com/openapi.json](https://aisourceoftruth.com/openapi.json).
License: Apache-2.0.

## The publish gate

`@aisourceoftruth/sdk/gate` sits in front of `publish()` for sites that publish on
their own. It is off until `AISOT_PUBLISH_MODE` is set, enables record kinds by
name, refuses unlisted fields, scans for secrets and personal data, and holds
`manual` kinds for approval. See
[spec/publish-gate.md](https://github.com/RepoOps/aisourceoftruth/blob/main/spec/publish-gate.md).
