# @aisourceoftruth/verify

Checks an aisourceoftruth.com export bundle on your own machine, with no
network (unless `--policy` names a URL) and no dependencies (Node 20 or later).

```
curl -s -X POST https://aisourceoftruth.com/v1/export \
  -H 'content-type: application/json' \
  -d '{"digests":["<digest>"]}' -o bundle.json
npx @aisourceoftruth/verify bundle.json
```

Or fetch the same file from the registry and run it directly:

```
curl -sO https://aisourceoftruth.com/v1/export/verify.mjs
node verify.mjs bundle.json
```

To check that a payment mandate record came before the settlement that names
it, fetch both inclusion proofs at the same tree size (the settlement's page
names it) and pass them with `--order`:

```
curl -s "https://aisourceoftruth.com/v1/proofs/inclusion/<mandate>?tree_size=<N>" -o mandate.json
curl -s "https://aisourceoftruth.com/v1/proofs/inclusion/<settlement>?tree_size=<N>" -o settlement.json
node verify.mjs --order mandate.json settlement.json --policy https://aisourceoftruth.com/log/policy
```

Both proofs must verify against the one signed head and the mandate's leaf
must come first. `--early <proof>` adds the mandate's proof at its own first
checkpoint (a head signed before the settlement existed, when it is no larger
than the settlement's leaf index), and `--record <file>` the settlement's
signed bytes, checked against its digest and its `settles` field.

For each record it checks that the body hashes to the digest, the ES256 or
Ed25519 signature against the bundled public key (the key's type picks the
algorithm), and the RFC 6962 inclusion proof
against the bundled daily root, or, for a record newer than the last daily
root, against the bundled signed checkpoint of that tree size (`checkpoints`).
A record's `daily_inclusion` proof is checked against the daily root its
timestamps cover. For each root and checkpoint it checks the checkpoint text and
that every RFC 3161 token signed the SHA-256 of that checkpoint. For each token
with bundled revocation evidence (`revocation_evidence`, the OCSP response or
CRL the registry fetched after the stamp), it repeats the revocation check: the
response is signed by the certificate that issued the token's signer, names
that signer, and covers genTime. A token the bundle labels qualified fails
unless that check comes back good.

For each root with an OpenTimestamps proof (`roots[day].ots.proof`, a `.ots`
file), it checks that the proof's file digest is the SHA-256 of the checkpoint
and walks its operations to each Bitcoin block attestation, then prints the
block height and merkle root it reaches.

For a SCITT signed statement (profile `statement`) it checks the COSE_Sign1
issuer signature (RFC 9052) and the statement's COSE receipt (RFC 9942,
RFC9162_SHA256) against the bundled COSE Key Set (`scitt_keys`), and that the
receipt's root matches the bundled checkpoint of that size. One receipt can
also be checked on its own:

```
node verify.mjs --receipt receipt.cose --statement statement.cose --keys scitt-keys.cbor
```

For a provenance record with a Sigstore attachment it checks the bundle's
DSSE or message signature, each Rekor log entry (entry body, inclusion
promise, inclusion proof, signed checkpoint) and the Fulcio certificate chain
against the Sigstore trusted root the export carries (`sigstore_trusted_root`,
with its source and sha256), or the one you pass with
`--sigstore-root trusted_root.json`. The bundle's RFC 3161 timestamps and
embedded SCTs are reported as not checked.

Three checks need material from outside the bundle, and the report says so:

- The timestamp authority's signature and certificate chain. Run with
  `--tokens <dir>` to write each token and checkpoint to files, then run the
  printed `openssl ts -verify` command with that authority's CA certificate.
- That each root matches the copy in the public witness repo. Open the
  `witness_commit_url` and compare `merkle_root`.
- That the Bitcoin block really has that merkle root. Run the printed
  `bitcoin-cli getblockheader` command on any Bitcoin node, or use a block
  explorer. With `--tokens <dir>` the proof and checkpoint are also written
  out for the reference client's `ots verify`.

`--policy <file|url>` also checks each root's signed checkpoint against a
C2SP tlog-policy file, such as the registry's own at
`https://aisourceoftruth.com/log/policy`: the checkpoint must be signed by a
log the policy lists and co-signed by witnesses that meet its quorum. A
checkpoint that misses the quorum fails, and the report names it. This is the
one case where the verifier reads the network, and only when given a URL.
When the policy also lists the log's ML-DSA-44 key (a `log` line with a type
0x06 vkey), the verifier checks that signature on Node 24. On a runtime without
ML-DSA-44 it reports "not checked" and the Ed25519 log signature alone decides.
A signature line that carries the ML-DSA-44 key's ID but does not verify fails
the check.

Exit code 0 means every check passed. `--json` prints the result as JSON.
