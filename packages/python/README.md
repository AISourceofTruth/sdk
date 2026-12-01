# aisot (Python SDK)

Publisher SDK for [aisourceoftruth.com](https://aisourceoftruth.com), the
neutral AI provenance and verification registry. Mirrors `@aisourceoftruth/sdk` (JS):
every publisher publishes through the public front door; there is no private
ingest path anywhere. The private key never leaves your process.

```sh
pip install aisot
```

```python
from aisot import AisotClient, generate_key, sha256_hex

public_jwk, private_jwk = generate_key()
client = AisotClient(origin="https://aisourceoftruth.com")

reg = client.register_publisher(
    id="my-publisher", name="My Publisher",
    public_jwk=public_jwk, private_jwk=private_jwk,
)
client.key_id = reg["key_id"]
client.private_jwk = private_jwk
client.authenticate(reg["client_id"], reg["client_secret"])

record = client.provenance_record(
    artifact_digest=sha256_hex(open("report.md", "rb").read()),
    artifact_type="text/markdown", creator="my-publisher", model="gpt-x",
)
out = client.publish(record)
print(out["url"])  # the permanent public record page

# Verify-before-transact:
result = client.verify_batch([out["digest"]])
assert result["results"][0]["signature"]["valid"]
```

Signing is ES256 (ECDSA P-256, raw `r||s` signatures, matching the registry's
WebCrypto verification) or Ed25519 (`generate_key(alg="Ed25519")`), over the
exact request bytes. `verify_signature` checks either type. Idempotency-Key headers
are automatic; a retried call replays the original result.

HTTP uses the standard library (`urllib`); the only dependency is
`cryptography` for ES256 and Ed25519.

## Incident, evidence and checkpoint records

These carry hashes, short handles and times only; the item stays with you.
The builders take keyword fields and raise on any other, so content cannot
slip into a public record. They make the same bodies as the JS builders.

```python
first = client.publish_evidence(item_digest=digest, case_id="case-12", item_id="photo-3",
                                captured_at="2026-10-18T09:00:00Z")
# An amendment is a new record; the original never changes.
client.publish_evidence(item_digest=new_digest, case_id="case-12", item_id="photo-3",
                        version="2", amends=first["digest"])
# `previous` refuses a rollback or a fork before anything is sent.
client.publish_checkpoint(log_id="case-12-access", tree_size=40, root_hash=root,
                          previous={"tree_size": 32, "root_hash": last_root})
```

`build_incident` / `publish_incident` do the same for an incident bundle.

## Payment mandates and settlements

Witness an agent payment by digest: a mandate record when the mandate is
signed, then a settlement record for the receipt that names it. The registry
refuses a settlement whose mandate record is not in the log yet. The builders
hash the mandate or receipt here (a str or bytes as exact bytes, a dict as RFC
8785 JCS) and never send it. The registry never holds, moves or settles money.

```python
m = client.publish_mandate(mandate=sd_jwt, protocol="ap2", mandate_type="payment",
                           payer="buyer-7f3a", issued_at="2026-11-01T09:00:00Z")
client.publish_settlement(receipt=settlement_response, protocol="x402", settles=m["digest"],
                          settled_at="2026-11-01T09:05:00Z")
# Later, offline, from two inclusion proofs fetched at the same ?tree_size=:
verify_mandate_order(mandate_proof, settlement_proof)["ok"]
```

## Anchor an agent audit log

`anchor_chain` posts the head of an outside hash chain (halo-record,
agentproofs, any JSONL hash chain) as a checkpoint record on a timer. Same
behavior and the same Idempotency-Key as `anchorChain` in the JS SDK.

```python
from aisot import AisotClient, anchor_chain

client = AisotClient(key_id=key_id, private_jwk=private_jwk, timeout=30)
client.authenticate(client_id, client_secret)
anchor = anchor_chain(
    get_head=lambda: {"size": record_count(), "head_hash": last_record_hash()},  # or None while empty
    client=client, log_id="halo:my-agent", interval_s=300,
    client_id=client_id, client_secret=client_secret,  # re-mint the token when it expires
    on_alarm=lambda a: page(f"{a['kind']} on {a['log_id']} at size {a['size']}"),
    start=True,  # a daemon thread; or call anchor.tick() / anchor.run() yourself
)
```

An unchanged head posts nothing; a timeout, 429 or 5xx is retried with the
same bytes and key; a rollback or fork refusal calls `on_alarm` once and stops.

## Identity bindings and key revocation

```python
# Bind an identity your agent already carries, then run its check.
b = client.publish_identity(kind="a2a-agent-card",
                            subject="https://agents.example.com/.well-known/agent-card.json")
client.verify_binding(b["digest"])  # {"state": "verified", "verified_at": ..., ...}
# Revoke another key, active or pending. The body is signed by a different
# active key (the client's by default); a token alone revokes nothing.
client.revoke_key("my-app#1")
```

## The publish gate

`aisot.gate` sits in front of `publish()` for sites that publish on their own.
It is off until `AISOT_PUBLISH_MODE` is set, enables record kinds by name,
refuses unlisted fields, scans for secrets and personal data, and holds
`manual` kinds for approval:

```python
from aisot.gate import Kind, PublishGate

gate = PublishGate.from_env({
    "forecast_issued": Kind("provenance", build_forecast_record, approval="manual",
                            extra_keys=["forecast"]),
})
out = gate.submit("forecast_issued", forecast)
# out["status"]: off | disabled | blocked | needs-approval | dry-run | published
```

See [spec/publish-gate.md](https://github.com/RepoOps/aisourceoftruth/blob/main/spec/publish-gate.md).
