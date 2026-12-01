# Driven by test/sdk-python.test.ts against the real registry handler behind a
# local HTTP server. Not a unittest module (no test_ prefix), so the plain
# `unittest discover` run never needs a registry.
#
#   python e2e_publish.py <origin>
#
# Registers a publisher, publishes one incident, one evidence item plus an
# amendment of it, and two checkpoints of one log, then tries a rollback, then
# publishes a mandate and its settlement (and an orphan settlement, refused), then anchors a chain head with anchor_chain (and
# raises its rollback alarm), then sets a domain, then rotates to a pending key. Prints
# one JSON object with the digests and the bodies the builders made, so the
# caller can compare them with the JS builders.
import json
import os
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from aisot import AisotClient, AisotError, anchor_chain, anchor_idempotency_key, build_checkpoint, build_evidence, build_incident, build_mandate, build_settlement, generate_key, sha256_hex  # noqa: E402

AT = "2026-10-18T09:00:00Z"
# A signature the uploader made on their own device; the SDK passes it through.
UPLOADER = {"key_thumbprint": "NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs", "signature": "A" * 86,
            "statement": "rooms-upload-v1"}


def main(origin: str) -> None:
    public_jwk, private_jwk = generate_key()
    pid = f"py{int(time.time() * 1000) % 10**10}"
    reg = AisotClient(origin=origin).register_publisher(id=pid, name=f"Py {pid}", public_jwk=public_jwk, private_jwk=private_jwk)
    client = AisotClient(origin=origin, key_id=reg["key_id"], private_jwk=private_jwk)
    client.authenticate(reg["client_id"], reg["client_secret"])

    incident = client.publish_incident(bundle_digest=sha256_hex(f"bundle-{pid}"), incident_id=f"INC-{pid}",
                                       occurred_at=AT, attribution={"commit": "abc1234"})
    first = client.publish_evidence(item_digest=sha256_hex(f"item-v1-{pid}"), case_id=f"case-{pid}", item_id="item-1",
                                    kind="photo", captured_at=AT)
    amended = client.publish_evidence(item_digest=sha256_hex(f"item-v2-{pid}"), case_id=f"case-{pid}", item_id="item-1",
                                      version="2", amends=first["digest"], uploader=UPLOADER)
    r1, r2 = sha256_hex(f"root-1-{pid}"), sha256_hex(f"root-2-{pid}")
    cp1 = client.publish_checkpoint(log_id=f"log-{pid}", tree_size=3, root_hash=r1, period_end=AT)
    cp2 = client.publish_checkpoint(log_id=f"log-{pid}", tree_size=5, root_hash=r2,
                                    previous={"tree_size": 3, "root_hash": r1})
    rollback = None
    try:
        client.publish_checkpoint(log_id=f"log-{pid}", tree_size=4, root_hash=sha256_hex(f"root-x-{pid}"))
    except AisotError as e:
        rollback = {"status": e.status, "message": str(e)}

    # anchor_chain: one head anchored, an unchanged tick posts nothing, and a
    # second run that reports a smaller chain gets the registry's refusal as
    # one alarm.
    alarms = []
    chain_head = {"size": 30, "head_hash": sha256_hex(f"chain-30-{pid}")}
    anchor = anchor_chain(get_head=lambda: chain_head, client=client, log_id=f"halo:{pid}", sleep=lambda s: None)
    anchored = anchor.tick()
    unchanged = anchor.tick()
    rewritten = anchor_chain(get_head=lambda: {"size": 20, "head_hash": sha256_hex(f"chain-20-{pid}")}, client=client,
                             log_id=f"halo:{pid}", on_alarm=alarms.append, sleep=lambda s: None)
    rewritten.tick()
    rewritten.tick()
    anchoring = {"anchored": {k: anchored.get(k) for k in ("status", "digest", "size")},
                 "unchanged": unchanged["status"], "alarms": [{"kind": a["kind"], "source": a["source"]} for a in alarms],
                 "state": rewritten.state, "head_hash": chain_head["head_hash"],
                 "key": anchor_idempotency_key(f"halo:{pid}", 30, chain_head["head_hash"])}

    # A mandate and the settlement that names it; a settlement for a mandate
    # that is not in the log is refused.
    mandate = client.publish_mandate(mandate=f"sd-jwt-{pid}~", protocol="ap2", mandate_type="payment", payer="buyer-1",
                                     issued_at=AT)
    settlement = client.publish_settlement(receipt={"success": True, "transaction": f"0x{pid}"}, protocol="x402",
                                           settles=mandate["digest"], settled_at=AT)
    orphan = None
    try:
        client.publish_settlement(receipt_digest=sha256_hex(f"r-{pid}"), protocol="x402", settles=sha256_hex(f"none-{pid}"),
                                  settled_at=AT)
    except AisotError as e:
        orphan = {"status": e.status, "message": str(e)}

    domain = client.set_domain(f"{pid}.example")

    # Rotation starts a waiting period: the new key is pending, the client
    # keeps the current key, and the directory shows pending + active_from.
    next_public, next_private = generate_key("Ed25519")
    rotated = client.rotate_key(next_public, next_private)
    listed = next(k for k in client.keys(pid)["keys"] if k["key_id"] == rotated["key_id"])
    rotation = {"status": rotated["status"], "active_from": rotated["active_from"], "key_id": rotated["key_id"],
                "client_key_id": client.key_id, "held": (client.pending_key or {}).get("key_id"),
                "switched_early": client.use_pending_key(),
                "listed": {"status": listed["status"], "active_from": listed["active_from"]}}

    d = "cd" * 32
    built = {
        "incident": build_incident(bundle_digest=d, incident_id="INC-7", occurred_at=AT, severity="sev2",
                                   attribution={"commit": "abc1234", "pr_ref": "acme/app#12"}, lineage=[d], created_at=AT),
        "evidence": build_evidence(item_digest=d, case_id="case-1", item_id="item-1", kind="photo", captured_at=AT,
                                   media_type="image/jpeg", amends=d, uploader=UPLOADER, created_at=AT),
        "checkpoint": build_checkpoint(log_id="log-1", tree_size=9, root_hash=d, algorithm="sha256-chain",
                                       period_end=AT, created_at=AT),
        "mandate": build_mandate(mandate={"x402Version": 2, "payload": {"signature": "0x2d"}}, protocol="x402",
                                 mandate_type="payment", payee="shop-1", issued_at=AT, expires_at="2026-10-18T10:00:00Z",
                                 created_at=AT),
        "settlement": build_settlement(receipt_digest=d, digest_method="exact-bytes", protocol="ap2", settles=d,
                                       settled_at=AT, status="Success", created_at=AT),
    }
    print(json.dumps({
        "publisher": pid,
        "incident": incident["digest"],
        "evidence": first["digest"],
        "amended": amended["digest"],
        "checkpoints": [cp1["digest"], cp2["digest"]],
        "rollback": rollback,
        "payment": {"mandate": mandate["digest"], "settlement": settlement["digest"], "orphan": orphan},
        "anchoring": anchoring,
        "domain": domain,
        "rotation": rotation,
        "built": built,
    }))


if __name__ == "__main__":
    main(sys.argv[1])
