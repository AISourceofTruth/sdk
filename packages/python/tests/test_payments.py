# Tests for the mandate and settlement builders and the offline order check
# (openspec add-payment-mandate-witnessing). No network.
import hashlib
import base64
import json
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from aisot import (  # noqa: E402
    ap2_reference_hex, build_mandate, build_settlement, canonical_json, payment_digest, sha256_hex,
    verify_inclusion_proof, verify_mandate_order,
)

AT = "2026-11-01T09:00:00Z"
LATER = "2026-11-01T09:05:00Z"
D = "ab" * 32


def leaf(d):
    return hashlib.sha256(b"\x00" + bytes.fromhex(d)).digest()


def node(a, b):
    return hashlib.sha256(b"\x01" + a + b).digest()


def two_leaf_proofs(m, s):
    """Inclusion proofs for a two-leaf tree [m, s], with a checkpoint note."""
    lm, ls = leaf(m), leaf(s)
    root = node(lm, ls).hex()
    note = f"aisourceoftruth.com/log\n2\n{base64.b64encode(bytes.fromhex(root)).decode()}\n\n"
    base = {"tree_size": 2, "root_hash": root, "checkpoint": note}
    return ({**base, "digest": m, "leaf_index": 0, "audit_path": [ls.hex()]},
            {**base, "digest": s, "leaf_index": 1, "audit_path": [lm.hex()]})


class TestPaymentDigest(unittest.TestCase):
    def test_exact_bytes_and_jcs(self):
        jwt = "eyJhbGciOiJFUzI1NiJ9.eyJ2Y3QiOiJtYW5kYXRlLnBheW1lbnQuMSJ9.sig~WyJzYWx0IiwiYSIsMV0~"
        self.assertEqual(payment_digest(jwt), {"digest": sha256_hex(jwt.encode()), "method": "exact-bytes"})
        obj = {"x402Version": 2, "accepted": {"scheme": "exact", "amount": "10000"}, "payload": {"signature": "0x2d"}}
        want = '{"accepted":{"amount":"10000","scheme":"exact"},"payload":{"signature":"0x2d"},"x402Version":2}'
        self.assertEqual(canonical_json(obj), want)
        self.assertEqual(payment_digest(obj), {"digest": sha256_hex(want.encode()), "method": "jcs"})

    def test_jcs_numbers_and_key_order_match_rfc_8785(self):
        self.assertEqual(canonical_json([1, 1.5, 1e21, 1e-7, 100.0, 0.000001, -0.0]), "[1,1.5,1e+21,1e-7,100,0.000001,0]")
        # Keys sort by UTF-16 code units: U+1F600 (D83D ...) before U+FF61.
        self.assertEqual(canonical_json({"｡": 1, "\U0001F600": 2}), '{"\U0001F600":2,"｡":1}')

    def test_ap2_reference_hex(self):
        h = hashlib.sha256(b"closed-mandate~").digest()
        ref = base64.urlsafe_b64encode(h).rstrip(b"=").decode()
        self.assertEqual(ap2_reference_hex(ref), h.hex())
        with self.assertRaises(ValueError):
            ap2_reference_hex("short")


class TestBuilders(unittest.TestCase):
    def test_mandate_body_matches_the_registry_profile(self):
        r = build_mandate(mandate="sd-jwt~", protocol="ap2", mandate_type="payment", payer="buyer-7f3a", payee="shop-19",
                          issued_at=AT, expires_at=LATER, created_at=AT)
        dg = sha256_hex(b"sd-jwt~")
        self.assertEqual(r, {"profile": "mandate", "artifact": {"digest": dg, "type": "payment-mandate"},
                             "mandate": {"mandate_digest": dg, "protocol": "ap2", "mandate_type": "payment", "digest_method": "exact-bytes",
                                         "payer": "buyer-7f3a", "payee": "shop-19", "issued_at": AT, "expires_at": LATER},
                             "created_at": AT})
        self.assertNotIn("sd-jwt~", json.dumps(r))

    def test_mandate_refusals(self):
        with self.assertRaises(ValueError):
            build_mandate(protocol="ap2", mandate_type="payment", issued_at=AT)  # neither mandate nor digest
        with self.assertRaises(ValueError):
            build_mandate(mandate_digest=D, protocol="visa", mandate_type="payment", issued_at=AT)
        with self.assertRaises(ValueError):
            build_mandate(mandate_digest=D, protocol="ap2", mandate_type="refund", issued_at=AT)
        with self.assertRaises(ValueError):
            build_mandate(mandate_digest=D, protocol="ap2", mandate_type="cart", issued_at=LATER, expires_at=AT)
        with self.assertRaises(ValueError):
            build_mandate(mandate_digest=D, protocol="ap2", mandate_type="cart", issued_at=AT, payer="Jane\nDoe")
        with self.assertRaises(TypeError):
            build_mandate(mandate_digest=D, protocol="ap2", mandate_type="cart", issued_at=AT, card_number="4111")

    def test_settlement_body(self):
        receipt = {"success": True, "transaction": "0x12", "network": "eip155:84532"}
        r = build_settlement(receipt=receipt, protocol="x402", settles=D, settled_at=LATER, status="success", created_at=LATER)
        dg = sha256_hex(canonical_json(receipt).encode())
        self.assertEqual(r["settlement"], {"receipt_digest": dg, "protocol": "x402", "settles": D, "settled_at": LATER,
                                           "digest_method": "jcs", "status": "success"})
        self.assertEqual(r["artifact"]["digest"], dg)
        self.assertNotIn("0x12", json.dumps(r))
        with self.assertRaises(ValueError):
            build_settlement(receipt_digest=D, protocol="x402", settles="nope", settled_at=LATER)


class TestOrder(unittest.TestCase):
    def setUp(self):
        self.m, self.s = "11" * 32, "22" * 32
        self.mp, self.sp = two_leaf_proofs(self.m, self.s)

    def test_inclusion(self):
        self.assertTrue(verify_inclusion_proof(self.m, 0, 2, self.mp["audit_path"], self.mp["root_hash"]))
        self.assertFalse(verify_inclusion_proof(self.m, 1, 2, self.mp["audit_path"], self.mp["root_hash"]))

    def test_mandate_before_settlement_passes(self):
        record = json.dumps({"profile": "settlement", "settlement": {"settles": self.m}}).encode()
        # In a real proof the settlement digest is sha256 of its record bytes.
        s = sha256_hex(record)
        mp, sp = two_leaf_proofs(self.m, s)
        early = {"digest": self.m, "leaf_index": 0, "tree_size": 1, "root_hash": leaf(self.m).hex(), "audit_path": []}
        res = verify_mandate_order(mp, sp, mandate_early_proof=early, settlement_record=record)
        self.assertTrue(res["ok"], res)

    def test_swapped_order_fails(self):
        res = verify_mandate_order(self.sp, self.mp)
        self.assertFalse(res["ok"])
        self.assertTrue(any("comes before" in c["check"] and c["ok"] is False for c in res["checks"]))

    def test_tampered_proof_and_wrong_head_fail(self):
        bad = {**self.sp, "audit_path": ["00" * 32]}
        self.assertFalse(verify_mandate_order(self.mp, bad)["ok"])
        other = {**self.sp, "tree_size": 3}
        self.assertFalse(verify_mandate_order(self.mp, other)["ok"])


if __name__ == "__main__":
    unittest.main()
