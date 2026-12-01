# Unit tests for the aisot Python SDK. No network: a fake transport captures
# requests; crypto tests use the real `cryptography` primitives and skip
# cleanly when the dependency is not installed.
import json
import unittest

try:
    import cryptography  # noqa: F401
    HAVE_CRYPTO = True
except ImportError:  # pragma: no cover
    HAVE_CRYPTO = False

import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from aisot import AisotClient, AisotError, sha256_hex  # noqa: E402


class FakeTransport:
    def __init__(self, responses):
        self.responses = list(responses)
        self.calls = []

    def __call__(self, url, method, headers, body):
        self.calls.append({"url": url, "method": method, "headers": dict(headers), "body": body})
        status, payload = self.responses.pop(0)
        return status, json.dumps(payload)


class TestDigest(unittest.TestCase):
    def test_sha256_hex_matches_known_vector(self):
        self.assertEqual(sha256_hex(b""), "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855")
        self.assertEqual(sha256_hex("abc"), sha256_hex(b"abc"))


@unittest.skipUnless(HAVE_CRYPTO, "cryptography not installed")
class TestCrypto(unittest.TestCase):
    def test_sign_verify_roundtrip_raw_rs(self):
        from aisot import generate_key, sign_es256, verify_es256

        public_jwk, private_jwk = generate_key()
        self.assertEqual(public_jwk["kty"], "EC")
        self.assertEqual(public_jwk["crv"], "P-256")
        self.assertNotIn("d", public_jwk)
        data = b'{"profile":"provenance"}'
        sig = sign_es256(private_jwk, data)
        self.assertTrue(verify_es256(public_jwk, data, sig))
        self.assertFalse(verify_es256(public_jwk, b"tampered", sig))

    def test_registration_is_signed_and_idempotent(self):
        from aisot import generate_key, verify_es256

        public_jwk, private_jwk = generate_key()
        t = FakeTransport([(201, {"publisher_id": "p", "key_id": "p#1", "client_id": "c", "client_secret": "s"})])
        client = AisotClient(origin="https://reg.example", transport=t)
        client.register_publisher(id="p", name="P", public_jwk=public_jwk, private_jwk=private_jwk)
        call = t.calls[0]
        self.assertEqual(call["url"], "https://reg.example/v1/publishers")
        self.assertIn("idempotency-key", call["headers"])
        # Proof-of-possession signature verifies over the exact body bytes.
        self.assertTrue(verify_es256(public_jwk, call["body"], call["headers"]["x-aisot-signature"]))

    def test_publish_signs_exact_bytes_and_declares_digest(self):
        from aisot import generate_key, verify_es256

        public_jwk, private_jwk = generate_key()
        t = FakeTransport([(201, {"digest": "x", "url": "https://reg.example/r/x"})])
        client = AisotClient(origin="https://reg.example", token="tok", key_id="p#1", private_jwk=private_jwk, transport=t)
        record = client.provenance_record(artifact_digest="ab" * 32, creator="p", model="m")
        client.publish(record)
        call = t.calls[0]
        self.assertEqual(call["headers"]["x-aisot-digest"], sha256_hex(call["body"]))
        self.assertTrue(verify_es256(public_jwk, call["body"], call["headers"]["x-aisot-signature"]))
        self.assertEqual(call["headers"]["idempotency-key"], f"py-{sha256_hex(call['body'])}")


@unittest.skipUnless(HAVE_CRYPTO, "cryptography not installed")
class TestEd25519(unittest.TestCase):
    VECTORS = os.path.join(os.path.dirname(__file__), "..", "..", "..", "spec", "signature-vectors.json")

    def test_ed25519_roundtrip_and_cross_type(self):
        from aisot import generate_key, key_alg, sign, verify_signature

        public_jwk, private_jwk = generate_key(alg="Ed25519")
        self.assertEqual(public_jwk, {"kty": "OKP", "crv": "Ed25519", "x": public_jwk["x"]})
        self.assertEqual(key_alg(public_jwk), "Ed25519")
        data = b'{"profile":"checkpoint"}'
        sig = sign(private_jwk, data)
        self.assertTrue(verify_signature(public_jwk, data, sig))
        self.assertFalse(verify_signature(public_jwk, b"tampered", sig))
        es_pub, es_priv = generate_key()
        self.assertFalse(verify_signature(es_pub, data, sig))
        self.assertFalse(verify_signature(public_jwk, data, sign(es_priv, data)))
        self.assertFalse(verify_signature({"kty": "OKP", "crv": "Ed448", "x": public_jwk["x"]}, data, sig))

    @staticmethod
    def _canonical(s, length=32):
        # The registry's intake rule (fix-key-spellings): unpadded base64url,
        # no whitespace, and the bytes re-encode to the same string.
        import base64
        import re

        if not isinstance(s, str) or not re.fullmatch(r"[A-Za-z0-9_-]+", s):
            return False
        raw = base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))
        return len(raw) == length and base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii") == s

    def test_generated_and_vector_keys_are_canonical(self):
        from aisot import generate_key

        for alg, members in (("ES256", ("x", "y")), ("Ed25519", ("x",))):
            for _ in range(20):
                public_jwk, _private = generate_key(alg=alg)
                for m in members:
                    self.assertTrue(self._canonical(public_jwk[m]), (alg, m, public_jwk[m]))
        with open(self.VECTORS, encoding="utf-8") as f:
            vectors = json.load(f)["vectors"]
        for v in vectors:
            for m in ("x", "y") if v["alg"] == "ES256" else ("x",):
                self.assertTrue(self._canonical(v["public_jwk"][m]), (v["alg"], m))
        # A flipped spare bit decodes to the same bytes but is not canonical.
        x = vectors[0]["public_jwk"]["x"]
        alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
        flipped = x[:-1] + alphabet[alphabet.index(x[-1]) ^ 1]
        self.assertFalse(self._canonical(flipped))

    def test_shared_vectors(self):
        from aisot import sha256_hex, sign, verify_signature

        with open(self.VECTORS, encoding="utf-8") as f:
            vectors = json.load(f)["vectors"]
        self.assertEqual(sorted(v["alg"] for v in vectors), ["ES256", "Ed25519"])
        for v in vectors:
            body = v["body"].encode("utf-8")
            self.assertEqual(sha256_hex(body), v["digest"])
            self.assertTrue(verify_signature(v["public_jwk"], body, v["signature"]))
            self.assertFalse(verify_signature(v["public_jwk"], body + b" ", v["signature"]))
            if v["alg"] == "Ed25519":
                self.assertEqual(sign(v["private_jwk"], body), v["signature"])

    def test_publish_signs_with_ed25519(self):
        from aisot import generate_key, verify_signature

        public_jwk, private_jwk = generate_key(alg="Ed25519")
        t = FakeTransport([(201, {"digest": "x", "url": "https://reg.example/r/x"})])
        client = AisotClient(origin="https://reg.example", token="tok", key_id="p#1", private_jwk=private_jwk, transport=t)
        client.publish(client.provenance_record(artifact_digest="ab" * 32, creator="p", model="m"))
        call = t.calls[0]
        self.assertTrue(verify_signature(public_jwk, call["body"], call["headers"]["x-aisot-signature"]))


class TestClientBehavior(unittest.TestCase):
    def test_typed_errors_raise_with_code(self):
        t = FakeTransport([(429, {"code": "rate_limited", "message": "slow down"})])
        client = AisotClient(origin="https://reg.example", transport=t)
        with self.assertRaises(AisotError) as ctx:
            client.verify_batch(["a" * 64])
        self.assertEqual(ctx.exception.status, 429)
        self.assertEqual(ctx.exception.code, "rate_limited")

    def test_publish_requires_credentials(self):
        client = AisotClient(transport=FakeTransport([]))
        with self.assertRaises(ValueError):
            client.publish({"profile": "provenance"})

    def test_authenticate_stores_token(self):
        t = FakeTransport([(200, {"access_token": "tok123", "expires_in": 3600, "scope": "publish:provenance"})])
        client = AisotClient(origin="https://reg.example", transport=t)
        client.authenticate("cid", "csk")
        self.assertEqual(client.token, "tok123")


@unittest.skipUnless(HAVE_CRYPTO, "cryptography not installed")
class TestKeysAndBindings(unittest.TestCase):
    def test_revoke_key_is_signed_by_another_key(self):
        from aisot import generate_key, verify_signature

        public_jwk, private_jwk = generate_key(alg="Ed25519")
        t = FakeTransport([(200, {"key_id": "p#2", "status": "revoked", "authorized_by": "p#1"})])
        client = AisotClient(origin="https://reg.example", token="tok", key_id="p#1", private_jwk=private_jwk, transport=t)
        out = client.revoke_key("p#2")
        self.assertEqual(out["authorized_by"], "p#1")
        call = t.calls[0]
        self.assertEqual(call["url"], "https://reg.example/v1/keys/2/revoke")
        self.assertEqual(json.loads(call["body"]), {"key_id": "p#2"})
        self.assertEqual(call["headers"]["x-aisot-current-key-id"], "p#1")
        self.assertTrue(verify_signature(public_jwk, call["body"], call["headers"]["x-aisot-current-signature"]))
        with self.assertRaises(ValueError):
            client.revoke_key("p#1")
        self.assertEqual(len(t.calls), 1)

    def test_verify_binding_is_signed_with_a_fresh_idempotency_key(self):
        from aisot import generate_key, verify_signature

        public_jwk, private_jwk = generate_key()
        d = "ab" * 32
        t = FakeTransport([(200, {"digest": d, "state": "verified"}), (200, {"digest": d, "state": "verified"})])
        client = AisotClient(origin="https://reg.example", token="tok", key_id="p#1", private_jwk=private_jwk, transport=t)
        client.verify_binding(d)
        client.verify_binding(d)
        a, b = t.calls
        self.assertEqual(a["url"], "https://reg.example/v1/identity-bindings/verify")
        self.assertEqual(json.loads(a["body"]), {"digest": d})
        self.assertTrue(verify_signature(public_jwk, a["body"], a["headers"]["x-aisot-signature"]))
        self.assertNotEqual(a["headers"]["idempotency-key"], b["headers"]["idempotency-key"])


if __name__ == "__main__":
    unittest.main()
