# Tests for aisot.gate. The scan, shape and canonical cases come from
# spec/publish-gate-vectors.json, which the JS gate tests read too, so the two
# gates cannot drift apart. No network: a fake transport answers.
import json
import os
import sys
import unittest

try:
    import cryptography  # noqa: F401
    HAVE_CRYPTO = True
except ImportError:  # pragma: no cover
    HAVE_CRYPTO = False

HERE = os.path.dirname(__file__)
sys.path.insert(0, os.path.join(HERE, ".."))

from aisot.gate import Kind, PublishGate, canonical_json, check_shape, scan_record  # noqa: E402

with open(os.path.join(HERE, "..", "..", "..", "spec", "publish-gate-vectors.json"), encoding="utf-8") as f:
    VECTORS = json.load(f)


def forecast_kind(approval="auto"):
    return Kind(
        "provenance",
        lambda f: {
            "profile": "provenance",
            "artifact": {"digest": "ab" * 32, "type": "application/json", "version": "1"},
            "creator": "stockgaines",
            "model": f["model"],
            "created_at": "2026-10-17T14:00:00Z",
        },
        approval=approval,
    )


class FakeTransport:
    def __init__(self):
        self.calls = []

    def __call__(self, url, method, headers, body):
        self.calls.append(url)
        if url.endswith("/oauth/token"):
            return 200, json.dumps({"access_token": "t", "expires_in": 3600, "scope": "publish:provenance"})
        return 201, json.dumps({"digest": "cd" * 32, "url": "https://aisourceoftruth.com/r/x"})


class VectorTests(unittest.TestCase):
    def test_scan_vectors(self):
        for case in VECTORS["scan"]:
            with self.subTest(case["name"]):
                self.assertEqual(sorted({f["rule"] for f in scan_record(case["record"])}), sorted(case["rules"]))

    def test_shape_vectors(self):
        for case in VECTORS["shape"]:
            with self.subTest(case["name"]):
                got = [f["rule"] for f in check_shape(case["record"], case["profile"], case["extraKeys"])]
                self.assertEqual(sorted(set(got)), sorted(case["rules"]))

    def test_canonical_vectors(self):
        for case in VECTORS["canonical"]:
            self.assertEqual(canonical_json(case["value"]), case["json"])

    def test_findings_never_echo_the_secret(self):
        findings = scan_record({"k": "sk_live_51HxYzAbCdEfGh"})
        self.assertNotIn("sk_live", json.dumps(findings))


class GateTests(unittest.TestCase):
    def test_off_by_default(self):
        gate = PublishGate.from_env({"forecast": forecast_kind()}, env={})
        self.assertEqual(gate.submit("forecast", {"model": "m"})["status"], "off")

    def test_kind_must_be_enabled(self):
        gate = PublishGate({"forecast": forecast_kind()}, mode="dry-run")
        self.assertEqual(gate.submit("forecast", {"model": "m"})["status"], "disabled")

    def test_dry_run_logs_and_does_not_send(self):
        events = []
        gate = PublishGate({"forecast": forecast_kind()}, mode="dry-run", enabled_kinds=["forecast"], log=events.append)
        out = gate.submit("forecast", {"model": "m"})
        self.assertEqual(out["status"], "dry-run")
        self.assertEqual(events[-1]["record"]["creator"], "stockgaines")

    def test_blocked_record_is_not_sent(self):
        gate = PublishGate({"forecast": forecast_kind()}, mode="live", enabled_kinds=["forecast"])
        out = gate.submit("forecast", {"model": "ask jane@example.com"})
        self.assertEqual(out["status"], "blocked")
        self.assertEqual(out["findings"][0]["rule"], "email")

    def test_build_failure_blocks(self):
        gate = PublishGate({"forecast": forecast_kind()}, mode="live", enabled_kinds=["forecast"])
        self.assertEqual(gate.submit("forecast", {})["status"], "blocked")

    def test_manual_kind_waits_for_approval_and_is_rechecked(self):
        gate = PublishGate({"forecast": forecast_kind("manual")}, mode="dry-run", enabled_kinds=["forecast"])
        held = gate.submit("forecast", {"model": "m"})
        self.assertEqual(held["status"], "needs-approval")
        edited = dict(held["record"], creator="ops@stockgaines.com")
        self.assertEqual(gate.publish_approved("forecast", edited)["status"], "blocked")
        self.assertEqual(gate.publish_approved("forecast", held["record"])["status"], "dry-run")

    @unittest.skipUnless(HAVE_CRYPTO, "cryptography not installed")
    def test_live_publishes_with_one_token(self):
        from aisot import generate_key

        _, priv = generate_key()
        t = FakeTransport()
        gate = PublishGate({"forecast": forecast_kind()}, mode="live", enabled_kinds=["forecast"], transport=t,
                           credentials={"origin": "https://reg.test", "client_id": "c", "client_secret": "s",
                                        "key_id": "stockgaines#1", "private_jwk": priv})
        self.assertEqual(gate.submit("forecast", {"model": "m"})["status"], "published")
        self.assertEqual(gate.submit("forecast", {"model": "n"})["status"], "published")
        self.assertEqual(sum(1 for u in t.calls if u.endswith("/oauth/token")), 1)

    @unittest.skipUnless(HAVE_CRYPTO, "cryptography not installed")
    def test_pem_key_round_trip(self):
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric import ec

        from aisot.gate import pem_to_jwk

        key = ec.generate_private_key(ec.SECP256R1())
        pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()).decode()
        jwk = pem_to_jwk(pem)
        self.assertEqual(int.from_bytes(__import__("aisot")._b64url_decode(jwk["d"]), "big"), key.private_numbers().private_value)


if __name__ == "__main__":
    unittest.main()
