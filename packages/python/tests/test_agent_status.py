# agent_status and authority_status (add-aisot-agent-registry): the client
# reads the status, then fetches each record behind it and checks its sha256
# and the publisher signature. No network: a fake transport serves the shared
# vectors in spec/agent-record-vectors.json.
import json
import os
import sys
import unittest

try:
    import cryptography  # noqa: F401
    HAVE_CRYPTO = True
except ImportError:  # pragma: no cover
    HAVE_CRYPTO = False

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from aisot import AisotClient  # noqa: E402

VECTORS = os.path.join(os.path.dirname(__file__), "..", "..", "..", "spec", "agent-record-vectors.json")


def load_vectors():
    with open(VECTORS, encoding="utf-8") as f:
        return json.load(f)


class Registry:
    """Serves /v1/agent-status, /v1/keys and /r/ for the vector records."""

    def __init__(self, vectors, status_body, tamper=False):
        self.v = vectors
        self.status_body = status_body
        self.tamper = tamper
        self.urls = []

    def __call__(self, url, method, headers, body):
        self.urls.append(url)
        path = url.split("https://reg.example", 1)[1]
        if path.startswith("/v1/agent-status") or path.startswith("/v1/authority-status"):
            return 200, json.dumps(self.status_body)
        if path == "/v1/keys/promptcompute":
            return 200, json.dumps({"keys": [{"key_id": "promptcompute#1", "public_jwk": self.v["key"]["public_jwk"]}]})
        for c in self.v["cases"]:
            if path == f"/r/{c['digest']}":
                return 200, json.dumps({"registry": {"publisher": "promptcompute", "key_id": "promptcompute#1", "signature": c["signature"]}})
            if path == f"/r/{c['digest']}?format=record":
                return 200, c["canonical"] + (" " if self.tamper else "")
        return 404, json.dumps({"code": "not_found"})


@unittest.skipUnless(HAVE_CRYPTO, "cryptography not installed")
class TestAgentStatus(unittest.TestCase):
    def test_checks_every_record_behind_the_answer(self):
        v = load_vectors()
        version, revocation = v["cases"][0], v["cases"][1]
        status = {"status": "revoked", "records": [version["digest"], revocation["digest"]], "same_operator": True}
        reg = Registry(v, status)
        out = AisotClient(origin="https://reg.example", transport=reg).agent_status("promptcompute", version_id="agv_01jbvectorversion00000000")
        self.assertEqual(out["status"], "revoked")
        self.assertTrue(out["signatures_ok"])
        self.assertEqual([c["digest"] for c in out["checks"]], status["records"])
        self.assertIn("version_id=agv_01jbvectorversion00000000", reg.urls[0])

    def test_a_changed_body_fails_the_check(self):
        v = load_vectors()
        status = {"status": "active", "records": [v["cases"][4]["digest"]]}
        out = AisotClient(origin="https://reg.example", transport=Registry(v, status, tamper=True)).authority_status("promptcompute", mandate_id="mnd_01jbvectormandate00000000")
        self.assertFalse(out["signatures_ok"])

    def test_check_false_skips_the_fetches(self):
        v = load_vectors()
        reg = Registry(v, {"status": "unknown", "records": []})
        out = AisotClient(origin="https://reg.example", transport=reg).agent_status("promptcompute", thumbprint="x", check=False)
        self.assertEqual(out["status"], "unknown")
        self.assertEqual(len(reg.urls), 1)


if __name__ == "__main__":
    unittest.main()
