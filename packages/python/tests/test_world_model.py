# World model reads (add-world-model-agent-tools): get_state, assess,
# get_impact and model_changes call the GET routes with the right paths and
# query strings and return the JSON. No network: a fake transport records the
# URLs it is asked for.
import json
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from aisot import AisotClient, AisotError  # noqa: E402

D = "ab" * 32


class Recorder:
    def __init__(self, status=200, body=None):
        self.status = status
        self.body = body if body is not None else {"ok": True}
        self.calls = []

    def __call__(self, url, method, headers, body):
        self.calls.append((method, url.split("https://reg.example", 1)[1], headers.get("authorization")))
        return self.status, json.dumps(self.body)


class TestWorldModel(unittest.TestCase):
    def client(self, rec):
        return AisotClient(origin="https://reg.example", transport=rec)

    def test_get_state_encodes_the_key(self):
        rec = Recorder(body={"type": "aisot-state-receipt-v1", "state": "active"})
        out = self.client(rec).get_state("key:pub1#2", as_of=7)
        self.assertEqual(out["state"], "active")
        self.assertEqual(rec.calls, [("GET", "/v1/model/state/key/pub1%232?as_of=7", None)])
        self.client(rec).get_state("agent-version:pub1/v1")
        self.assertEqual(rec.calls[1][1], "/v1/model/state/agent-version/pub1%2Fv1")
        self.client(rec).get_state("key:pub1#2", as_of="7@2026-11-05T13:00:00Z")
        self.assertEqual(rec.calls[2][1], "/v1/model/state/key/pub1%232?as_of=7%402026-11-05T13%3A00%3A00Z")
        with self.assertRaises(ValueError):
            self.client(rec).get_state("nokey")

    def test_assess_by_digest_and_by_asset(self):
        rec = Recorder(body={"verdict": "rely", "reasons": []})
        self.assertEqual(self.client(rec).assess(D)["verdict"], "rely")
        self.client(rec).assess(asset=D, as_of=3)
        self.assertEqual([c[1] for c in rec.calls], [f"/v1/model/assess/{D}", f"/v1/model/assess?asset={D}&as_of=3"])

    def test_assess_result_carries_explain(self):
        explain = {"rules": [{"rule": "errata", "result": "check", "codes": ["upstream_erratum"], "message": "m",
                              "relied_on": [D], "events_relied_on": ["event:errata:4"]}],
                   "freshness": {"tree_size": 9, "witness_cosignatures": 1, "witness_required": 2, "quorum_met": False}}
        rec = Recorder(body={"verdict": "check", "reasons": [], "receipt_sha256": "00" * 32, "explain": explain})
        out = self.client(rec).assess(D, as_of="9@2026-11-06T10:00:00Z")
        self.assertEqual(out["explain"], explain)
        self.assertEqual(rec.calls[0][1], f"/v1/model/assess/{D}?as_of=9%402026-11-06T10%3A00%3A00Z")

    def test_impact_and_changes(self):
        rec = Recorder()
        c = self.client(rec)
        c.get_impact(key="pub1#1", since="2026-11-04T10:00:00Z")
        c.get_impact(agent_version="pub1/v1", as_of=5)
        c.model_changes()
        c.model_changes(cursor="12", type="key")
        self.assertEqual([x[1] for x in rec.calls], [
            "/v1/model/impact?key=pub1%231&since=2026-11-04T10%3A00%3A00Z",
            "/v1/model/impact?agent_version=pub1%2Fv1&as_of=5",
            "/v1/model/changes",
            "/v1/model/changes?cursor=12&type=key",
        ])

    def test_model_diff(self):
        rec = Recorder(body={"type": "aisot-model-diff-v1"})
        c = self.client(rec)
        self.assertEqual(c.model_diff("key:pub1#2", 3, to=7)["type"], "aisot-model-diff-v1")
        c.model_diff("key:pub1#2", "5@2026-11-05T13:00:00Z")
        self.assertEqual([x[1] for x in rec.calls], [
            "/v1/model/diff?entity=key%3Apub1%232&from=3&to=7",
            "/v1/model/diff?entity=key%3Apub1%232&from=5%402026-11-05T13%3A00%3A00Z",
        ])
        with self.assertRaises(ValueError):
            c.model_diff("nokey", 3)
        with self.assertRaises(ValueError):
            c.model_diff("key:pub1#2", None)

    def test_no_token_is_sent_and_errors_raise(self):
        rec = Recorder(status=422, body={"code": "validation_error", "message": "digest: a 64-char sha256 hex"})
        c = AisotClient(origin="https://reg.example", token="secret", transport=rec)
        with self.assertRaises(AisotError) as e:
            c.assess("nothex")
        self.assertEqual(e.exception.status, 422)
        self.assertIsNone(rec.calls[0][2])


if __name__ == "__main__":
    unittest.main()
