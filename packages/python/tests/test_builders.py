# Tests for the incident, evidence and checkpoint builders. No network. The
# end-to-end run against the real registry handler lives in
# test/sdk-python.test.ts (it drives e2e_publish.py through a local server).
import os
import sys
import unittest
from datetime import datetime, timezone

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import json  # noqa: E402

from aisot import AisotClient, build_checkpoint, build_evidence, build_identity, build_incident, figure_digest, sha256_hex  # noqa: E402
from aisot.gate import check_shape, scan_record  # noqa: E402

D = "cd" * 32
AT = "2026-10-18T09:00:00Z"
UPLOADER = {"key_thumbprint": "k1", "signature": "A" * 86, "statement": "rooms-upload-v1"}


class TestIdentityBuilder(unittest.TestCase):
    def test_identity_body_matches_the_registry_profile(self):
        url = "https://agents.example.com/.well-known/agent-card.json"
        r = build_identity(kind="a2a-agent-card", subject=url, key_id="acme#2", created_at=AT)
        self.assertEqual(r, {"profile": "identity", "artifact": {"digest": sha256_hex(url), "type": "identity"},
                             "identity": {"kind": "a2a-agent-card", "subject": url, "key_id": "acme#2"}, "created_at": AT})
        ended = build_identity(kind="a2a-agent-card", subject=url, revokes=D, created_at=AT)
        self.assertEqual(ended["identity"]["revokes"], D)

    def test_identity_refuses_bad_values(self):
        with self.assertRaises(ValueError):
            build_identity(kind="passport", subject="x")
        with self.assertRaises(ValueError):
            build_identity(kind="wimse", subject="")
        with self.assertRaises(ValueError):
            build_identity(kind="wimse", subject="wimse://a.example/x", key_id="no-version")
        with self.assertRaises(ValueError):
            build_identity(kind="wimse", subject="wimse://a.example/x", revokes="nothex")


class TestBuilders(unittest.TestCase):
    def test_bodies_match_the_registry_profiles(self):
        inc = build_incident(bundle_digest=D, incident_id="INC-7", occurred_at=AT, severity="sev2",
                             attribution={"commit": "abc1234"}, created_at=AT)
        self.assertEqual(inc["profile"], "incident")
        self.assertEqual(inc["incident"], {"id": "INC-7", "occurred_at": AT, "severity": "sev2"})
        self.assertEqual(inc["attribution"], {"commit": "abc1234"})

        ev = build_evidence(item_digest=D, case_id="case-1", item_id="item-1", amends=D, uploader=UPLOADER,
                            captured_at=datetime(2026, 10, 18, 9, 0, tzinfo=timezone.utc), created_at=AT)
        self.assertEqual(ev["evidence"], {"case_id": "case-1", "item_id": "item-1", "captured_at": AT})
        self.assertEqual(ev["amends"], D)
        self.assertEqual(ev["uploader"], UPLOADER)

        cp = build_checkpoint(log_id="log-1", tree_size=0, root_hash=D, created_at=AT)
        self.assertEqual(cp, {
            "profile": "checkpoint",
            "artifact": {"digest": D},
            "checkpoint": {"log_id": "log-1", "tree_size": 0, "root_hash": D, "algorithm": "rfc6962-sha256"},
            "created_at": AT,
        })
        for record in (inc, ev, cp):
            self.assertEqual(check_shape(record, record["profile"]), [])
            self.assertEqual(scan_record(record), [])

    def test_refuses_content_fields(self):
        with self.assertRaises(TypeError):
            build_evidence(item_digest=D, case_id="c", item_id="i", content="the witness statement")
        with self.assertRaises(TypeError):
            build_incident(bundle_digest=D, incident_id="i", occurred_at=AT, body="stack trace")
        with self.assertRaisesRegex(TypeError, "email"):
            build_incident(bundle_digest=D, incident_id="i", occurred_at=AT, attribution={"email": "x@y.z"})
        with self.assertRaises(TypeError):
            build_checkpoint(log_id="l", tree_size=1, root_hash=D, entries=["a"])

    def test_refuses_malformed_values(self):
        with self.assertRaisesRegex(ValueError, "sha256"):
            build_evidence(item_digest="not-a-hash", case_id="c", item_id="i")
        with self.assertRaisesRegex(ValueError, "one-line handle"):
            build_evidence(item_digest=D, case_id="c", item_id="line one\nline two")
        with self.assertRaisesRegex(ValueError, "one-line handle"):
            build_evidence(item_digest=D, case_id="x" * 201, item_id="i")
        with self.assertRaisesRegex(ValueError, "ISO-8601"):
            build_evidence(item_digest=D, case_id="c", item_id="i", captured_at="yesterday")
        with self.assertRaisesRegex(ValueError, "whole number"):
            build_checkpoint(log_id="l", tree_size=True, root_hash=D)

    def test_uploader_limits_match_the_registry(self):
        # The registry's hashes-only limits (src/constants.ts HASHES_ONLY_*):
        # identifiers one line of at most 200, signatures base64 of at most 1024.
        def ev(**up):
            return build_evidence(item_digest=D, case_id="c", item_id="i", uploader={**UPLOADER, **up})
        self.assertEqual(ev(signature="A" * 1024)["uploader"]["signature"], "A" * 1024)
        self.assertEqual(ev(key_thumbprint="k" * 200)["uploader"]["key_thumbprint"], "k" * 200)
        self.assertEqual(ev(signature="ab+/_-==")["uploader"]["signature"], "ab+/_-==")
        for bad in ("A" * 1025, "not a signature, a paragraph", "", 42):
            with self.assertRaisesRegex(ValueError, "base64"):
                ev(signature=bad)
        for field in ("key_thumbprint", "statement"):
            for bad in ("x" * 201, "a\tb", "a\nb", "a\x00b", "a\x7fb", "a\u2028b", ""):
                with self.assertRaisesRegex(ValueError, "one-line handle"):
                    ev(**{field: bad})
        with self.assertRaisesRegex(ValueError, "one-line handle"):
            build_evidence(item_digest=D, case_id="c", item_id="i", uploader={"signature": "AAAA", "statement": "s"})
        with self.assertRaisesRegex(TypeError, "name"):
            ev(name="Jane Doe")
        # signature_sha256: the SHA-256 hex of the raw signature bytes, with or
        # without the signature; the signature stays optional.
        h = "3f" * 32
        no_sig = {"key_thumbprint": "k1", "statement": "rooms-upload-v1"}
        self.assertEqual(build_evidence(item_digest=D, case_id="c", item_id="i", uploader={**no_sig, "signature_sha256": h})["uploader"],
                         {**no_sig, "signature_sha256": h})
        self.assertEqual(ev(signature_sha256=h)["uploader"], {**UPLOADER, "signature_sha256": h})
        self.assertEqual(build_evidence(item_digest=D, case_id="c", item_id="i", uploader=no_sig)["uploader"], no_sig)
        for bad in (h.upper(), h[1:], h + "0", h + "\n", "sha256:" + h, "", 42):
            with self.assertRaisesRegex(ValueError, "signature_sha256 must be a lowercase sha256 hex"):
                ev(signature_sha256=bad)
        with self.assertRaises(TypeError):
            build_evidence(item_digest=D, case_id="c", item_id="i", uploader="Jane Doe")

    def test_handles_refuse_tabs_and_control_characters(self):
        for bad in ("a\tb", "a\x00b", "a\x1fb", "a\x7fb", "a\u2029b"):
            with self.assertRaisesRegex(ValueError, "one-line handle"):
                build_evidence(item_digest=D, case_id=bad, item_id="i")
            with self.assertRaisesRegex(ValueError, "one-line handle"):
                build_incident(bundle_digest=D, incident_id="i", occurred_at=AT, title=bad)
            with self.assertRaisesRegex(ValueError, "one-line handle"):
                build_checkpoint(log_id=bad, tree_size=1, root_hash=D)

    def test_checkpoint_refuses_rollback_and_fork(self):
        other = "ef" * 32
        with self.assertRaisesRegex(ValueError, "never shrinks"):
            build_checkpoint(log_id="l", tree_size=4, root_hash=D, previous={"tree_size": 5, "root_hash": other})
        with self.assertRaisesRegex(ValueError, "fork"):
            build_checkpoint(log_id="l", tree_size=5, root_hash=D, previous={"tree_size": 5, "root_hash": other})
        ok = build_checkpoint(log_id="l", tree_size=6, root_hash=D, previous={"tree_size": 5, "root_hash": other})
        self.assertEqual(ok["checkpoint"]["tree_size"], 6)

    def test_publish_helpers_refuse_before_any_request(self):
        calls = []
        client = AisotClient(origin="https://reg.example", token="t", key_id="p#1",
                             private_jwk={"kty": "EC"}, transport=lambda *a: calls.append(a))
        with self.assertRaises(TypeError):
            client.publish_evidence(item_digest=D, case_id="c", item_id="i", note="private")
        self.assertEqual(calls, [])



class TestFigureDigest(unittest.TestCase):
    """The investor update figure digest (spec/trust-packet.md section 7.1),
    against the shared vectors the registry and the JS SDK read too."""

    def test_vectors(self):
        here = os.path.dirname(__file__)
        with open(os.path.join(here, "..", "..", "..", "spec", "investor-update-vectors.json"), encoding="utf-8") as f:
            cases = json.load(f)["figure_digest"]
        self.assertTrue(cases)
        for c in cases:
            with self.subTest(c["name"]):
                self.assertEqual(figure_digest(**c["figure"]), c["digest"])

    def test_a_float_whole_number_hashes_as_the_integer(self):
        p = {"from": "2026-10-01T00:00:00.000Z", "to": "2026-11-01T00:00:00.000Z"}
        self.assertEqual(figure_digest(value=3.0, unit="count", period=p), figure_digest(value=3, unit="count", period=p))

    def test_bad_input_refused(self):
        p = {"from": "2026-10-01T00:00:00.000Z", "to": "2026-11-01T00:00:00.000Z"}
        for kw in ({"value": float("nan"), "unit": "USD", "period": p}, {"value": True, "unit": "USD", "period": p},
                   {"value": 1, "unit": "", "period": p}, {"value": 1, "unit": "USD", "period": {"from": "x"}}):
            with self.assertRaises(TypeError):
                figure_digest(**kw)


if __name__ == "__main__":
    unittest.main()
