# Unit tests for anchor_chain (add-agent-chain-anchoring). No network: a fake
# registry transport keeps checkpoints per log and idempotency keys the way
# the real ingest does. Signing needs `cryptography`; the class skips without it.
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

from aisot import ANCHOR_DEFAULTS, AisotClient, anchor_chain, anchor_idempotency_key, generate_key, sha256_hex  # noqa: E402


class FakeRegistry:
    """Answers POST /v1/records like ingest: idempotency replay or conflict,
    then the checkpoint rollback and fork refusals. `script` holds canned
    answers (status, body, headers) or exceptions for the first POSTs."""

    def __init__(self, script=None):
        self.script = list(script or [])
        self.posts = []
        self.heads = {}
        self.idem = {}

    def __call__(self, url, method, headers, body):
        self.posts.append({"headers": dict(headers), "body": body})
        if self.script:
            step = self.script.pop(0)
            if isinstance(step, Exception):
                if getattr(step, "after_commit", False):
                    self._ingest(headers, body)
                raise step
            status, payload, hdrs = step
            return status, json.dumps(payload), hdrs
        return self._ingest(headers, body)

    def _ingest(self, headers, body):
        key = headers["idempotency-key"]
        h = sha256_hex(body)
        if key in self.idem:
            if self.idem[key][0] != h:
                return 409, json.dumps({"code": "idempotency_conflict", "message": "Idempotency-Key reused with a different body"})
            return 200, self.idem[key][1]
        cp = json.loads(body)["checkpoint"]
        last = self.heads.get(cp["log_id"])
        if last and last[0] > cp["tree_size"]:
            return 422, json.dumps({"code": "invalid_record", "message": f"checkpoint: tree_size {cp['tree_size']} is smaller than this log's last checkpoint ({last[0]}); a log never shrinks"})
        if last and last[0] == cp["tree_size"] and last[1] != cp["root_hash"]:
            return 422, json.dumps({"code": "invalid_record", "message": f"checkpoint: tree_size {cp['tree_size']} was already checkpointed with a different root; a fork is refused"})
        self.heads[cp["log_id"]] = (cp["tree_size"], cp["root_hash"])
        out = json.dumps({"digest": h, "url": f"https://x/r/{h}"})
        self.idem[key] = (h, out)
        return 201, out


def _timeout_after_commit():
    e = TimeoutError("timed out")
    e.after_commit = True
    return e


@unittest.skipUnless(HAVE_CRYPTO, "cryptography not installed")
class TestAnchorChain(unittest.TestCase):
    def setUp(self):
        _, self.jwk = generate_key()
        self.sleeps = []

    def anchor(self, reg, get_head, **kw):
        client = AisotClient(origin="https://x", token="t", key_id="p#1", private_jwk=self.jwk, transport=reg)
        kw.setdefault("sleep", self.sleeps.append)
        return anchor_chain(get_head=get_head, client=client, log_id="halo:audit", **kw)

    def test_unchanged_head_posts_nothing(self):
        reg = FakeRegistry()
        head = {"size": 3, "head_hash": "a" * 64}
        a = self.anchor(reg, lambda: head)
        self.assertEqual(a.tick()["status"], "anchored")
        self.assertEqual(a.tick()["status"], "unchanged")
        self.assertEqual(len(reg.posts), 1)
        rec = json.loads(reg.posts[0]["body"])
        self.assertEqual(rec["checkpoint"], {"log_id": "halo:audit", "tree_size": 3, "root_hash": "a" * 64, "algorithm": "sha256-chain"})
        self.assertEqual(reg.posts[0]["headers"]["idempotency-key"], anchor_idempotency_key("halo:audit", 3, "a" * 64))
        head["size"], head["head_hash"] = 4, "b" * 64
        self.assertEqual(a.tick()["status"], "anchored")
        self.assertEqual(a.last, {"size": 4, "head_hash": "b" * 64})

    def test_retry_after_timeout_sends_same_body_and_key_and_gets_same_digest(self):
        reg = FakeRegistry([_timeout_after_commit()])
        a = self.anchor(reg, lambda: {"size": 12, "head_hash": "c" * 64})
        out = a.tick()
        self.assertEqual(out["status"], "anchored")
        self.assertEqual(len(reg.posts), 2)
        self.assertEqual(reg.posts[0]["body"], reg.posts[1]["body"])
        self.assertEqual(reg.posts[0]["headers"]["idempotency-key"], reg.posts[1]["headers"]["idempotency-key"])
        self.assertEqual(out["digest"], sha256_hex(reg.posts[0]["body"]))
        self.assertEqual(self.sleeps, [ANCHOR_DEFAULTS["backoff_base_s"]])

    def test_local_chain_rewritten_alarms_once_and_never_retries(self):
        reg = FakeRegistry()
        reg.heads["halo:audit"] = (500, "d" * 64)
        alarms = []
        a = self.anchor(reg, lambda: {"size": 480, "head_hash": "e" * 64}, on_alarm=alarms.append)
        self.assertEqual(a.tick()["status"], "alarm")
        self.assertEqual(a.tick()["status"], "alarmed")
        self.assertEqual(len(reg.posts), 1)
        self.assertEqual(len(alarms), 1)
        self.assertEqual((alarms[0]["kind"], alarms[0]["source"], alarms[0]["size"]), ("rollback", "registry", 480))
        self.assertEqual(a.state, "alarmed")

    def test_fork_alarm(self):
        reg = FakeRegistry()
        reg.heads["halo:audit"] = (9, "d" * 64)
        alarms = []
        self.anchor(reg, lambda: {"size": 9, "head_hash": "f" * 64}, on_alarm=alarms.append).tick()
        self.assertEqual([x["kind"] for x in alarms], ["fork"])

    def test_local_rollback_alarms_without_post(self):
        reg = FakeRegistry()
        head = {"size": 4, "head_hash": "a" * 64}
        alarms = []
        a = self.anchor(reg, lambda: head, on_alarm=alarms.append)
        a.tick()
        head["size"], head["head_hash"] = 2, "b" * 64
        a.tick()
        self.assertEqual(len(reg.posts), 1)
        self.assertEqual((alarms[0]["kind"], alarms[0]["source"]), ("rollback", "local"))

    def test_backoff_on_5xx_and_retry_after_on_429(self):
        reg = FakeRegistry([(503, {"code": "internal_error"}, {}), (429, {"code": "rate_limited"}, {"Retry-After": "7"})])
        a = self.anchor(reg, lambda: {"size": 1, "head_hash": "a" * 64})
        self.assertEqual(a.tick()["status"], "anchored")
        self.assertEqual(self.sleeps, [ANCHOR_DEFAULTS["backoff_base_s"], 7.0])
        self.assertEqual(len({p["body"] for p in reg.posts}), 1)

    def test_long_retry_after_defers_to_a_later_tick(self):
        t = [1000.0]
        reg = FakeRegistry([(429, {"code": "rate_limited"}, {"retry-after": "3600"})])
        a = self.anchor(reg, lambda: {"size": 2, "head_hash": "a" * 64}, now=lambda: t[0])
        self.assertEqual(a.tick()["status"], "deferred")
        self.assertEqual(a.tick()["status"], "deferred")
        self.assertEqual(len(reg.posts), 1)
        t[0] += 3600
        self.assertEqual(a.tick()["status"], "anchored")
        self.assertEqual(reg.posts[0]["body"], reg.posts[1]["body"])

    def test_key_conflict_from_an_earlier_run_is_already_anchored(self):
        reg = FakeRegistry()
        key = anchor_idempotency_key("halo:audit", 5, "a" * 64)
        reg.idem[key] = ("0" * 64, "{}")
        alarms = []
        a = self.anchor(reg, lambda: {"size": 5, "head_hash": "a" * 64}, on_alarm=alarms.append)
        self.assertEqual(a.tick()["status"], "already-anchored")
        self.assertEqual(alarms, [])

    def test_empty_chain_and_bad_head(self):
        reg = FakeRegistry()
        heads = [None, {"size": 1, "head_hash": "sha256:abc"}]
        errs = []
        a = self.anchor(reg, lambda: heads.pop(0), on_error=errs.append)
        self.assertEqual(a.tick()["status"], "empty")
        self.assertEqual(a.tick()["status"], "error")
        self.assertEqual(len(errs), 1)
        self.assertEqual(reg.posts, [])


class TestAnchorKey(unittest.TestCase):
    def test_key_is_stable_and_head_specific(self):
        self.assertEqual(anchor_idempotency_key("l", 1, "a" * 64), "aisot-anchor-" + sha256_hex("l\n1\n" + "a" * 64))
        self.assertNotEqual(anchor_idempotency_key("l", 1, "a" * 64), anchor_idempotency_key("l", 1, "b" * 64))


if __name__ == "__main__":
    unittest.main()
