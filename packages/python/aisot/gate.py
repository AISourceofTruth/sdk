# aisot.gate - the publish gate every site puts in front of the registry.
#
# The Python twin of @aisourceoftruth/sdk/gate (packages/sdk/gate.js); both read
# the same test vectors (spec/publish-gate-vectors.json). Records are permanent
# and public, so the gate fails closed: off unless AISOT_PUBLISH_MODE says
# otherwise, each kind enabled by name in AISOT_PUBLISH_KINDS, records built
# from named fields only, a scanner that refuses secrets and personal data, and
# "manual" kinds held for a person to approve. Findings name the rule and the
# path, never the matched text.

from __future__ import annotations

import json as _json
import os
import re
import time
from typing import Any, Callable, Dict, Iterable, List, Optional

from . import AisotClient, AisotError

__all__ = [
    "PublishGate", "Kind", "scan_record", "check_shape", "canonical_json", "pem_to_jwk",
    "DEFAULT_MAX_BYTES", "MODES", "PROFILE_KEYS", "SCAN_RULES",
]

DEFAULT_MAX_BYTES = 16384
MODES = ("off", "dry-run", "live")

PROFILE_KEYS: Dict[str, List[str]] = {
    "provenance": ["profile", "artifact", "creator", "model", "inputs", "lineage", "code", "edited_by", "created_at"],
    "verification": ["profile", "artifact", "pipeline", "claims", "summary", "licenses", "judge", "lineage", "created_at"],
    "incident": ["profile", "artifact", "incident", "attribution", "lineage", "created_at"],
    "evidence": ["profile", "artifact", "evidence", "amends", "uploader", "created_at"],
    "checkpoint": ["profile", "artifact", "checkpoint", "created_at"],
    # Graded research (spec/record-schema.md, "Graded research"; RepoOps LDG-2277).
    # The registry also takes lineage and report on these; a kind that sends
    # them lists them in extra_keys.
    "research_call": ["profile", "artifact", "call", "created_at"],
    "research_grade": ["profile", "artifact", "grade", "created_at"],
}

SCAN_RULES = [
    ("private_key", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----", re.A)),
    ("jwt", re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}", re.A)),
    ("bearer_token", re.compile(r"\bBearer\s+[A-Za-z0-9._~+/-]{16,}", re.I | re.A)),
    ("stripe_key", re.compile(r"\b(?:sk|rk|pk)_(?:live|test)_[A-Za-z0-9]{8,}", re.A)),
    ("webhook_secret", re.compile(r"\bwhsec_[A-Za-z0-9+/=]{16,}", re.A)),
    ("llm_api_key", re.compile(r"\bsk-(?:ant-|proj-|or-)?[A-Za-z0-9_-]{20,}", re.A)),
    ("aisot_client_secret", re.compile(r"\bcsk_[A-Za-z0-9_-]{8,}", re.A)),
    ("github_token", re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})", re.A)),
    ("slack_token", re.compile(r"\bxox[abposr]-[A-Za-z0-9-]{10,}", re.A)),
    ("aws_key", re.compile(r"\bAKIA[0-9A-Z]{16}\b", re.A)),
    ("google_api_key", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b", re.A)),
    ("npm_token", re.compile(r"\bnpm_[A-Za-z0-9]{36}\b", re.A)),
    ("pypi_token", re.compile(r"\bpypi-[A-Za-z0-9_-]{50,}", re.A)),
    ("credentials_in_url", re.compile(r"\b[a-z][a-z0-9+.-]*://[^\s/:@]+:[^\s/@]+@", re.I | re.A)),
    ("email", re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}", re.A)),
    ("phone", re.compile(r"(?:\+\d{1,3}[ .-]?)?\(?\b\d{3}\)?[ .-]\d{3}[ .-]\d{4}\b", re.A)),
    ("us_ssn", re.compile(r"\b\d{3}-\d{2}-\d{4}\b", re.A)),
]

_CARD_RUN = re.compile(r"\b(?:\d[ -]?){14,15}\d\b", re.A)


def _luhn(digits: str) -> bool:
    total = 0
    for i, ch in enumerate(reversed(digits)):
        d = ord(ch) - 48
        if i % 2 == 1:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


def _scan_string(s: str, path: str, out: List[Dict[str, str]]) -> None:
    for rule_id, rx in SCAN_RULES:
        if rx.search(s):
            out.append({"rule": rule_id, "path": path})
    for m in _CARD_RUN.finditer(s):
        digits = re.sub(r"[ -]", "", m.group(0))
        if len(digits) in (15, 16) and _luhn(digits):
            out.append({"rule": "card_number", "path": path})
            break


def _walk(v: Any, path: str, out: List[Dict[str, str]]) -> None:
    if isinstance(v, str):
        _scan_string(v, path, out)
    elif isinstance(v, (list, tuple)):
        for i, x in enumerate(v):
            _walk(x, f"{path}[{i}]", out)
    elif isinstance(v, dict):
        for k, x in v.items():
            p = f"{path}.{k}" if path else str(k)
            _scan_string(str(k), p, out)
            _walk(x, p, out)


def _wire_bytes(record: Any) -> bytes:
    return _json.dumps(record, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def scan_record(record: Any, max_bytes: int = DEFAULT_MAX_BYTES) -> List[Dict[str, str]]:
    """Findings [{rule, path}] for secrets, personal data and size; empty means
    the record may be sent."""
    out: List[Dict[str, str]] = []
    if len(_wire_bytes(record)) > max_bytes:
        out.append({"rule": "too_large", "path": ""})
    _walk(record, "", out)
    return out


def check_shape(record: Any, profile: str, extra_keys: Iterable[str] = ()) -> List[Dict[str, str]]:
    """Refuse a wrong profile and any top-level key the profile does not define."""
    allowed = PROFILE_KEYS.get(profile)
    if allowed is None:
        return [{"rule": "unknown_profile", "path": "profile"}]
    if not isinstance(record, dict):
        return [{"rule": "not_an_object", "path": ""}]
    out: List[Dict[str, str]] = []
    if record.get("profile") != profile:
        out.append({"rule": "profile_mismatch", "path": "profile"})
    extra = set(extra_keys)
    for k in record:
        if k not in allowed and k not in extra:
            out.append({"rule": "unlisted_key", "path": k})
    return out


def _canon_value(v: Any) -> Any:
    if isinstance(v, float) and v.is_integer():
        return int(v)  # match JavaScript, which writes 2.0 as 2
    if isinstance(v, dict):
        return {k: _canon_value(x) for k, x in v.items()}
    if isinstance(v, (list, tuple)):
        return [_canon_value(x) for x in v]
    return v


def canonical_json(v: Any) -> str:
    """Sorted keys, no spaces: the same bytes @aisourceoftruth/sdk/gate writes."""
    return _json.dumps(_canon_value(v), sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def pem_to_jwk(pem: str) -> Dict[str, str]:
    """PKCS8 PEM (P-256) to a private JWK dict."""
    from cryptography.hazmat.primitives.serialization import load_pem_private_key
    from . import _b64url_encode

    key = load_pem_private_key(pem.encode("utf-8"), password=None)
    n = key.private_numbers()
    return {
        "kty": "EC", "crv": "P-256",
        "x": _b64url_encode(n.public_numbers.x.to_bytes(32, "big")),
        "y": _b64url_encode(n.public_numbers.y.to_bytes(32, "big")),
        "d": _b64url_encode(n.private_value.to_bytes(32, "big")),
    }


class Kind:
    """One record kind: its profile, an allowlist builder, and its approval."""

    def __init__(self, profile: str, build: Callable[[Any], Dict[str, Any]], approval: str = "manual",
                 extra_keys: Iterable[str] = ()):
        if approval not in ("auto", "manual"):
            raise ValueError("approval must be 'auto' or 'manual'")
        self.profile = profile
        self.build = build
        self.approval = approval
        self.extra_keys = list(extra_keys)


def _parse_kinds(s: Optional[str]) -> set:
    return {x.strip() for x in (s or "").split(",") if x.strip()}


class PublishGate:
    def __init__(self, kinds: Dict[str, Kind], mode: str = "off", enabled_kinds: Iterable[str] = (),
                 credentials: Optional[Dict[str, Any]] = None, max_bytes: int = DEFAULT_MAX_BYTES,
                 log: Optional[Callable[[Dict[str, Any]], None]] = None, transport=None):
        if mode not in MODES:
            raise ValueError(f"AISOT_PUBLISH_MODE must be one of {', '.join(MODES)}")
        self.kinds = kinds
        self.mode = mode
        self.enabled = set(enabled_kinds)
        self.credentials = credentials or {}
        self.max_bytes = max_bytes
        self.log = log or (lambda event: None)
        self._transport = transport
        self._client: Optional[AisotClient] = None
        self._token_expires = 0.0

    @classmethod
    def from_env(cls, kinds: Dict[str, Kind], env: Optional[Dict[str, str]] = None, **opts) -> "PublishGate":
        """AISOT_PUBLISH_MODE, AISOT_PUBLISH_KINDS, AISOT_REGISTRY_ORIGIN,
        AISOT_REGISTRY_CLIENT_ID, AISOT_REGISTRY_CLIENT_SECRET, AISOT_REGISTRY_KEY_ID,
        and AISOT_REGISTRY_PRIVATE_KEY_PEM or AISOT_REGISTRY_PRIVATE_JWK (JSON)."""
        env = os.environ if env is None else env
        jwk = env.get("AISOT_REGISTRY_PRIVATE_JWK")
        return cls(
            kinds,
            mode=env.get("AISOT_PUBLISH_MODE") or "off",
            enabled_kinds=_parse_kinds(env.get("AISOT_PUBLISH_KINDS")),
            credentials={
                "origin": env.get("AISOT_REGISTRY_ORIGIN") or "https://aisourceoftruth.com",
                "client_id": env.get("AISOT_REGISTRY_CLIENT_ID"),
                "client_secret": env.get("AISOT_REGISTRY_CLIENT_SECRET"),
                "key_id": env.get("AISOT_REGISTRY_KEY_ID"),
                "private_key_pem": env.get("AISOT_REGISTRY_PRIVATE_KEY_PEM"),
                "private_jwk": _json.loads(jwk) if jwk else None,
            },
            **opts,
        )

    def _check(self, kind_name: str, record: Any) -> List[Dict[str, str]]:
        kind = self.kinds[kind_name]
        return check_shape(record, kind.profile, kind.extra_keys) + scan_record(record, self.max_bytes)

    def prepare(self, kind_name: str, item: Any) -> Dict[str, Any]:
        """Build and check without sending. status: off|disabled|blocked|ready."""
        if self.mode == "off":
            return {"status": "off", "kind": kind_name}
        kind = self.kinds.get(kind_name)
        if kind is None:
            return {"status": "blocked", "kind": kind_name, "findings": [{"rule": "unknown_kind", "path": ""}]}
        if kind_name not in self.enabled:
            return {"status": "disabled", "kind": kind_name}
        try:
            record = kind.build(item)
        except Exception as e:  # a builder that cannot find a field must not send a partial record
            return {"status": "blocked", "kind": kind_name, "findings": [{"rule": "build_failed", "path": str(e)[:200]}]}
        findings = self._check(kind_name, record)
        if findings:
            return {"status": "blocked", "kind": kind_name, "findings": findings}
        return {"status": "ready", "kind": kind_name, "record": record, "approval": kind.approval}

    def submit(self, kind_name: str, item: Any, idempotency_key: Optional[str] = None) -> Dict[str, Any]:
        p = self.prepare(kind_name, item)
        if p["status"] != "ready":
            self.log({"status": p["status"], "kind": kind_name, "findings": p.get("findings")})
            return p
        if p["approval"] == "manual":
            self.log({"status": "needs-approval", "kind": kind_name})
            return dict(p, status="needs-approval")
        return self._send(kind_name, p["record"], idempotency_key)

    def publish_approved(self, kind_name: str, record: Dict[str, Any], idempotency_key: Optional[str] = None) -> Dict[str, Any]:
        """Send a record a person approved, after checking it again."""
        if self.mode == "off":
            return {"status": "off", "kind": kind_name}
        if kind_name not in self.kinds:
            return {"status": "blocked", "kind": kind_name, "findings": [{"rule": "unknown_kind", "path": ""}]}
        if kind_name not in self.enabled:
            return {"status": "disabled", "kind": kind_name}
        findings = self._check(kind_name, record)
        if findings:
            self.log({"status": "blocked", "kind": kind_name, "findings": findings})
            return {"status": "blocked", "kind": kind_name, "findings": findings}
        return self._send(kind_name, record, idempotency_key)

    def _send(self, kind_name: str, record: Dict[str, Any], idempotency_key: Optional[str]) -> Dict[str, Any]:
        if self.mode == "dry-run":
            self.log({"status": "dry-run", "kind": kind_name, "record": record})
            return {"status": "dry-run", "kind": kind_name, "record": record}
        client = self._authed()
        try:
            out = client.publish(record, idempotency_key=idempotency_key)
        except AisotError as e:
            if e.status != 401:
                raise
            self._token_expires = 0.0
            out = self._authed().publish(record, idempotency_key=idempotency_key)
        self.log({"status": "published", "kind": kind_name, "digest": out.get("digest"), "url": out.get("url")})
        return {"status": "published", "kind": kind_name, "record": record, "digest": out.get("digest"),
                "url": out.get("url"), "duplicate": out.get("duplicate")}

    def _authed(self) -> AisotClient:
        c = self.credentials
        if not (c.get("client_id") and c.get("client_secret") and c.get("key_id") and (c.get("private_jwk") or c.get("private_key_pem"))):
            raise ValueError("live mode needs AISOT_REGISTRY_CLIENT_ID, _CLIENT_SECRET, _KEY_ID and _PRIVATE_KEY_PEM (or _PRIVATE_JWK)")
        if self._client is None:
            jwk = c.get("private_jwk") or pem_to_jwk(c["private_key_pem"])
            kwargs = {"transport": self._transport} if self._transport else {}
            self._client = AisotClient(origin=c["origin"], key_id=c["key_id"], private_jwk=jwk, **kwargs)
        if time.time() >= self._token_expires:
            t = self._client.authenticate(c["client_id"], c["client_secret"])
            self._token_expires = time.time() + max(0, int(t.get("expires_in", 300)) - 60)
        return self._client
