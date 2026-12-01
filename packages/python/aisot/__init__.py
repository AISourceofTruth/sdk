# aisot - the Python publisher SDK for aisourceoftruth.com.
#
# Mirrors @aisourceoftruth/sdk (JS): every publisher publishes through the public front
# door; there is no private ingest path anywhere. The private key never leaves
# the caller's process. HTTP is stdlib urllib; the only dependency is
# `cryptography` for ES256 (ECDSA P-256, signing raw r||s to match the
# registry's WebCrypto verification) and Ed25519 (raw 64-byte signatures).

from __future__ import annotations

import base64
import hashlib
import secrets
import json as _json
import re
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Union

__all__ = [
    "AisotClient", "AisotError", "generate_key", "sha256_hex", "key_alg", "sign", "verify_signature",
    "sign_es256", "verify_es256", "sign_ed25519", "verify_ed25519",
    "build_incident", "build_evidence", "build_checkpoint", "build_identity", "MAX_HANDLE_LENGTH", "MAX_SIGNATURE_LENGTH", "CHECKPOINT_ALGORITHMS",
    "IDENTITY_KINDS", "build_mandate", "build_settlement", "payment_digest", "canonical_json", "figure_digest", "ap2_reference_hex",
    "verify_inclusion_proof", "verify_mandate_order", "PAYMENT_PROTOCOLS", "MANDATE_TYPES", "PAYMENT_DIGEST_METHODS",
    "anchor_chain", "anchor_idempotency_key", "ChainAnchor", "ANCHOR_DEFAULTS",
]

__version__ = "0.2.0"


def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64url_decode(s: str) -> bytes:
    pad = "=" * (-len(s) % 4)
    return base64.urlsafe_b64decode(s + pad)


def sha256_hex(data) -> str:
    """sha256 as lowercase hex. Digest addressing uses this everywhere."""
    if isinstance(data, str):
        data = data.encode("utf-8")
    return hashlib.sha256(data).hexdigest()


def _need_crypto(what: str):
    try:
        import cryptography  # noqa: F401
    except ImportError as e:  # pragma: no cover
        raise ImportError(f"aisot: {what} needs the `cryptography` package (pip install cryptography)") from e


def generate_key(alg: str = "ES256"):
    """Generate a publisher keypair as JWK dicts: ES256 (ECDSA P-256) by
    default, or Ed25519 with alg="Ed25519".

    Returns (public_jwk, private_jwk). The private JWK stays with the caller
    and is never sent to the registry.
    """
    if alg == "Ed25519":
        _need_crypto("Ed25519")
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

        key = Ed25519PrivateKey.generate()
        x = key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        d = key.private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw, serialization.NoEncryption())
        public_jwk = {"kty": "OKP", "crv": "Ed25519", "x": _b64url_encode(x)}
        return public_jwk, dict(public_jwk, d=_b64url_encode(d))
    if alg != "ES256":
        raise ValueError('generate_key: alg must be "ES256" or "Ed25519"')
    _need_crypto("ES256")
    from cryptography.hazmat.primitives.asymmetric import ec

    key = ec.generate_private_key(ec.SECP256R1())
    numbers = key.private_numbers()
    pub = numbers.public_numbers
    x = pub.x.to_bytes(32, "big")
    y = pub.y.to_bytes(32, "big")
    d = numbers.private_value.to_bytes(32, "big")
    public_jwk = {"kty": "EC", "crv": "P-256", "x": _b64url_encode(x), "y": _b64url_encode(y)}
    private_jwk = dict(public_jwk, d=_b64url_encode(d))
    return public_jwk, private_jwk


def sign_es256(private_jwk: Dict[str, str], data: bytes) -> str:
    """ES256 detached signature over exact bytes, raw r||s, base64url."""
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature

    d = int.from_bytes(_b64url_decode(private_jwk["d"]), "big")
    key = ec.derive_private_key(d, ec.SECP256R1())
    der = key.sign(data, ec.ECDSA(hashes.SHA256()))
    r, s = decode_dss_signature(der)
    return _b64url_encode(r.to_bytes(32, "big") + s.to_bytes(32, "big"))


def verify_es256(public_jwk: Dict[str, str], data: bytes, signature_b64url: str) -> bool:
    """Verify a raw r||s ES256 signature against a public JWK."""
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature

    raw = _b64url_decode(signature_b64url)
    if len(raw) != 64:
        return False
    r = int.from_bytes(raw[:32], "big")
    s = int.from_bytes(raw[32:], "big")
    x = int.from_bytes(_b64url_decode(public_jwk["x"]), "big")
    y = int.from_bytes(_b64url_decode(public_jwk["y"]), "big")
    pub = ec.EllipticCurvePublicNumbers(x, y, ec.SECP256R1()).public_key()
    try:
        pub.verify(encode_dss_signature(r, s), data, ec.ECDSA(hashes.SHA256()))
        return True
    except InvalidSignature:
        return False


def sign_ed25519(private_jwk: Dict[str, str], data: bytes) -> str:
    """Ed25519 detached signature over exact bytes (64 raw bytes), base64url."""
    _need_crypto("Ed25519")
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    key = Ed25519PrivateKey.from_private_bytes(_b64url_decode(private_jwk["d"]))
    return _b64url_encode(key.sign(data))


def verify_ed25519(public_jwk: Dict[str, str], data: bytes, signature_b64url: str) -> bool:
    """Verify a raw 64-byte Ed25519 signature against a public OKP JWK."""
    _need_crypto("Ed25519")
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

    try:
        raw = _b64url_decode(signature_b64url)
        x = _b64url_decode(public_jwk["x"])
        if len(raw) != 64 or len(x) != 32:
            return False
        Ed25519PublicKey.from_public_bytes(x).verify(raw, data)
        return True
    except (InvalidSignature, ValueError, KeyError):
        return False


def key_alg(jwk: Optional[Dict[str, Any]]) -> Optional[str]:
    """The signature algorithm of a publisher JWK: "ES256", "Ed25519", or None."""
    if not isinstance(jwk, dict):
        return None
    if jwk.get("kty") == "EC" and jwk.get("crv") == "P-256":
        return "ES256"
    if jwk.get("kty") == "OKP" and jwk.get("crv") == "Ed25519":
        return "Ed25519"
    return None


def sign(private_jwk: Dict[str, str], data: bytes) -> str:
    """Sign exact bytes with a private JWK, ES256 or Ed25519 by the key's type."""
    alg = key_alg(private_jwk)
    if alg == "Ed25519":
        return sign_ed25519(private_jwk, data)
    if alg == "ES256":
        return sign_es256(private_jwk, data)
    raise ValueError("signing key must be an EC P-256 or OKP Ed25519 private JWK")


def verify_signature(public_jwk: Dict[str, Any], data: bytes, signature_b64url: str) -> bool:
    """Verify a publisher signature by the key's own type. False for an unknown
    key type or malformed input."""
    alg = key_alg(public_jwk)
    try:
        if alg == "Ed25519":
            return verify_ed25519(public_jwk, data, signature_b64url)
        if alg == "ES256":
            return verify_es256(public_jwk, data, signature_b64url)
    except (ValueError, KeyError):
        return False
    return False


class AisotError(Exception):
    """A typed registry error: carries .status and the error body dict."""

    def __init__(self, status: int, body: Dict[str, Any], headers: Optional[Dict[str, str]] = None):
        super().__init__(body.get("message") or f"HTTP {status}")
        self.status = status
        self.body = body
        self.code = body.get("code")
        self.headers = headers or {}
        # Seconds to wait before a retry (429 and some 5xx), or None.
        ra = self.headers.get("retry-after")
        try:
            self.retry_after: Optional[float] = float(ra) if ra not in (None, "") else None
        except ValueError:
            self.retry_after = None


def _now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


# -- record builders: incident, evidence, checkpoint ------------------------
#
# These three profiles attest "this item, this hash, this time". The item (an
# incident bundle, a piece of evidence, an access log) stays with the
# publisher; only hashes, short handles and times reach the public record.
# Builders take keyword fields only (an unknown field is a TypeError), so file
# content, a note or a transcript cannot slip in. Twin of the JS builders in
# @aisourceoftruth/sdk; bodies match src/records/schema.ts.

_HEX64 = re.compile(r"^[0-9a-f]{64}$")
_ISO_UTC = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z$")
# Longest handle (case id, item id, log id, incident id, label) a builder
# accepts. Matches the registry's checkpoint.log_id cap.
MAX_HANDLE_LENGTH = 200
# Longest uploader signature (base64 or base64url) a builder accepts. These
# limits mirror the registry's own (src/constants.ts HASHES_ONLY_*_MAX_CHARS,
# enforced in src/records/schema.ts): an RSA-4096 signature is 683.
MAX_SIGNATURE_LENGTH = 1024
CHECKPOINT_ALGORITHMS = ("rfc6962-sha256", "sha256-chain")
# Any C0 control character (tab included), DEL, or a line or paragraph
# separator, the same set src/records/schema.ts refuses: handles never hold one.
_CONTROL = re.compile("[\\x00-\\x1f\\x7f\\u2028\\u2029]")
_SIGNATURE_CHARS = re.compile(r"^[A-Za-z0-9+/_=-]+$")
_UPLOADER_KEYS = ("key_thumbprint", "signature", "signature_sha256", "statement")


def _digest(kind: str, name: str, v: Any) -> str:
    if not isinstance(v, str) or not _HEX64.match(v):
        raise ValueError(f"{kind}: {name} must be a lowercase sha256 hex digest (64 chars)")
    return v


def _handle(kind: str, name: str, v: Any) -> str:
    if not isinstance(v, str) or not v.strip() or len(v) > MAX_HANDLE_LENGTH or _CONTROL.search(v):
        raise ValueError(f"{kind}: {name} must be a one-line handle of 1 to {MAX_HANDLE_LENGTH} characters "
                         "(a name for the item, never its content)")
    return v


def _signature(kind: str, name: str, v: Any) -> str:
    if not isinstance(v, str) or len(v) > MAX_SIGNATURE_LENGTH or not _SIGNATURE_CHARS.match(v):
        raise ValueError(f"{kind}: {name} must be a base64 or base64url signature of 1 to "
                         f"{MAX_SIGNATURE_LENGTH} characters")
    return v


def _iso(kind: str, name: str, v: Any) -> str:
    if isinstance(v, datetime):
        if v.tzinfo is None:
            raise ValueError(f"{kind}: {name} must be timezone-aware (UTC)")
        v = v.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    if not isinstance(v, str) or not _ISO_UTC.match(v):
        raise ValueError(f"{kind}: {name} must be ISO-8601 UTC (ending in Z)")
    return re.sub(r"\.\d+Z$", "Z", v)


def _created(kind: str, v: Any) -> str:
    return _now_iso() if v is None else _iso(kind, "created_at", v)


def _only(kind: str, value: Any, allowed) -> Dict[str, Any]:
    if not isinstance(value, dict):
        raise TypeError(f"{kind}: expected a dict of named fields")
    extra = [k for k in value if k not in allowed]
    if extra:
        raise TypeError(f"{kind}: unknown field(s) {', '.join(extra)}. Records carry hashes and handles only; "
                        "hash any content and pass the digest.")
    return value


_ATTRIBUTION_KEYS = ("commit", "pr_ref", "session_id", "prompt_hash", "model", "developer")


def build_incident(*, bundle_digest: str, incident_id: str, occurred_at, title: Optional[str] = None,
                   severity: Optional[str] = None, attribution: Optional[Dict[str, str]] = None,
                   media_type: str = "application/octet-stream", version: str = "1",
                   lineage: Optional[List[str]] = None, created_at=None) -> Dict[str, Any]:
    """An incident record: a production incident attested by the hash of its
    bundle. `attribution` holds handles or hashes, never a person's name."""
    k = "build_incident"
    incident: Dict[str, Any] = {"id": _handle(k, "incident_id", incident_id), "occurred_at": _iso(k, "occurred_at", occurred_at)}
    if title is not None:
        incident["title"] = _handle(k, "title", title)
    if severity is not None:
        incident["severity"] = _handle(k, "severity", severity)
    record: Dict[str, Any] = {
        "profile": "incident",
        "artifact": {"digest": _digest(k, "bundle_digest", bundle_digest), "type": _handle(k, "media_type", media_type),
                     "version": _handle(k, "version", version)},
        "incident": incident,
    }
    if attribution is not None:
        _only(f"{k} attribution", attribution, _ATTRIBUTION_KEYS)
        record["attribution"] = {a: _handle(k, f"attribution.{a}", attribution[a]) for a in _ATTRIBUTION_KEYS if a in attribution}
    if lineage is not None:
        if not isinstance(lineage, list):
            raise ValueError(f"{k}: lineage must be a list of sha256 hex digests")
        record["lineage"] = [_digest(k, f"lineage[{i}]", d) for i, d in enumerate(lineage)]
    record["created_at"] = _created(k, created_at)
    return record


def build_evidence(*, item_digest: str, case_id: str, item_id: str, kind: Optional[str] = None,
                   captured_at=None, media_type: str = "application/octet-stream", version: str = "1",
                   amends: Optional[str] = None, uploader: Optional[Dict[str, str]] = None,
                   created_at=None) -> Dict[str, Any]:
    """An evidence record: one item of one case, by the hash of its bytes. An
    amendment is a new record whose `amends` is the digest of your earlier
    evidence record; the original never changes. `uploader` is
    {key_thumbprint, signature, signature_sha256, statement}: a signature the
    uploader already made over the item on their own device, checked for shape
    and passed through. signature and signature_sha256 (the SHA-256 hex of the
    raw signature bytes, for a publisher that keeps the signature out of the
    record) are each optional."""
    k = "build_evidence"
    evidence: Dict[str, Any] = {"case_id": _handle(k, "case_id", case_id), "item_id": _handle(k, "item_id", item_id)}
    if kind is not None:
        evidence["kind"] = _handle(k, "kind", kind)
    if captured_at is not None:
        evidence["captured_at"] = _iso(k, "captured_at", captured_at)
    record: Dict[str, Any] = {
        "profile": "evidence",
        "artifact": {"digest": _digest(k, "item_digest", item_digest), "type": _handle(k, "media_type", media_type),
                     "version": _handle(k, "version", version)},
        "evidence": evidence,
    }
    if amends is not None:
        record["amends"] = _digest(k, "amends", amends)
    if uploader is not None:
        _only(f"{k} uploader", uploader, _UPLOADER_KEYS)
        up: Dict[str, Any] = {"key_thumbprint": _handle(k, "uploader.key_thumbprint", uploader.get("key_thumbprint"))}
        if "signature" in uploader:
            up["signature"] = _signature(k, "uploader.signature", uploader["signature"])
        if "signature_sha256" in uploader:
            v = uploader["signature_sha256"]
            if not isinstance(v, str) or not _HEX64.fullmatch(v):
                raise ValueError(f"{k}: uploader.signature_sha256 must be a lowercase sha256 hex digest (64 chars)")
            up["signature_sha256"] = v
        up["statement"] = _handle(k, "uploader.statement", uploader.get("statement"))
        record["uploader"] = up
    record["created_at"] = _created(k, created_at)
    return record


def build_checkpoint(*, log_id: str, tree_size: int, root_hash: str, algorithm: str = "rfc6962-sha256",
                     period_end=None, previous: Optional[Dict[str, Any]] = None, created_at=None) -> Dict[str, Any]:
    """A checkpoint record: the head of another append-only log, by root hash.
    Pass the last checkpoint you published for this log as
    previous={"tree_size": ..., "root_hash": ...} and the builder refuses what
    the registry would refuse: a smaller tree (a rollback) or the same size
    with another root (a fork)."""
    k = "build_checkpoint"
    log_id = _handle(k, "log_id", log_id)
    if isinstance(tree_size, bool) or not isinstance(tree_size, int) or tree_size < 0 or tree_size > 2**53 - 1:
        raise ValueError(f"{k}: tree_size must be a whole number of 0 or more")
    root_hash = _digest(k, "root_hash", root_hash)
    if algorithm not in CHECKPOINT_ALGORITHMS:
        raise ValueError(f"{k}: algorithm must be one of {', '.join(CHECKPOINT_ALGORITHMS)}")
    if previous is not None:
        _only(f"{k} previous", previous, ("tree_size", "root_hash"))
        prev_size = previous.get("tree_size")
        prev_root = _digest(k, "previous.root_hash", previous.get("root_hash"))
        if isinstance(prev_size, bool) or not isinstance(prev_size, int) or prev_size < 0:
            raise ValueError(f"{k}: previous.tree_size must be a whole number of 0 or more")
        if tree_size < prev_size:
            raise ValueError(f"{k}: tree_size {tree_size} is smaller than the previous checkpoint ({prev_size}); a log never shrinks")
        if tree_size == prev_size and root_hash != prev_root:
            raise ValueError(f"{k}: tree_size {tree_size} was already checkpointed with a different root; that is a fork")
    checkpoint: Dict[str, Any] = {"log_id": log_id, "tree_size": tree_size, "root_hash": root_hash, "algorithm": algorithm}
    if period_end is not None:
        checkpoint["period_end"] = _iso(k, "period_end", period_end)
    return {"profile": "checkpoint", "artifact": {"digest": root_hash}, "checkpoint": checkpoint,
            "created_at": _created(k, created_at)}


IDENTITY_KINDS = ("web-bot-auth", "mcp-namespace", "a2a-agent-card", "wimse")
_KEY_ID = re.compile(r"^[a-z0-9][a-z0-9-]{1,63}#\d+$")


def build_identity(*, kind: str, subject: str, key_id: Optional[str] = None, revokes: Optional[str] = None,
                   created_at=None) -> Dict[str, Any]:
    """An identity record: binds an outside agent identity (a Web Bot Auth key
    directory URL, an MCP registry server name, an A2A Agent Card URL, or a
    WIMSE id) to the publisher that signs it. artifact.digest is the sha256 of
    the subject, as the registry requires. Pass revokes (the digest of an
    earlier binding with the same kind and subject) to end that binding."""
    k = "build_identity"
    if kind not in IDENTITY_KINDS:
        raise ValueError(f"{k}: kind must be one of {', '.join(IDENTITY_KINDS)}")
    if not isinstance(subject, str) or not subject or re.search(r"\s", subject):
        raise ValueError(f"{k}: subject must be a non-empty string with no spaces")
    identity: Dict[str, Any] = {"kind": kind, "subject": subject}
    if key_id is not None:
        if not isinstance(key_id, str) or not _KEY_ID.match(key_id):
            raise ValueError(f"{k}: key_id must be a publisher key id (<publisher>#<version>)")
        identity["key_id"] = key_id
    if revokes is not None:
        identity["revokes"] = _digest(k, "revokes", revokes)
    return {"profile": "identity", "artifact": {"digest": sha256_hex(subject.encode("utf-8")), "type": "identity"},
            "identity": identity, "created_at": _created(k, created_at)}

# ---- Payment mandates and settlements ---------------------------------------
#
# Witness an agent payment by digest: a mandate record when the mandate is
# signed (AP2 intent, cart, checkout or payment mandate, an x402
# PaymentPayload, an ACK-Pay payment request), then a settlement record for the
# receipt that names the mandate record. The registry refuses a settlement
# whose mandate record is not already in the log, so log order shows the
# mandate came first. The builders hash the mandate or receipt here and never
# put it in the record. The registry never holds, moves or settles money.

PAYMENT_PROTOCOLS = ("ap2", "acp", "x402", "ack-pay", "other")
MANDATE_TYPES = ("intent", "cart", "checkout", "payment", "open-checkout", "open-payment")
PAYMENT_DIGEST_METHODS = ("exact-bytes", "jcs")


def _es_number(v: float) -> str:
    """ECMAScript Number::toString, which RFC 8785 uses for numbers."""
    if v != v or v in (float("inf"), float("-inf")):
        raise ValueError("canonical_json: number is not finite")
    if v == 0:
        return "0"
    if v < 0:
        return "-" + _es_number(-v)
    from decimal import Decimal
    _, digits_t, exp = Decimal(repr(float(v))).as_tuple()
    digits = "".join(str(d) for d in digits_t).rstrip("0") or "0"
    exp += len("".join(str(d) for d in digits_t)) - len(digits)
    k = len(digits)
    n = exp + k
    if k <= n <= 21:
        return digits + "0" * (n - k)
    if 0 < n <= 21:
        return digits[:n] + "." + digits[n:]
    if -6 < n <= 0:
        return "0." + "0" * (-n) + digits
    e = n - 1
    return digits[0] + ("." + digits[1:] if k > 1 else "") + "e" + ("+" if e >= 0 else "-") + str(abs(e))


def canonical_json(value: Any) -> str:
    """The RFC 8785 (JCS) canonical form of a parsed JSON value, the same as
    the registry's src/lib/jcs.ts and the JS SDK's canonicalJson."""
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int):
        return str(value)
    if isinstance(value, float):
        return _es_number(value)
    if isinstance(value, str):
        return _json.dumps(value, ensure_ascii=False)
    if isinstance(value, (list, tuple)):
        return "[" + ",".join(canonical_json(v) for v in value) + "]"
    if isinstance(value, dict):
        keys = sorted(value.keys(), key=lambda s: s.encode("utf-16-be"))
        return "{" + ",".join(f"{_json.dumps(k, ensure_ascii=False)}:{canonical_json(value[k])}" for k in keys) + "}"
    raise TypeError(f"canonical_json: cannot canonicalize a {type(value).__name__}")


def payment_digest(value: Any) -> Dict[str, str]:
    """The digest of a mandate or receipt, the way its protocol signs it: a
    str (an AP2 SD-JWT up to and including its last "~", or an ACK-Pay JWT) or
    bytes hash as the exact bytes ("exact-bytes"); a dict (an x402
    PaymentPayload or SettlementResponse) hashes as its RFC 8785 form ("jcs").
    Returns {"digest", "method"}."""
    if isinstance(value, str):
        return {"digest": sha256_hex(value.encode("utf-8")), "method": "exact-bytes"}
    if isinstance(value, (bytes, bytearray)):
        return {"digest": sha256_hex(bytes(value)), "method": "exact-bytes"}
    if isinstance(value, dict):
        return {"digest": sha256_hex(canonical_json(value).encode("utf-8")), "method": "jcs"}
    raise TypeError("payment_digest: pass the signed str (compact JWT or SD-JWT), its bytes, or the JSON dict")


def figure_digest(*, value: float, unit: str, period: Dict[str, str]) -> str:
    """The digest of one investor update figure (spec/trust-packet.md section
    7): sha256 hex of the RFC 8785 form of {period: {from, to}, unit, value},
    period being the figure's own or else the update's. A product that wants
    its number checked registers a record whose artifact.digest is this and
    names that record as one of the figure's sources."""
    if isinstance(value, bool) or not isinstance(value, (int, float)) or value != value or value in (float("inf"), float("-inf")):
        raise TypeError("figure_digest: value must be a finite number")
    if not isinstance(unit, str) or not unit:
        raise TypeError("figure_digest: unit must be a non-empty string, for example USD, count, percent or ratio")
    if not isinstance(period, dict) or not isinstance(period.get("from"), str) or not isinstance(period.get("to"), str):
        raise TypeError("figure_digest: period must be {from, to}, ISO 8601 times in UTC")
    body = {"period": {"from": period["from"], "to": period["to"]}, "unit": unit, "value": value}
    return sha256_hex(canonical_json(body).encode("utf-8"))


def ap2_reference_hex(reference: str) -> str:
    """An AP2 receipt's `reference` (base64url SHA-256) as a hex digest."""
    if not isinstance(reference, str) or not re.match(r"^[A-Za-z0-9_-]{43}$", reference):
        raise ValueError("ap2_reference_hex: reference must be a base64url SHA-256 (43 characters)")
    return _b64url_decode(reference).hex()


def _one_of(kind: str, name: str, v: Any, allowed) -> str:
    if v not in allowed:
        raise ValueError(f"{kind}: {name} must be one of {', '.join(allowed)}")
    return v


def _digest_of(kind: str, item: Any, given: Optional[str], name: str, method: Optional[str]) -> Dict[str, Optional[str]]:
    if (item is None) == (given is None):
        raise ValueError(f"{kind}: pass exactly one of {name} (hashed locally, never sent) or {name}_digest")
    if item is not None:
        return payment_digest(item)
    return {"digest": _digest(kind, f"{name}_digest", given),
            "method": None if method is None else _one_of(kind, "digest_method", method, PAYMENT_DIGEST_METHODS)}


def build_mandate(*, protocol: str, mandate_type: str, issued_at, mandate: Any = None, mandate_digest: Optional[str] = None,
                  digest_method: Optional[str] = None, payer: Optional[str] = None, payee: Optional[str] = None,
                  agent: Optional[str] = None, expires_at=None, created_at=None) -> Dict[str, Any]:
    """A mandate record. Pass `mandate` (hashed here, never sent) or
    `mandate_digest`. payer, payee and agent are pseudonymous handles, never a
    name, email, card or wallet."""
    k = "build_mandate"
    d = _digest_of(k, mandate, mandate_digest, "mandate", digest_method)
    body: Dict[str, Any] = {"mandate_digest": d["digest"], "protocol": _one_of(k, "protocol", protocol, PAYMENT_PROTOCOLS),
                            "mandate_type": _one_of(k, "mandate_type", mandate_type, MANDATE_TYPES)}
    if d["method"]:
        body["digest_method"] = d["method"]
    for name, v in (("payer", payer), ("payee", payee), ("agent", agent)):
        if v is not None:
            body[name] = _handle(k, name, v)
    body["issued_at"] = _iso(k, "issued_at", issued_at)
    if expires_at is not None:
        body["expires_at"] = _iso(k, "expires_at", expires_at)
        if body["expires_at"] <= body["issued_at"]:
            raise ValueError(f"{k}: expires_at must be later than issued_at")
    return {"profile": "mandate", "artifact": {"digest": d["digest"], "type": "payment-mandate"}, "mandate": body,
            "created_at": _created(k, created_at)}


def build_settlement(*, protocol: str, settles: str, settled_at, receipt: Any = None, receipt_digest: Optional[str] = None,
                     digest_method: Optional[str] = None, status: Optional[str] = None, created_at=None) -> Dict[str, Any]:
    """A settlement record. Pass `receipt` (hashed here, never sent) or
    `receipt_digest`, and `settles`: the digest of the mandate RECORD (what
    publishing the mandate returned), not of the mandate itself."""
    k = "build_settlement"
    d = _digest_of(k, receipt, receipt_digest, "receipt", digest_method)
    body: Dict[str, Any] = {"receipt_digest": d["digest"], "protocol": _one_of(k, "protocol", protocol, PAYMENT_PROTOCOLS),
                            "settles": _digest(k, "settles", settles), "settled_at": _iso(k, "settled_at", settled_at)}
    if d["method"]:
        body["digest_method"] = d["method"]
    if status is not None:
        body["status"] = _handle(k, "status", status)
    return {"profile": "settlement", "artifact": {"digest": d["digest"], "type": "payment-receipt"}, "settlement": body,
            "created_at": _created(k, created_at)}


def verify_inclusion_proof(digest_hex: str, index: int, size: int, path: List[str], root_hex: str) -> bool:
    """RFC 9162 2.1.3.2 with leaf = SHA-256(0x00 || the record digest's bytes)."""
    if not (isinstance(digest_hex, str) and _HEX64.match(digest_hex) and isinstance(root_hex, str) and _HEX64.match(root_hex)):
        return False
    if isinstance(index, bool) or isinstance(size, bool) or not isinstance(index, int) or not isinstance(size, int):
        return False
    if index < 0 or index >= size or not isinstance(path, list):
        return False
    fn, sn = index, size - 1
    r = hashlib.sha256(b"\x00" + bytes.fromhex(digest_hex)).digest()
    for p in path:
        if sn == 0 or not isinstance(p, str) or not _HEX64.match(p):
            return False
        pb = bytes.fromhex(p)
        if fn % 2 == 1 or fn == sn:
            r = hashlib.sha256(b"\x01" + pb + r).digest()
            if fn % 2 == 0:
                while fn % 2 == 0 and fn != 0:
                    fn //= 2
                    sn //= 2
        else:
            r = hashlib.sha256(b"\x01" + r + pb).digest()
        fn //= 2
        sn //= 2
    return sn == 0 and r.hex() == root_hex


def _note_carries(note: Any, size: Any, root_hex: Any) -> Optional[bool]:
    if not isinstance(note, str):
        return None
    if not isinstance(root_hex, str) or not _HEX64.match(root_hex):
        return False
    lines = note.split("\n")
    return len(lines) > 2 and lines[1] == str(size) and lines[2] == base64.b64encode(bytes.fromhex(root_hex)).decode("ascii")


def verify_mandate_order(mandate_proof: Dict[str, Any], settlement_proof: Dict[str, Any],
                         mandate_early_proof: Optional[Dict[str, Any]] = None,
                         settlement_record: Optional[bytes] = None) -> Dict[str, Any]:
    """Offline: was the mandate record in the log before the settlement that
    names it? Pass the answers of GET /v1/proofs/inclusion/{digest} for both,
    fetched at the same ?tree_size=. Same checks as the JS
    verifyMandateOrder. Returns {"ok", "checks": [{"check", "ok"}]}. The
    log's signature on each checkpoint is not checked here (verify.mjs
    --order --policy does that)."""
    checks: List[Dict[str, Any]] = []
    m, s = mandate_proof, settlement_proof

    def add(check: str, ok: Optional[bool]) -> None:
        checks.append({"check": check, "ok": ok})

    for name, p in (("mandate", m), ("settlement", s)):
        add(f"{name} inclusion: leaf {p.get('leaf_index')} of {p.get('tree_size')}",
            verify_inclusion_proof(p.get("digest", ""), p.get("leaf_index"), p.get("tree_size"), p.get("audit_path"), p.get("root_hash", "")))
        carries = _note_carries(p.get("checkpoint"), p.get("tree_size"), p.get("root_hash"))
        if carries is not None:
            add(f"{name} checkpoint note carries tree size {p.get('tree_size')} and its root", carries)
    add("both proofs use the same signed head (fetch both with the same ?tree_size=)",
        m.get("tree_size") == s.get("tree_size") and m.get("root_hash") == s.get("root_hash"))
    mi, si = m.get("leaf_index"), s.get("leaf_index")
    add(f"mandate leaf {mi} comes before settlement leaf {si}", isinstance(mi, int) and isinstance(si, int) and mi < si)
    if mandate_early_proof is not None:
        e = mandate_early_proof
        ok = (e.get("digest") == m.get("digest") and e.get("leaf_index") == mi
              and verify_inclusion_proof(e.get("digest", ""), e.get("leaf_index"), e.get("tree_size"), e.get("audit_path"), e.get("root_hash", ""))
              and _note_carries(e.get("checkpoint"), e.get("tree_size"), e.get("root_hash")) is not False)
        add(f"a checkpoint of {e.get('tree_size')} leaves held the mandate", bool(ok))
        before = isinstance(e.get("tree_size"), int) and isinstance(si, int) and e["tree_size"] <= si
        if before:
            add(f"that checkpoint ({e.get('tree_size')} leaves) was signed before the settlement (leaf {si}) was appended", True)
        else:
            add(f"that checkpoint ({e.get('tree_size')} leaves) also holds the settlement; log order alone shows the mandate came first", None)
    if settlement_record is not None:
        raw = settlement_record.encode("utf-8") if isinstance(settlement_record, str) else bytes(settlement_record)
        add("sha256(settlement record) == settlement digest", sha256_hex(raw) == s.get("digest"))
        try:
            body = _json.loads(raw.decode("utf-8"))
            names = body.get("profile") == "settlement" and (body.get("settlement") or {}).get("settles") == m.get("digest")
        except (ValueError, AttributeError):
            names = False
        add("the settlement record settles this mandate record", bool(names))
    return {"ok": all(c["ok"] is not False for c in checks), "checks": checks}


class AisotClient:
    """The publisher client. `transport` is injectable for tests: a callable
    (url, method, headers, body_bytes) -> (status, body_text)."""

    def __init__(self, origin: str = "https://aisourceoftruth.com", token: Optional[str] = None,
                 key_id: Optional[str] = None, private_jwk: Optional[Dict[str, str]] = None,
                 transport=None, timeout: Optional[float] = None):
        self.origin = origin.rstrip("/")
        self.token = token
        self.key_id = key_id
        self.private_jwk = private_jwk
        # The key from a pending rotation: {"key_id", "private_jwk", "active_from"} or None.
        self.pending_key: Optional[Dict[str, Any]] = None
        # Seconds before a request gives up (urllib transport only; None waits).
        self.timeout = timeout
        self._transport = transport or self._urllib_transport

    def _urllib_transport(self, url: str, method: str, headers: Dict[str, str], body: Optional[bytes]):
        req = urllib.request.Request(url, data=body, method=method, headers=headers)
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as res:
                return res.status, res.read().decode("utf-8"), dict(res.headers.items())
        except urllib.error.HTTPError as e:
            return e.code, e.read().decode("utf-8"), dict(e.headers.items()) if e.headers else {}

    def _json(self, path: str, method: str = "GET", headers: Optional[Dict[str, str]] = None,
              body: Optional[bytes] = None) -> Dict[str, Any]:
        # A transport returns (status, text) or (status, text, headers).
        out = self._transport(f"{self.origin}{path}", method, headers or {}, body)
        status, text = out[0], out[1]
        res_headers = {str(k).lower(): v for k, v in (out[2] if len(out) > 2 and out[2] else {}).items()}
        try:
            parsed = _json.loads(text)
        except ValueError:
            parsed = {"raw": text}
        if status >= 400:
            raise AisotError(status, parsed, res_headers)
        return parsed

    # -- registration + auth ------------------------------------------------

    def register_publisher(self, id: str, name: str, public_jwk: Dict[str, str],
                           private_jwk: Optional[Dict[str, str]] = None, klass: Optional[str] = None,
                           domain: Optional[str] = None, idempotency_key: Optional[str] = None) -> Dict[str, Any]:
        """Register identity + public key. Proof-of-possession: the body is
        signed with the private half of the key being registered."""
        signing = private_jwk or self.private_jwk
        if not signing:
            raise ValueError("register_publisher needs private_jwk (proof-of-possession of the key being registered)")
        payload: Dict[str, Any] = {"id": id, "name": name, "public_jwk": public_jwk}
        if klass:
            payload["class"] = klass
        if domain:
            payload["domain"] = domain
        body = _json.dumps(payload, separators=(",", ":")).encode("utf-8")
        return self._json("/v1/publishers", "POST", {
            "content-type": "application/json",
            "x-aisot-signature": sign(signing, body),
            "idempotency-key": idempotency_key or f"py-reg-{sha256_hex(body)}",
        }, body)

    def authenticate(self, client_id: str, client_secret: str, scope: Optional[str] = None) -> Dict[str, Any]:
        payload: Dict[str, Any] = {"grant_type": "client_credentials", "client_id": client_id, "client_secret": client_secret}
        if scope:
            payload["scope"] = scope
        out = self._json("/oauth/token", "POST", {"content-type": "application/json"},
                         _json.dumps(payload).encode("utf-8"))
        self.token = out["access_token"]
        return out

    # -- keys ---------------------------------------------------------------

    def rotate_key(self, public_jwk: Dict[str, str], private_jwk: Dict[str, str],
                   current_key_id: Optional[str] = None, current_private_jwk: Optional[Dict[str, str]] = None,
                   idempotency_key: Optional[str] = None) -> Dict[str, Any]:
        """Add a signing key (POST /v1/keys). The body is signed by the NEW key
        and by a key active for the publisher now (current_key_id +
        current_private_jwk, defaulting to the client key). The registry holds
        the new key as "pending" until active_from (the rotation waiting
        period); the client keeps signing with the current key and holds the
        new one in pending_key until use_pending_key(). A key that is active at
        once (a delay of zero) is used now."""
        if not self.token:
            raise ValueError("no token: call authenticate() first")
        cur_id = current_key_id or self.key_id
        cur_jwk = current_private_jwk or self.private_jwk
        if not cur_id or not cur_jwk:
            raise ValueError("rotate_key needs a current active key (current_key_id + current_private_jwk, or key_id + private_jwk)")
        # issued_at binds the signed body to now: the registry refuses a stale,
        # future or already used one, so a captured rotation cannot be replayed.
        issued_at = datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")
        body = _json.dumps({"public_jwk": public_jwk, "issued_at": issued_at}, separators=(",", ":")).encode("utf-8")
        out = self._json("/v1/keys", "POST", {
            "authorization": f"Bearer {self.token}",
            "content-type": "application/json",
            "x-aisot-signature": sign(private_jwk, body),
            "x-aisot-current-key-id": cur_id,
            "x-aisot-current-signature": sign(cur_jwk, body),
            "idempotency-key": idempotency_key or f"py-rot-{sha256_hex(body)}",
        }, body)
        if out.get("status") == "pending":
            self.pending_key = {"key_id": out["key_id"], "private_jwk": private_jwk, "active_from": out["active_from"]}
        else:
            self.key_id = out["key_id"]
            self.private_jwk = private_jwk
            self.pending_key = None
        return out

    def use_pending_key(self, now: Optional[datetime] = None) -> bool:
        """Switch to pending_key once its active_from has passed (local clock;
        the registry decides). True when it switched."""
        p = self.pending_key
        if not p:
            return False
        at = datetime.fromisoformat(p["active_from"].replace("Z", "+00:00"))
        if at > (now or datetime.now(timezone.utc)):
            return False
        self.key_id = p["key_id"]
        self.private_jwk = p["private_jwk"]
        self.pending_key = None
        return True

    def revoke_key(self, key_id: str, current_key_id: Optional[str] = None,
                   current_private_jwk: Optional[Dict[str, str]] = None,
                   idempotency_key: Optional[str] = None) -> Dict[str, Any]:
        """Revoke a key, active or pending (POST /v1/keys/{version}/revoke). The
        body {"key_id": ...} is signed by ANOTHER key active now
        (current_key_id + current_private_jwk, defaulting to the client key):
        a token alone revokes nothing and a key cannot revoke itself. Revoking
        a pending key cancels its rotation. Forward-only: past records still
        verify. With no other active key, recover by DNS instead."""
        if not self.token:
            raise ValueError("no token: call authenticate() first")
        cur_id = current_key_id or self.key_id
        cur_jwk = current_private_jwk or self.private_jwk
        if not cur_id or not cur_jwk:
            raise ValueError("revoke_key needs another active key (current_key_id + current_private_jwk, or key_id + private_jwk)")
        if cur_id == key_id:
            raise ValueError("revoke_key: a key cannot authorize its own revocation; sign with another active key, or recover by DNS")
        version = key_id.split("#")[-1]
        body = _json.dumps({"key_id": key_id}, separators=(",", ":")).encode("utf-8")
        out = self._json(f"/v1/keys/{version}/revoke", "POST", {
            "authorization": f"Bearer {self.token}",
            "content-type": "application/json",
            "x-aisot-current-key-id": cur_id,
            "x-aisot-current-signature": sign(cur_jwk, body),
            "idempotency-key": idempotency_key or f"py-revoke-{sha256_hex(body)}",
        }, body)
        if self.pending_key and self.pending_key.get("key_id") == key_id:
            self.pending_key = None
        return out

    def keys(self, publisher_id: Optional[str] = None) -> Dict[str, Any]:
        """The public key directory (GET /v1/keys/{publisher}): each key with
        status active, pending or revoked, and active_from."""
        pid = publisher_id or (self.key_id.split("#")[0] if self.key_id else None)
        if not pid:
            raise ValueError("keys needs a publisher id")
        return self._json(f"/v1/keys/{pid}", "GET", {"accept": "application/json"})

    # -- agent records (add-aisot-agent-registry) -----------------------------

    def agent_status(self, publisher: str, version_id: Optional[str] = None, digest: Optional[str] = None,
                     thumbprint: Optional[str] = None, check: bool = True) -> Dict[str, Any]:
        """An agent version's public status (GET /v1/agent-status, no token).
        With check, each record behind the answer is fetched and its sha256
        and publisher signature checked; the result gains `checks` and
        `signatures_ok`. same_operator true means the publisher and the
        registry have the same operator: not independent proof."""
        return self._status_call("/v1/agent-status", {"publisher": publisher, "version_id": version_id, "digest": digest, "thumbprint": thumbprint}, check)

    def authority_status(self, publisher: str, jti_sha256: Optional[str] = None, mandate_id: Optional[str] = None,
                         check: bool = True) -> Dict[str, Any]:
        """A grant's (by the sha256 of its id) or mandate's public status
        (GET /v1/authority-status, no token), checked like agent_status."""
        return self._status_call("/v1/authority-status", {"publisher": publisher, "jti_sha256": jti_sha256, "mandate_id": mandate_id}, check)

    # -- world model reads (add-world-model-agent-tools) ---------------------

    def _model_get(self, path: str, params: Dict[str, Any]) -> Dict[str, Any]:
        qs = urllib.parse.urlencode({k: str(v) for k, v in params.items() if v is not None and v != ""})
        return self._json(f"{path}?{qs}" if qs else path, "GET", {"accept": "application/json"})

    def get_state(self, entity: str, as_of: Optional[Union[int, str]] = None) -> Dict[str, Any]:
        """The world model state receipt of one entity ("<type>:<key>") as of a
        signed checkpoint (GET /v1/model/state/{type}/{key}, no token). as_of
        is a checkpoint tree size N or an exact "N@T" pin; the default is
        the latest."""
        type_, sep, key = (entity or "").partition(":")
        if not type_ or not sep:
            raise ValueError('get_state needs an entity "<type>:<key>"')
        q = urllib.parse.quote
        return self._model_get(f"/v1/model/state/{q(type_, safe='')}/{q(key, safe='')}", {"as_of": as_of})

    def assess(self, digest: Optional[str] = None, asset: Optional[str] = None,
               as_of: Optional[Union[int, str]] = None) -> Dict[str, Any]:
        """Before acting on a record: rely, check or do_not_rely, with reasons,
        terms owed and proof (GET /v1/model/assess, no token). Give digest, or
        asset for the asset's latest record. The result's "explain" lists each
        rule's result and the records and events it read, plus the
        checkpoint's witness cosignatures; it sits beside the hashed fields,
        so leave it out when you check receipt_sha256."""
        if digest and not asset:
            return self._model_get(f"/v1/model/assess/{urllib.parse.quote(digest, safe='')}", {"as_of": as_of})
        return self._model_get("/v1/model/assess", {"digest": digest, "asset": asset, "as_of": as_of})

    def get_impact(self, key: Optional[str] = None, since: Optional[str] = None,
                   agent_version: Optional[str] = None, erratum: Optional[str] = None,
                   as_of: Optional[Union[int, str]] = None) -> Dict[str, Any]:
        """What depends on a key (since a time), an agent version or an erratum
        (GET /v1/model/impact, no token). Give exactly one of key,
        agent_version ("<publisher>/<version_id>"), erratum."""
        return self._model_get("/v1/model/impact", {"key": key, "since": since, "agent_version": agent_version, "erratum": erratum, "as_of": as_of})

    def model_changes(self, cursor: Optional[str] = None, entity: Optional[str] = None,
                      type: Optional[str] = None) -> Dict[str, Any]:
        """One page of the world model state change feed (GET /v1/model/changes,
        no token). Pass the page's next_cursor as cursor to read on."""
        return self._model_get("/v1/model/changes", {"cursor": cursor, "entity": entity, "type": type})

    def model_diff(self, entity: str, from_: Union[int, str],
                   to: Optional[Union[int, str]] = None) -> Dict[str, Any]:
        """One entity's diff between two as_of points (GET /v1/model/diff, no
        token): its state at each, the links added and closed, the events
        between and the consistency proof between the two tree sizes. from_
        and to are a tree size N or an exact "N@T" pin; to defaults to the
        latest."""
        if ":" not in (entity or ""):
            raise ValueError('model_diff needs an entity "<type>:<key>"')
        if from_ is None or from_ == "":
            raise ValueError("model_diff needs from_ (a tree size N or N@T)")
        return self._model_get("/v1/model/diff", {"entity": entity, "from": from_, "to": to})

    def _status_call(self, path: str, params: Dict[str, Optional[str]], check: bool) -> Dict[str, Any]:
        qs = urllib.parse.urlencode({k: v for k, v in params.items() if v})
        body = self._json(f"{path}?{qs}", "GET", {"accept": "application/json"})
        if not check:
            return body
        keys = self.keys(params["publisher"]).get("keys", [])
        checks = []
        for d in body.get("records", []):
            try:
                meta = self._json(f"/r/{d}", "GET", {"accept": "application/json"}).get("registry", {})
                out = self._transport(f"{self.origin}/r/{d}?format=record", "GET", {}, None)
                raw = out[1].encode("utf-8") if isinstance(out[1], str) else out[1]
                key = next((k for k in keys if k.get("key_id") == meta.get("key_id")), None)
                ok = sha256_hex(raw) == d and meta.get("publisher") == params["publisher"] and key is not None
                if ok:
                    ok = verify_signature(key["public_jwk"], raw, str(meta.get("signature", "")))
            except Exception:
                ok = False
            checks.append({"digest": d, "ok": bool(ok)})
        return {**body, "checks": checks, "signatures_ok": all(c["ok"] for c in checks)}

    # -- records ------------------------------------------------------------

    def provenance_record(self, artifact_digest: str, creator: str, model: str,
                          artifact_type: str = "text/markdown", version: str = "1",
                          inputs: Optional[List[str]] = None, lineage: Optional[List[str]] = None) -> Dict[str, Any]:
        record: Dict[str, Any] = {
            "profile": "provenance",
            "artifact": {"digest": artifact_digest, "type": artifact_type, "version": version},
            "creator": creator,
            "model": model,
            "created_at": _now_iso(),
        }
        if inputs:
            record["inputs"] = inputs
        if lineage:
            record["lineage"] = lineage
        return record

    def publish(self, record: Dict[str, Any], idempotency_key: Optional[str] = None) -> Dict[str, Any]:
        """Build, sign, and POST a record. Digest, signature, and body are all
        over the SAME bytes (content-addressed)."""
        if not self.token:
            raise ValueError("no token: call authenticate() first")
        if not self.private_jwk or not self.key_id:
            raise ValueError("no signing key: set private_jwk + key_id")
        body = _json.dumps(record, separators=(",", ":")).encode("utf-8")
        digest = sha256_hex(body)
        return self._json("/v1/records", "POST", {
            "authorization": f"Bearer {self.token}",
            "content-type": "application/vnd.aisot.record+json",
            "idempotency-key": idempotency_key or f"py-{digest}",
            "x-aisot-key-id": self.key_id,
            "x-aisot-signature": sign(self.private_jwk, body),
            "x-aisot-digest": digest,
        }, body)


    def publish_incident(self, idempotency_key: Optional[str] = None, **fields) -> Dict[str, Any]:
        """Build (see build_incident) and publish an incident record."""
        return self.publish(build_incident(**fields), idempotency_key=idempotency_key)

    def publish_evidence(self, idempotency_key: Optional[str] = None, **fields) -> Dict[str, Any]:
        """Build (see build_evidence) and publish an evidence record."""
        return self.publish(build_evidence(**fields), idempotency_key=idempotency_key)

    def publish_checkpoint(self, idempotency_key: Optional[str] = None, **fields) -> Dict[str, Any]:
        """Build (see build_checkpoint) and publish a checkpoint record."""
        return self.publish(build_checkpoint(**fields), idempotency_key=idempotency_key)

    def publish_mandate(self, idempotency_key: Optional[str] = None, **fields) -> Dict[str, Any]:
        """Build (see build_mandate) and publish a mandate record. Keep the
        returned digest: a settlement names it in `settles`."""
        return self.publish(build_mandate(**fields), idempotency_key=idempotency_key)

    def publish_settlement(self, idempotency_key: Optional[str] = None, **fields) -> Dict[str, Any]:
        """Build (see build_settlement) and publish a settlement record."""
        return self.publish(build_settlement(**fields), idempotency_key=idempotency_key)

    # -- verification -------------------------------------------------------

    def verify(self, digest: str) -> Dict[str, Any]:
        """Resolve a record and locally re-verify its signature against the
        public key directory (verify-before-transact, no trust in transport)."""
        record = self._json(f"/r/{digest}", "GET", {"accept": "application/json"})
        raw_status, raw_text = self._transport(f"{self.origin}/r/{digest}?format=json&raw=1", "GET",
                                               {"accept": "application/vnd.aisot.record+json"}, None)
        registry = record.get("registry", {}) if isinstance(record, dict) else {}
        key_id = registry.get("key_id")
        sig = registry.get("signature")
        verified = False
        if raw_status == 200 and key_id and sig:
            keys = self._json(f"/v1/keys/{key_id.split('#')[0]}", "GET", {"accept": "application/json"})
            jwk = next((_json.loads(k["public_jwk"]) if isinstance(k.get("public_jwk"), str) else k.get("public_jwk")
                        for k in keys.get("keys", []) if k.get("key_id") == key_id), None)
            if jwk:
                verified = verify_signature(jwk, raw_text.encode("utf-8"), sig)
        return {"record": record, "signature_verifies": verified}

    def verify_batch(self, digests: List[str]) -> Dict[str, Any]:
        return self._json("/v1/verify-batch", "POST", {"content-type": "application/json"},
                          _json.dumps({"digests": digests}).encode("utf-8"))

    # -- payback + publisher appends -----------------------------------------

    def _signed_append(self, path: str, payload: Dict[str, Any]) -> Dict[str, Any]:
        if not self.token:
            raise ValueError("no token: call authenticate() first")
        if not self.private_jwk or not self.key_id:
            raise ValueError("no signing key: set private_jwk + key_id")
        body = _json.dumps(payload, separators=(",", ":")).encode("utf-8")
        return self._json(path, "POST", {
            "authorization": f"Bearer {self.token}",
            "content-type": "application/json",
            "idempotency-key": f"py-{sha256_hex(body)}",
            "x-aisot-key-id": self.key_id,
            "x-aisot-signature": sign(self.private_jwk, body),
        }, body)

    def publish_identity(self, idempotency_key: Optional[str] = None, **fields) -> Dict[str, Any]:
        """Build (see build_identity) and publish an identity binding record."""
        return self.publish(build_identity(**fields), idempotency_key=idempotency_key)

    def verify_binding(self, digest: str, idempotency_key: Optional[str] = None) -> Dict[str, Any]:
        """Run the check for an identity binding (POST
        /v1/identity-bindings/verify, signed by the client key). On success the
        registry appends identity.verified and answers verified_at. Each call
        runs the check again unless you pass the same idempotency_key."""
        if not self.token:
            raise ValueError("no token: call authenticate() first")
        if not self.private_jwk or not self.key_id:
            raise ValueError("no signing key: set private_jwk + key_id")
        body = _json.dumps({"digest": digest}, separators=(",", ":")).encode("utf-8")
        return self._json("/v1/identity-bindings/verify", "POST", {
            "authorization": f"Bearer {self.token}",
            "content-type": "application/json",
            "idempotency-key": idempotency_key or f"py-idv-{digest}-{secrets.token_hex(8)}",
            "x-aisot-key-id": self.key_id,
            "x-aisot-signature": sign(self.private_jwk, body),
        }, body)

    def publish_source_claim(self, source_id: str, method: str, proof: str) -> Dict[str, Any]:
        return self._signed_append("/v1/source-claims", {"source_id": source_id, "method": method, "proof": proof})

    def verify_source_claim(self, source_id: str) -> Dict[str, Any]:
        return self._signed_append("/v1/source-claims/verify", {"source_id": source_id})

    def publish_terms(self, source_id: str, license_id: str) -> Dict[str, Any]:
        return self._signed_append("/v1/terms", {"source_id": source_id, "license_id": license_id})

    def publish_erratum(self, record_digest: str, correction: str, claim_id: Optional[str] = None) -> Dict[str, Any]:
        payload: Dict[str, Any] = {"record_digest": record_digest, "correction": correction}
        if claim_id:
            payload["claim_id"] = claim_id
        return self._signed_append("/v1/errata", payload)

    def set_domain(self, domain: str, publisher_id: Optional[str] = None,
                   issued_at: Optional[str] = None) -> Dict[str, Any]:
        """Set or change the publisher domain (POST /v1/publishers/domain). The
        body is signed by the client key, which must be active for the
        publisher. A change resets domain_verified to false; publish
        _aisot.<domain> TXT "aisot-verify=<publisher_id>", then verify_domain()."""
        if not self.key_id:
            raise ValueError("no signing key: set private_jwk + key_id")
        return self._signed_append("/v1/publishers/domain", {
            "action": "publisher.set_domain",
            "publisher_id": publisher_id or self.key_id.split("#")[0],
            "domain": domain,
            "issued_at": issued_at or datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z"),
        })

    def verify_domain(self) -> Dict[str, Any]:
        if not self.token:
            raise ValueError("no token: call authenticate() first")
        return self._json("/v1/publishers/verify-domain", "POST", {
            "authorization": f"Bearer {self.token}",
            "content-type": "application/json",
            "idempotency-key": f"py-vd-{sha256_hex(self.token)}",
        }, b"{}")


# -- chain anchoring ----------------------------------------------------------
#
# Agent audit libraries (halo-record, agentproofs and other hash-chain loggers)
# keep their chain on the operator's own disk, so the operator can rewrite it.
# anchor_chain posts the chain head to the registry on a timer as a checkpoint
# record: ingest refuses a smaller size (a rollback) or the same size with
# another head (a fork) from the same publisher. Checkpoint records are free and
# never count against quota. Only the log id, the size and the head hash leave
# the machine. Same behavior as anchorChain in @aisourceoftruth/sdk.

# Client-side pacing (the registry's own limits live in its src/constants.ts).
ANCHOR_DEFAULTS = {
    "interval_s": 300.0,
    "timeout_s": 30.0,
    "max_attempts": 5,
    "backoff_base_s": 1.0,
    "backoff_max_s": 300.0,
}


def anchor_idempotency_key(log_id: str, tree_size: int, head_hash: str) -> str:
    """The Idempotency-Key anchor_chain sends for one head: derived from the log
    id and tree size, plus the head hash, so a different head at the same size
    reaches ingest and is refused there as a fork. Same value as the JS SDK."""
    return "aisot-anchor-" + sha256_hex(f"{log_id}\n{tree_size}\n{head_hash}")


def _anchor_refusal(err: Exception) -> Optional[str]:
    if not isinstance(err, AisotError) or err.code != "invalid_record":
        return None
    msg = str(err.body.get("message") or "")
    if "never shrinks" in msg:
        return "rollback"
    if "fork" in msg:
        return "fork"
    return None


def _anchor_retryable(err: Exception) -> bool:
    if isinstance(err, AisotError):
        return err.status == 429 or err.status >= 500
    return isinstance(err, OSError)  # timeouts and connection errors (URLError is an OSError)


class ChainAnchor:
    """Anchors an outside hash chain's head. tick() runs one round; run() loops
    until stop() or an alarm; start() runs that loop on a daemon thread. state
    is "running", "stopped" or "alarmed"; last is the last anchored head."""

    def __init__(self, *, get_head, client: AisotClient, log_id: Optional[str] = None,
                 algorithm: str = "sha256-chain", interval_s: Optional[float] = None,
                 client_id: Optional[str] = None, client_secret: Optional[str] = None,
                 max_attempts: Optional[int] = None, backoff_base_s: Optional[float] = None,
                 backoff_max_s: Optional[float] = None, previous: Optional[Dict[str, Any]] = None,
                 on_alarm=None, on_anchor=None, on_error=None, sleep=None, now=None):
        if not callable(get_head):
            raise ValueError("anchor_chain: get_head() is required")
        if not client.key_id or not client.private_jwk:
            raise ValueError("anchor_chain: the client needs a signing key (key_id + private_jwk)")
        if not client.token and not (client_id and client_secret):
            raise ValueError("anchor_chain: the client needs a token, or pass client_id + client_secret")
        if algorithm not in CHECKPOINT_ALGORITHMS:
            raise ValueError(f"anchor_chain: algorithm must be one of {', '.join(CHECKPOINT_ALGORITHMS)}")
        import threading
        import time
        self.get_head = get_head
        self.client = client
        self.log_id = log_id
        self.algorithm = algorithm
        self.interval_s = ANCHOR_DEFAULTS["interval_s"] if interval_s is None else interval_s
        self.client_id = client_id
        self.client_secret = client_secret
        self.max_attempts = max_attempts or ANCHOR_DEFAULTS["max_attempts"]
        self.backoff_base_s = ANCHOR_DEFAULTS["backoff_base_s"] if backoff_base_s is None else backoff_base_s
        self.backoff_max_s = ANCHOR_DEFAULTS["backoff_max_s"] if backoff_max_s is None else backoff_max_s
        self.last = {"size": previous["size"], "head_hash": previous["head_hash"]} if previous else None
        self.on_alarm = on_alarm or (lambda a: print(f"[aisot] anchor alarm: {a['kind']} on {a['log_id']}: {a['message']}"))
        self.on_anchor = on_anchor or (lambda r: None)
        self.on_error = on_error or (lambda e: None)
        self._sleep = sleep or time.sleep
        self._now = now or time.time
        self._stop = threading.Event()
        self._lock = threading.Lock()
        self._pending: Optional[Dict[str, Any]] = None
        self._not_before = 0.0
        self.state = "running"

    def stop(self) -> None:
        self._stop.set()
        if self.state == "running":
            self.state = "stopped"

    def _alarm(self, kind: str, source: str, log_id: str, size: int, head_hash: str, message: str) -> Dict[str, Any]:
        self.state = "alarmed"
        self._stop.set()
        a = {"kind": kind, "source": source, "log_id": log_id, "size": size, "head_hash": head_hash,
             "last": self.last, "message": message}
        self.on_alarm(a)
        return {"status": "alarm", **a}

    def _post(self, p: Dict[str, Any]):
        attempt = 0
        while True:
            attempt += 1
            try:
                if not self.client.token:
                    self.client.authenticate(self.client_id, self.client_secret)
                return True, self.client.publish(p["record"], idempotency_key=p["key"]), False
            except Exception as err:  # noqa: BLE001 - classified below
                if isinstance(err, AisotError) and err.status == 401 and self.client_id and self.client_secret \
                        and attempt < self.max_attempts:
                    self.client.token = None  # expired token: mint a new one and resend
                    continue
                if not _anchor_retryable(err) or attempt >= self.max_attempts:
                    return False, err, False
                ra = err.retry_after if isinstance(err, AisotError) else None
                wait = ra if ra is not None else min(self.backoff_base_s * 2 ** (attempt - 1), self.backoff_max_s)
                if wait > self.backoff_max_s:
                    self._not_before = self._now() + wait
                    return False, err, True
                self._sleep(wait)

    def tick(self) -> Dict[str, Any]:
        with self._lock:
            return self._tick()

    def _tick(self) -> Dict[str, Any]:
        if self.state != "running":
            return {"status": self.state}
        if self._now() < self._not_before:
            return {"status": "deferred"}
        try:
            head = self.get_head()
        except Exception as err:  # noqa: BLE001 - the caller's reader failed
            self.on_error(err)
            return {"status": "error", "error": err}
        if head is None:
            return {"status": "empty"}
        log_id = head.get("log_id") or self.log_id
        size, head_hash = head.get("size"), head.get("head_hash")
        if isinstance(size, bool) or not isinstance(size, int) or size < 0 \
                or not isinstance(head_hash, str) or not _HEX64.match(head_hash):
            err = ValueError("anchor_chain: get_head() must return {'size': whole number, 'head_hash': lowercase sha256 hex}")
            self.on_error(err)
            return {"status": "error", "error": err}
        last = self.last
        if last and last["size"] == size and last["head_hash"] == head_hash:
            return {"status": "unchanged", "size": size}
        # The local chain went back from a head this helper anchored: alarm
        # without posting (ingest would refuse it the same way).
        if last and size < last["size"]:
            return self._alarm("rollback", "local", log_id, size, head_hash, f"size {size} is smaller than the anchored {last['size']}")
        if last and size == last["size"]:
            return self._alarm("fork", "local", log_id, size, head_hash, f"size {size} was anchored with another head")
        p = self._pending
        if not p or p["log_id"] != log_id or p["size"] != size or p["head_hash"] != head_hash:
            p = {"log_id": log_id, "size": size, "head_hash": head_hash,
                 "record": build_checkpoint(log_id=log_id, tree_size=size, root_hash=head_hash, algorithm=self.algorithm),
                 "key": anchor_idempotency_key(log_id, size, head_hash)}
            self._pending = p
        ok, out, deferred = self._post(p)
        if ok or (isinstance(out, AisotError) and out.code == "idempotency_conflict"):
            # A key conflict means an earlier run posted this exact (log, size,
            # head) with another created_at: the head is anchored already.
            self._pending = None
            self.last = {"size": size, "head_hash": head_hash}
            result = ({"status": "anchored", "log_id": log_id, "size": size, "head_hash": head_hash,
                       "digest": out["digest"], "duplicate": bool(out.get("duplicate"))} if ok else
                      {"status": "already-anchored", "log_id": log_id, "size": size, "head_hash": head_hash})
            self.on_anchor(result)
            return result
        refusal = _anchor_refusal(out)
        if refusal:
            self._pending = None
            return self._alarm(refusal, "registry", log_id, size, head_hash, str(out.body.get("message")))
        self.on_error(out)
        return {"status": "deferred" if deferred or _anchor_retryable(out) else "error", "error": out}

    def run(self) -> None:
        """Tick now and then every interval_s until stop() or an alarm."""
        while self.state == "running":
            try:
                self.tick()
            except Exception as err:  # noqa: BLE001 - keep the loop alive
                self.on_error(err)
            if self.state != "running" or self._stop.wait(self.interval_s):
                break

    def start(self):
        """Run the loop on a daemon thread; returns the thread."""
        import threading
        t = threading.Thread(target=self.run, name="aisot-anchor", daemon=True)
        t.start()
        return t


def anchor_chain(*, get_head, client: AisotClient, log_id: Optional[str] = None, start: bool = False,
                 **options) -> ChainAnchor:
    """Anchor an outside hash chain's head on a timer as a checkpoint record.
    get_head() returns {"size": int, "head_hash": hex} (optionally "log_id"),
    or None while the chain is empty. Each tick posts nothing when the head has
    not moved; otherwise it builds the record with build_checkpoint, signs it
    and POSTs it with anchor_idempotency_key(). A timeout, 429 or 5xx is retried
    with the same bytes and key (Retry-After honored, else a doubling backoff).
    A rollback or fork refusal calls on_alarm once and stops for good. With
    start=True the loop runs on a daemon thread; otherwise call tick() or run()."""
    anchor = ChainAnchor(get_head=get_head, client=client, log_id=log_id, **options)
    if start:
        anchor.start()
    return anchor
