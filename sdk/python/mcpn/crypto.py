"""Ed25519 token helpers shared by server and client.

Token format (JWT-like): base64url(payload) "." base64url(signature)

- payload is compact JSON; signature is Ed25519 over the payload segment bytes.
- sign_token: used by the client (credential) AND the server (capability token).
- verify_token: checks signature, required exp, and nbf; returns payload or None.
- peek_payload: reads the payload WITHOUT verification (used only to choose which
  public key to verify against - never for an authorization decision).
"""
import base64
import binascii
import json
import os
from datetime import datetime, timezone

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.backends import default_backend

from .protocol import canonical_json


def b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def b64url_decode(s: str) -> bytes:
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def load_private_key(value_or_path):
    """Accept an inline PEM string or a path to a PEM file."""
    if not value_or_path:
        raise ValueError("no key provided")
    data = value_or_path
    if "-----BEGIN" not in data and os.path.exists(value_or_path):
        with open(value_or_path, "r", encoding="ascii") as f:
            data = f.read()
    return serialization.load_pem_private_key(data.encode("ascii"), password=None, backend=default_backend())


def load_public_key(value_or_path):
    if not value_or_path:
        raise ValueError("no key provided")
    data = value_or_path
    if "-----BEGIN" not in data and os.path.exists(value_or_path):
        with open(value_or_path, "r", encoding="ascii") as f:
            data = f.read()
    return serialization.load_pem_public_key(data.encode("ascii"), backend=default_backend())


def public_pem(key) -> str:
    return key.public_bytes(
        serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    ).decode("ascii")


def sign_token(payload: dict, private_key) -> str:
    clean = {k: v for k, v in payload.items() if v is not None}
    seg = b64url(canonical_json(clean))
    sig = private_key.sign(seg.encode("ascii"))
    return seg + "." + b64url(sig)


def verify_token(token: str, public_key):
    """Return the payload dict if signature, exp, and nbf are all valid."""
    try:
        seg, sig_b64 = token.split(".", 1)
    except (ValueError, AttributeError):
        return None
    try:
        signature = b64url_decode(sig_b64)
    except (binascii.Error, ValueError):
        return None
    try:
        public_key.verify(signature, seg.encode("ascii"))
    except InvalidSignature:
        return None
    try:
        payload = json.loads(b64url_decode(seg).decode("utf-8"))
    except (json.JSONDecodeError, UnicodeDecodeError, binascii.Error, ValueError):
        return None
    if not isinstance(payload, dict):
        return None
    now = datetime.now(timezone.utc).timestamp()
    exp = payload.get("exp")
    if not isinstance(exp, (int, float)) or isinstance(exp, bool) or exp < now:
        return None
    nbf = payload.get("nbf")
    if nbf is not None and (not isinstance(nbf, (int, float)) or isinstance(nbf, bool) or nbf > now + 60):
        return None
    return payload


def peek_payload(token: str):
    """Unverified payload read, for key/cid selection only."""
    try:
        seg = token.split(".", 1)[0]
        return json.loads(b64url_decode(seg).decode("utf-8"))
    except (ValueError, json.JSONDecodeError, UnicodeDecodeError, binascii.Error):
        return None
