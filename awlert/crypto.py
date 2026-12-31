"""Cryptographic provenance (awseal Ed25519) + confidentiality (AES-256-GCM).

Honors awseal's three rules:
1. No default/constant signing key.
2. Sign the canonical bytes of the full alert payload, never a summary.
3. Verification reports ``signature_ok``, ``content_ok``, and ``key_match`` separately.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import secrets
import threading
from pathlib import Path
from typing import Any, Dict, Optional

import awseal
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

ENVELOPE_VERSION = 1
ENCRYPTED_VERSION = 1
_AAD = b"awlert:v1"
_KEYGEN_LOCK = threading.Lock()


def canonical_bytes(obj: Any) -> bytes:
    """Deterministic UTF-8 JSON representation for signing & hashing."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def default_key_path() -> Optional[Path]:
    raw = (os.getenv("AWLERT_KEY_PATH") or os.getenv("AWSEAL_KEY_PATH") or "").strip()
    return Path(raw) if raw else None


def ensure_seal_key(key_path: Optional[Path] = None) -> str:
    """Ensure an Ed25519 awseal key exists and return its public key hex."""
    kp = key_path or default_key_path()
    try:
        return awseal.public_key_hex(path=kp)
    except Exception:
        with _KEYGEN_LOCK:
            try:
                return awseal.public_key_hex(path=kp)
            except Exception:
                if kp is not None:
                    kp.parent.mkdir(parents=True, exist_ok=True)
                    awseal.keygen(kp)
                    return awseal.public_key_hex(path=kp)
                awseal.keygen()
                return awseal.public_key_hex()


def sign_alert(payload: Dict[str, Any], *, key_path: Optional[Path] = None) -> Dict[str, Any]:
    """Sign ``payload`` with the node's awseal Ed25519 private key."""
    kp = key_path or default_key_path()
    ensure_seal_key(kp)
    priv = awseal.load_private_key(kp) if kp is not None else awseal.load_private_key()
    pub_hex = awseal.public_key_hex(priv)
    raw = canonical_bytes(payload)
    digest = hashlib.sha256(raw).hexdigest()
    sig = priv.sign(raw).hex()
    return {
        "version": ENVELOPE_VERSION,
        "kind": "awlert.envelope",
        "payload": payload,
        "sha256": digest,
        "pubkey": pub_hex,
        "signature": sig,
    }


def verify_alert(envelope: Dict[str, Any], *, expect_key: str = "") -> Dict[str, Any]:
    """Verify an awlert signed envelope (digest + Ed25519 signature + optional key pin)."""
    from cryptography.exceptions import InvalidSignature

    if not isinstance(envelope, dict):
        return {
            "ok": False,
            "content_ok": False,
            "signature_ok": False,
            "key_match": False,
            "pubkey": "",
            "sha256": "",
        }

    payload = envelope.get("payload")
    claimed_sha = str(envelope.get("sha256") or "")
    pubkey_hex = str(envelope.get("pubkey") or "")
    sig_hex = str(envelope.get("signature") or "")

    raw = canonical_bytes(payload)
    actual_sha = hashlib.sha256(raw).hexdigest()
    content_ok = bool(claimed_sha and hmac.compare_digest(actual_sha, claimed_sha))
    exp = expect_key.strip().lower()
    key_match = (not exp) or hmac.compare_digest(pubkey_hex.lower(), exp)

    signature_ok = False
    if pubkey_hex and sig_hex:
        try:
            pub = awseal.load_public_key(pubkey_hex)
            pub.verify(bytes.fromhex(sig_hex), raw)
            signature_ok = True
        except (InvalidSignature, ValueError, Exception):
            signature_ok = False

    return {
        "ok": bool(content_ok and signature_ok and key_match),
        "content_ok": content_ok,
        "signature_ok": signature_ok,
        "key_match": key_match,
        "pubkey": pubkey_hex,
        "sha256": actual_sha,
    }


def derive_transport_key(secret: str) -> bytes:
    """Derive a 256-bit AES-GCM transport key from a passphrase or hex secret."""
    s = (secret or "").strip()
    if not s:
        raise ValueError("encryption secret must not be empty")
    if len(s) == 64:
        try:
            return bytes.fromhex(s)
        except ValueError:
            pass
    return hashlib.sha256(s.encode("utf-8")).digest()


def encrypt_envelope(envelope: Dict[str, Any], key: bytes) -> Dict[str, Any]:
    """Encrypt a signed awlert envelope with AES-256-GCM (fresh 96-bit nonce)."""
    if len(key) != 32:
        raise ValueError("AES-256-GCM requires a 32-byte key")
    nonce = secrets.token_bytes(12)
    pt = canonical_bytes(envelope)
    ct = AESGCM(key).encrypt(nonce, pt, _AAD)
    return {
        "version": ENCRYPTED_VERSION,
        "kind": "awlert.encrypted",
        "alg": "AES-256-GCM",
        "nonce": base64.b64encode(nonce).decode("ascii"),
        "ciphertext": base64.b64encode(ct).decode("ascii"),
        "pubkey": str(envelope.get("pubkey") or ""),
    }


def decrypt_envelope(wire: Dict[str, Any], key: bytes) -> Dict[str, Any]:
    """Decrypt an AES-256-GCM awlert wire message back to the signed envelope."""
    if len(key) != 32:
        raise ValueError("AES-256-GCM requires a 32-byte key")
    if not isinstance(wire, dict) or wire.get("kind") != "awlert.encrypted":
        raise ValueError("invalid encrypted envelope wire object")
    nonce = base64.b64decode(str(wire.get("nonce") or ""), validate=True)
    if len(nonce) != 12:
        raise ValueError(f"AES-256-GCM requires a 12-byte nonce, got {len(nonce)}")
    ct = base64.b64decode(str(wire.get("ciphertext") or ""), validate=True)
    pt = AESGCM(key).decrypt(nonce, ct, _AAD)
    out = json.loads(pt.decode("utf-8"))
    if not isinstance(out, dict):
        raise ValueError("decrypted payload is not a JSON object")
    return out
