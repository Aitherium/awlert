"""awlert — verifiable, Ed25519-sealed, AES-256-GCM encrypted fleet alerts.

Composes:
- ``awdit``    (tamper-evident hash-chained audit trail)
- ``awseal``   (Ed25519 cryptographic provenance)
- ``awshare``  (content-addressed, sealed incident bundles)
- ``awtunnel`` (TLS tunnel exposure & ingress validation)
- ``awrelay``  (agent/fleet relay delivery) + Discord ``#ops``
"""
from __future__ import annotations

from awlert.crypto import (
    decrypt_envelope,
    derive_transport_key,
    encrypt_envelope,
    ensure_seal_key,
    sign_alert,
    verify_alert,
)
from awlert.delivery import BatchingSink, MultiSink
from awlert.store import AlertEvent, AlertStore, format_batch

__version__ = "0.1.0"

__all__ = [
    "AlertEvent",
    "AlertStore",
    "BatchingSink",
    "MultiSink",
    "__version__",
    "decrypt_envelope",
    "derive_transport_key",
    "encrypt_envelope",
    "ensure_seal_key",
    "format_batch",
    "sign_alert",
    "verify_alert",
]
