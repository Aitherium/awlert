"""Audit chain (awdit) + sealed incident bundles (awshare + awseal)."""
from __future__ import annotations

import contextlib
import json
import os
import secrets
import shutil
import socket
import tempfile
import threading
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Dict, Iterator, List, Optional, Sequence

try:
    import fcntl
except ImportError:  # pragma: no cover - Windows
    fcntl = None  # type: ignore[assignment]

import awdit
import awshare

from awlert.crypto import default_key_path, ensure_seal_key, sign_alert

ICONS = {
    "restarting": "🔄",
    "restarted": "✅",
    "updated": "🚀",
    "migrated": "⚛️",
    "atomic_staged": "⚛️",
    "atomic_booted": "⚛️",
    "started": "🟢",
    "stopped": "⏹️",
    "failed": "🚨",
    "reloaded": "♻️",
    "flapping": "⚠️",
    "info": "🔔",
}


def default_awlert_dir() -> Path:
    env = (os.getenv("AWLERT_DIR") or "").strip()
    if env:
        return Path(env)
    var_dir = Path("/var/lib/aither/awlert")
    try:
        var_dir.mkdir(parents=True, exist_ok=True)
        return var_dir
    except OSError:
        return Path.home() / ".aither" / "awlert"


@dataclass
class AlertEvent:
    kind: str
    service: str
    message: str
    severity: str = "info"  # info | warn | crit
    host: str = field(default_factory=socket.gethostname)
    event_id: str = field(default_factory=lambda: "alt_" + secrets.token_hex(6))
    ts: float = field(default_factory=time.time)
    down_s: Optional[int] = None
    old_image: str = ""
    new_image: str = ""
    revision: str = ""
    bundle_manifest: str = ""
    bundle_sha256: str = ""
    extra: Dict[str, Any] = field(default_factory=dict)

    def to_payload(self) -> Dict[str, Any]:
        return {k: v for k, v in asdict(self).items() if v not in ("", None, {})}

    def format_human(self, envelope: Optional[Dict[str, Any]] = None, seq: Optional[int] = None) -> str:
        icon = ICONS.get(self.kind, "🔔")
        line = f"{icon} **{self.service}** — {self.message}"
        meta: List[str] = []
        if self.old_image and self.new_image and self.old_image != self.new_image:
            meta.append(f"image `{self.old_image}` → `{self.new_image}`")
        if self.revision:
            meta.append(f"rev `{self.revision}`")
        if self.down_s is not None and self.down_s > 0:
            meta.append(f"down {self.down_s}s")
        if self.bundle_sha256:
            meta.append(f"bundle `{self.bundle_sha256[:10]}`")
        if envelope is not None:
            sig = str(envelope.get("signature") or "")[:10]
            key = str(envelope.get("pubkey") or "")[:8]
            tag = f"awdit #{seq}" if seq else "awdit"
            meta.append(f"🔐 {tag} · sig `{sig}` · key `{key}`")
        if meta:
            line += "\n-# " + " • ".join(meta)
        return line


def _format_seq_range(seqs: Sequence[int]) -> str:
    if not seqs:
        return ""
    lo, hi = min(seqs), max(seqs)
    return f"#{lo}" if lo == hi else f"#{lo}–#{hi}"


def format_batch(records: Sequence[Dict[str, Any]], *, max_chars: int = 1900) -> List[str]:
    """Format multiple alert records into one (or minimally chunked) bulk Discord/relay digest.

    - Single-record batches preserve the crisp single-event format.
    - Repeated identical ``(kind, service, message)`` alerts collapse into one line with ``×N``.
    - Transient ``restarting`` alerts are folded away when the same service later has
      ``restarted`` or ``updated`` in the same batch.
    - Long batches split cleanly on line boundaries so no alert is silently truncated.
    """
    if not records:
        return []
    if len(records) == 1:
        text = str(records[0].get("formatted") or "")
        return [text[:max_chars]] if text else []

    # Drop transient "restarting" entries if the same service finished restarting/updating in this batch.
    completed_services = {
        str(getattr(r.get("event"), "service", "") or "")
        for r in records
        if getattr(r.get("event"), "kind", "") in ("restarted", "updated")
    }

    groups: Dict[tuple, Dict[str, Any]] = {}
    order: List[tuple] = []
    kind_counts: Dict[str, int] = {}
    all_seqs: List[int] = []
    latest_sig = ""
    pubkey = ""

    for rec in records:
        ev = rec.get("event")
        if ev is None:
            continue
        seq = rec.get("seq")
        if isinstance(seq, int) and seq > 0:
            all_seqs.append(seq)
        env = rec.get("envelope") or {}
        if env.get("signature"):
            latest_sig = str(env["signature"])[:10]
        if env.get("pubkey"):
            pubkey = str(env["pubkey"])[:8]

        if ev.kind == "restarting" and ev.service in completed_services:
            continue

        kind_counts[ev.kind] = kind_counts.get(ev.kind, 0) + 1
        key = (ev.kind, ev.service, ev.message)
        grp = groups.get(key)
        if grp is None:
            grp = {
                "event": ev,
                "count": 0,
                "seqs": [],
                "down_s": ev.down_s,
                "old_image": ev.old_image,
                "new_image": ev.new_image,
                "revision": ev.revision,
                "bundle_sha256": ev.bundle_sha256,
            }
            groups[key] = grp
            order.append(key)
        grp["count"] += 1
        if isinstance(seq, int) and seq > 0:
            grp["seqs"].append(seq)
        if ev.down_s is not None and ev.down_s > 0:
            grp["down_s"] = ev.down_s
        if ev.old_image and ev.new_image and ev.old_image != ev.new_image:
            grp["old_image"] = ev.old_image
            grp["new_image"] = ev.new_image
        if ev.revision:
            grp["revision"] = ev.revision
        if ev.bundle_sha256:
            grp["bundle_sha256"] = ev.bundle_sha256

    if not order:
        text = str(records[-1].get("formatted") or "")
        return [text[:max_chars]] if text else []

    # If folding collapsed everything down to 1 single non-repeated event, use crisp single format.
    if len(order) == 1 and groups[order[0]]["count"] == 1:
        ev = groups[order[0]]["event"]
        last_rec = next((r for r in reversed(records) if r.get("event") is ev), records[-1])
        text = str(last_rec.get("formatted") or "")
        return [text[:max_chars]] if text else []

    # Severity/kind summary pills in priority order
    priority = ("failed", "flapping", "stopped", "updated", "atomic_staged", "atomic_booted", "migrated", "restarted", "started", "reloaded", "restarting", "info")
    summary_parts: List[str] = []
    seen_kinds = set()
    for k in priority:
        if k in kind_counts:
            summary_parts.append(f"{kind_counts[k]} {ICONS.get(k, '🔔')}")
            seen_kinds.add(k)
    for k, cnt in kind_counts.items():
        if k not in seen_kinds:
            summary_parts.append(f"{cnt} {ICONS.get(k, '🔔')}")

    total_events = sum(kind_counts.values())
    header_base = f"📋 **awlert digest** — {total_events} events ({' · '.join(summary_parts)})"

    lines: List[str] = []
    for key in order:
        grp = groups[key]
        ev = grp["event"]
        icon = ICONS.get(ev.kind, "🔔")
        details: List[str] = []
        if grp["count"] > 1:
            details.append(f"**×{grp['count']}**")
        if grp["old_image"] and grp["new_image"] and grp["old_image"] != grp["new_image"]:
            details.append(f"`{grp['old_image']}`→`{grp['new_image']}`")
        if grp["revision"]:
            details.append(f"rev `{grp['revision']}`")
        if grp["down_s"] is not None and grp["down_s"] > 0:
            details.append(f"down {grp['down_s']}s")
        if grp["bundle_sha256"]:
            details.append(f"bundle `{grp['bundle_sha256'][:10]}`")
        seq_str = _format_seq_range(grp["seqs"])
        if seq_str:
            details.append(f"`{seq_str}`")
        msg = ev.message.strip()
        if len(msg) > 120:
            msg = msg[:117] + "..."
        suffix = f" ({', '.join(details)})" if details else ""
        lines.append(f"{icon} **{ev.service}** — {msg}{suffix}")

    footer_bits: List[str] = []
    chain_range = _format_seq_range(all_seqs)
    if chain_range:
        footer_bits.append(f"🔐 awdit {chain_range}")
    else:
        footer_bits.append("🔐 awdit")
    if latest_sig:
        footer_bits.append(f"sig `{latest_sig}`")
    if pubkey:
        footer_bits.append(f"key `{pubkey}`")
    footer = "-# " + " · ".join(footer_bits)

    # Pack into minimal chunks <= max_chars without splitting inside a line.
    reserve = len(header_base) + 12 + len(footer) + 4
    body_budget = max(200, max_chars - reserve)
    chunks_lines: List[List[str]] = []
    cur_lines: List[str] = []
    cur_len = 0
    for ln in lines:
        trimmed = ln[:body_budget]
        add_len = len(trimmed) + (1 if cur_lines else 0)
        if cur_lines and cur_len + add_len > body_budget:
            chunks_lines.append(cur_lines)
            cur_lines = [trimmed]
            cur_len = len(trimmed)
        else:
            cur_lines.append(trimmed)
            cur_len += add_len
    if cur_lines:
        chunks_lines.append(cur_lines)

    total_chunks = len(chunks_lines)
    out: List[str] = []
    for idx, grp_lines in enumerate(chunks_lines, start=1):
        hdr = f"{header_base} [{idx}/{total_chunks}]" if total_chunks > 1 else header_base
        out.append("\n".join([hdr, *grp_lines, footer]))
    return out


_APPEND_LOCKS_GUARD = threading.Lock()
_APPEND_LOCKS: Dict[str, threading.Lock] = {}


@contextlib.contextmanager
def _audit_lock(log_path: Path) -> Iterator[None]:
    """Serialize concurrent in-process threads AND cross-process writers (awlert + awport)."""
    key = str(log_path.resolve())
    with _APPEND_LOCKS_GUARD:
        tlock = _APPEND_LOCKS.get(key)
        if tlock is None:
            tlock = threading.Lock()
            _APPEND_LOCKS[key] = tlock
    lock_file = Path(str(log_path) + ".awlert.lock")
    lock_file.parent.mkdir(parents=True, exist_ok=True)
    with tlock:
        if fcntl is not None:
            with lock_file.open("a+") as lfh:
                fcntl.flock(lfh.fileno(), fcntl.LOCK_EX)
                try:
                    yield
                finally:
                    fcntl.flock(lfh.fileno(), fcntl.LOCK_UN)
        else:
            yield


class AlertStore:
    """Combines ``awdit`` append-only audit log, ``awseal`` signing, and ``awshare`` bundles."""

    def __init__(
        self,
        root: Optional[Path] = None,
        *,
        key_path: Optional[Path] = None,
    ) -> None:
        self.root = Path(root) if root is not None else default_awlert_dir()
        self.log_path = self.root / "audit.log"
        self.bundle_dir = self.root / "bundles"
        self.key_path = key_path or default_key_path()
        self.root.mkdir(parents=True, exist_ok=True)

    def record(
        self,
        event: AlertEvent,
        *,
        bundle: bool = False,
        journal_lines: Sequence[str] = (),
    ) -> Dict[str, Any]:
        """Sign with ``awseal``, optionally bundle with ``awshare``, and append to ``awdit``."""
        if bundle:
            binfo = self.publish_bundle(event, journal_lines=journal_lines)
            event.bundle_manifest = str(binfo["manifest_path"])
            event.bundle_sha256 = str(binfo["archive_sha256"])

        envelope = sign_alert(event.to_payload(), key_path=self.key_path)
        with _audit_lock(self.log_path):
            rec = awdit.append(
                self.log_path,
                event.kind,
                event_id=event.event_id,
                service=event.service,
                severity=event.severity,
                host=event.host,
                message=event.message,
                down_s=event.down_s,
                old_image=event.old_image,
                new_image=event.new_image,
                revision=event.revision,
                bundle_manifest=event.bundle_manifest,
                bundle_sha256=event.bundle_sha256,
                sha256=envelope["sha256"],
                pubkey=envelope["pubkey"],
                signature=envelope["signature"],
            )
            seq = int(rec.get("seq", 0)) if isinstance(rec, dict) and rec.get("seq") else None
            if seq is None and self.log_path.exists():
                try:
                    with self.log_path.open("rb") as fh:
                        seq = sum(1 for _ in fh)
                except OSError:
                    seq = None
        return {
            "event": event,
            "envelope": envelope,
            "awdit": rec,
            "seq": seq,
            "formatted": event.format_human(envelope=envelope, seq=seq),
        }

    def publish_bundle(
        self,
        event: AlertEvent,
        *,
        journal_lines: Sequence[str] = (),
    ) -> Dict[str, Any]:
        """Stage incident diagnostics and publish a verified, Ed25519-sealed ``awshare`` bundle."""
        self.bundle_dir.mkdir(parents=True, exist_ok=True)
        stage = Path(tempfile.mkdtemp(prefix=f"{event.event_id}-"))
        try:
            src = stage / event.event_id
            src.mkdir(parents=True, exist_ok=True)
            (src / "event.json").write_text(
                json.dumps(event.to_payload(), indent=2, sort_keys=True),
                encoding="utf-8",
            )
            if journal_lines:
                (src / "journal.log").write_text("\n".join(journal_lines) + "\n", encoding="utf-8")
            if self.log_path.exists():
                head = awdit.head(self.log_path)
                (src / "awdit_head.json").write_text(
                    json.dumps(head or {}, indent=2, sort_keys=True), encoding="utf-8",
                )
            ensure_seal_key(self.key_path)
            manifest = awshare.publish(
                src, self.bundle_dir, seal=True,
                **({"key_path": self.key_path} if self.key_path is not None else {}),
            )
            manifest_path = self.bundle_dir / f"{event.event_id}{awshare.MANIFEST_SUFFIX}"
            return {
                "manifest_path": str(manifest_path),
                "archive_sha256": str(getattr(manifest, "digest", "") or getattr(manifest, "sha256", "") or ""),
                "files": getattr(manifest, "files", 0),
                "sealed": bool(getattr(manifest, "sealed", True)),
            }
        finally:
            shutil.rmtree(stage, ignore_errors=True)

    def verify(self) -> Dict[str, Any]:
        """Verify the ``awdit`` hash chain and anchor (0 ok, 1 problem, 2 missing)."""
        if not self.log_path.exists():
            return {"code": 2, "ok": False, "reason": f"audit log not found: {self.log_path}", "problems": []}
        res = awdit.verify(self.log_path)
        return {
            "code": 0 if bool(res) else 1,
            "ok": bool(res),
            "records": getattr(res, "count", getattr(res, "records", None)),
            "anchored": getattr(res, "anchored", None),
            "head": getattr(res, "head", None),
            "problems": [str(p) for p in (getattr(res, "problems", None) or [])],
            "log_path": str(self.log_path),
        }

    def tail(self, n: int = 15) -> List[Dict[str, Any]]:
        if not self.log_path.exists():
            return []
        rows = list(awdit.read(self.log_path))
        return rows[-max(1, int(n)):]
