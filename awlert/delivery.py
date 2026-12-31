"""Multi-sink verifiable & encrypted alert delivery (Discord #ops, awrelay, awtunnel/webhook)."""
from __future__ import annotations

import json
import logging
import os
import shutil
import subprocess
import threading
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Dict, List, Optional, Sequence

from awlert.crypto import (
    decrypt_envelope,
    derive_transport_key,
    encrypt_envelope,
    verify_alert,
)
from awlert.store import AlertEvent, AlertStore, format_batch

DISCORD_API = "https://discord.com/api/v10"
USER_AGENT = "DiscordBot (https://github.com/Aitherium/awdiscord, 0.2)"


class DiscordOpsSink:
    """Delivers alerts to Discord #ops via awdiscord inbox, with direct REST fallback.

    The direct REST fallback guarantees alerts land in Discord EVEN WHILE
    ``awdiscord.service`` itself is restarting or updating.
    """

    DEFAULT_CONTAINERS = ("awdiscord",)

    def __init__(self, container: str = "") -> None:
        raw_explicit = (container or os.getenv("AWLERT_DISCORD_CONTAINER") or "").strip()
        explicit_list = [c.strip() for c in raw_explicit.split(",") if c.strip()]
        self._container_candidates: List[str] = list(
            dict.fromkeys(explicit_list + list(self.DEFAULT_CONTAINERS))
        )
        self.container = self._container_candidates[0]
        self._lock = threading.Lock()
        self._inbox_url = (os.getenv("AWDISCORD_INBOX_URL") or "").strip().rstrip("/")
        self._inbox_token = (os.getenv("AWDISCORD_INBOX_TOKEN") or "").strip()
        explicit = (os.getenv("AWLERT_DISCORD_CHANNEL") or "").strip()
        self._explicit_channels = [c.strip() for c in explicit.split(",") if c.strip()]
        self._ops_channel = (os.getenv("AWDISCORD_OPS_CHANNEL") or "").strip()
        self._bot_token = (os.getenv("AWDISCORD_BOT_TOKEN") or os.getenv("DISCORD_BOT_TOKEN") or "").strip()
        self._refresh_creds()

    def _refresh_creds(self) -> None:
        for candidate in self._container_candidates:
            try:
                ip = subprocess.check_output(
                    ["podman", "inspect", candidate, "--format",
                     "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}"],
                    timeout=4, stderr=subprocess.DEVNULL,
                ).decode().strip()
                raw_env = subprocess.check_output(
                    ["podman", "exec", candidate, "python3", "-c",
                     "import os,json; print(json.dumps({"
                     "'inbox':os.getenv('AWDISCORD_INBOX_TOKEN',''),"
                     "'ops':os.getenv('AWDISCORD_OPS_CHANNEL',''),"
                     "'bot':os.getenv('DISCORD_BOT_TOKEN') or os.getenv('AWDISCORD_TOKEN','')"
                     "}))"],
                    timeout=5, stderr=subprocess.DEVNULL,
                ).decode().strip()
                data = json.loads(raw_env or "{}")
                with self._lock:
                    self.container = candidate
                    if ip:
                        self._inbox_url = f"http://{ip}:8371"
                    if data.get("inbox"):
                        self._inbox_token = str(data["inbox"])
                    if data.get("ops"):
                        self._ops_channel = str(data["ops"])
                    if data.get("bot"):
                        self._bot_token = str(data["bot"])
                return
            except Exception:  # noqa: BLE001 - try next candidate or preserve cached creds
                continue

    def _send_one(self, cid: str, text: str, inbox_url: str, inbox_tok: str, bot_tok: str, use_notify: bool) -> Dict[str, Any]:
        via = ""
        ok = False
        last_err = ""
        if inbox_url and inbox_tok:
            try:
                if use_notify:
                    url = inbox_url + "/notify/channel"
                    payload = {"message": text}
                else:
                    url = inbox_url + "/post"
                    payload = {"channel_id": cid, "content": text}
                req = urllib.request.Request(
                    url,
                    data=json.dumps(payload).encode("utf-8"),
                    method="POST",
                    headers={"Content-Type": "application/json", "Authorization": "Bearer " + inbox_tok},
                )
                with urllib.request.urlopen(req, timeout=10) as r:
                    ok = (200 <= r.status < 300)
                    if ok:
                        via = "awdiscord-inbox"
            except Exception as exc:  # noqa: BLE001
                last_err = type(exc).__name__
                ok = False

        if not ok and cid and bot_tok:
            try:
                req = urllib.request.Request(
                    f"{DISCORD_API}/channels/{cid}/messages",
                    data=json.dumps({"content": text, "allowed_mentions": {"parse": []}}).encode("utf-8"),
                    method="POST",
                    headers={
                        "Content-Type": "application/json",
                        "Authorization": "Bot " + bot_tok,
                        "User-Agent": USER_AGENT,
                    },
                )
                with urllib.request.urlopen(req, timeout=8) as r:
                    ok = (200 <= r.status < 300)
                    if ok:
                        via = "discord-rest-fallback"
            except urllib.error.HTTPError as exc:
                last_err = f"HTTP {exc.code}"
            except Exception as exc:  # noqa: BLE001
                last_err = type(exc).__name__

        res: Dict[str, Any] = {"channel_id": cid, "ok": ok, "via": via}
        if not ok and last_err:
            res["error"] = last_err
        return res

    def send_text(self, text: str) -> Dict[str, Any]:
        text = str(text or "")[:1950]
        if not text:
            return {"sink": "discord", "ok": False, "reason": "empty"}
        with self._lock:
            inbox_url = self._inbox_url
            inbox_tok = self._inbox_token
            channels = list(self._explicit_channels) or ([self._ops_channel] if self._ops_channel else [])
            use_notify = not bool(self._explicit_channels)
            bot_tok = self._bot_token

        if not channels:
            return {"sink": "discord", "ok": False, "reason": "no_channel"}

        results = [self._send_one(cid, text, inbox_url, inbox_tok, bot_tok, use_notify) for cid in channels]
        any_ok = any(r["ok"] for r in results)
        if not any_ok or any(r.get("via") == "discord-rest-fallback" for r in results):
            threading.Thread(target=self._refresh_creds, daemon=True).start()
        if len(results) == 1:
            return {"sink": "discord", **results[0]}
        return {"sink": "discord", "ok": any_ok, "channels": results}

    def send(self, record: Dict[str, Any]) -> Dict[str, Any]:
        return self.send_text(str(record.get("formatted") or "")[:1900])

    def send_batch(self, records: Sequence[Dict[str, Any]]) -> Dict[str, Any]:
        chunks = format_batch(records, max_chars=1900)
        if not chunks:
            return {"sink": "discord", "ok": False, "reason": "empty"}
        results = [self.send_text(ch) for ch in chunks]
        any_ok = any(r.get("ok") for r in results)
        if len(results) == 1:
            return {**results[0], "batched": len(records), "messages": 1}
        return {"sink": "discord", "ok": any_ok, "batched": len(records), "messages": len(results), "parts": results}


class AwRelaySink:
    """Delivers signed alerts to an AitherRelay channel via the ``awrelay`` brick."""

    def __init__(self, channel: str = "") -> None:
        self.channel = (channel or os.getenv("AWLERT_RELAY_CHANNEL") or "#ops").strip()
        self.url = (os.getenv("AWRELAY_URL") or "").strip()
        self.token = (os.getenv("AWRELAY_TOKEN") or "").strip()
        self.nick = (os.getenv("AWRELAY_NICK") or "awlert").strip()

    @staticmethod
    def _has_awrelay_client() -> bool:
        try:
            import awrelay  # noqa: F401
            return True
        except ImportError:
            return False

    @property
    def configured(self) -> bool:
        return bool(
            self.url and self.token and (self._has_awrelay_client() or shutil.which("awrelay"))
        )

    def send_text(self, text: str) -> Dict[str, Any]:
        if not self.configured:
            return {"sink": "awrelay", "ok": False, "skipped": True}
        text = str(text or "").strip()[:1950]
        if not text:
            return {"sink": "awrelay", "ok": False, "reason": "empty"}
        # Prefer in-process awrelay.RelayClient (no subprocess overhead or leading-dash flags)
        try:
            from awrelay.client import RelayClient

            with RelayClient(self.url, token=self.token, nick=self.nick, timeout=6.0) as client:
                client.send_text(self.channel, text, kind="finding")
            return {"sink": "awrelay", "ok": True, "channel": self.channel}
        except ImportError:
            logging.getLogger(__name__).debug(
                "awrelay Python client unavailable; falling back to CLI"
            )
        except Exception as exc:  # noqa: BLE001
            return {"sink": "awrelay", "ok": False, "error": type(exc).__name__}

        try:
            proc = subprocess.run(
                ["awrelay", "send", "--kind", "finding", "--", self.channel, text],
                capture_output=True, timeout=6, check=False,
            )
            return {"sink": "awrelay", "ok": proc.returncode == 0, "channel": self.channel}
        except Exception as exc:  # noqa: BLE001
            return {"sink": "awrelay", "ok": False, "error": type(exc).__name__}

    def send(self, record: Dict[str, Any]) -> Dict[str, Any]:
        return self.send_text(str(record.get("formatted") or "")[:1900])

    def send_batch(self, records: Sequence[Dict[str, Any]]) -> Dict[str, Any]:
        if not self.configured:
            return {"sink": "awrelay", "ok": False, "skipped": True}
        chunks = format_batch(records, max_chars=1900)
        if not chunks:
            return {"sink": "awrelay", "ok": False, "reason": "empty"}
        results = [self.send_text(ch) for ch in chunks]
        return {"sink": "awrelay", "ok": any(r.get("ok") for r in results), "batched": len(records), "messages": len(results)}


class EncryptedWebhookSink:
    """Delivers Ed25519-signed (and optionally AES-256-GCM encrypted) envelopes over HTTPS/awtunnel."""

    def __init__(self, url: str = "", encrypt_secret: str = "") -> None:
        self.url = (url or os.getenv("AWLERT_WEBHOOK_URL") or "").strip()
        self.encrypt_secret = (encrypt_secret or os.getenv("AWLERT_ENCRYPT_KEY") or "").strip()

    @property
    def configured(self) -> bool:
        return bool(self.url)

    def send(self, record: Dict[str, Any]) -> Dict[str, Any]:
        if not self.configured:
            return {"sink": "webhook", "ok": False, "skipped": True}
        env = record["envelope"]
        encrypted = False
        body: Dict[str, Any] = env
        if self.encrypt_secret:
            key = derive_transport_key(self.encrypt_secret)
            body = encrypt_envelope(env, key)
            encrypted = True
        req = urllib.request.Request(
            self.url,
            data=json.dumps(body).encode("utf-8"),
            method="POST",
            headers={"Content-Type": "application/json", "X-Awlert-Encrypted": "1" if encrypted else "0"},
        )
        try:
            with urllib.request.urlopen(req, timeout=8) as r:
                return {"sink": "webhook", "ok": (200 <= r.status < 300), "encrypted": encrypted}
        except Exception as exc:  # noqa: BLE001
            return {"sink": "webhook", "ok": False, "encrypted": encrypted, "error": type(exc).__name__}


class MultiSink:
    """Fan-out delivery across Discord #ops, awrelay, and encrypted webhook/awtunnel."""

    def __init__(self, sinks: Optional[List[Any]] = None) -> None:
        self.sinks = sinks if sinks is not None else [
            DiscordOpsSink(),
            AwRelaySink(),
            EncryptedWebhookSink(),
        ]

    def deliver(self, record: Dict[str, Any]) -> List[Dict[str, Any]]:
        results = []
        for s in self.sinks:
            try:
                results.append(s.send(record))
            except Exception as exc:  # noqa: BLE001
                results.append({"sink": type(s).__name__, "ok": False, "error": str(exc)[:120]})
        return results


class BatchingSink:
    """Coalesces chat alerts into one bulk digest message per time window.

    - Sinks implementing ``send_batch(records)`` (Discord, awrelay) receive one
      deduplicated bulk digest message when ``window_s`` elapses, when
      ``max_events`` is reached, or on ``flush()`` / ``close()``.
    - Structured machine sinks without ``send_batch`` (e.g. ``EncryptedWebhookSink``)
      continue receiving every individual Ed25519-signed envelope immediately.
    - Setting ``window_s <= 0`` disables batching and forwards immediately.
    """

    def __init__(
        self,
        sink: MultiSink,
        *,
        window_s: float = 300.0,
        max_events: int = 50,
    ) -> None:
        self._sink = sink
        self.window_s = max(0.0, float(window_s))
        self.max_events = max(1, int(max_events))
        self._lock = threading.Lock()
        self._pending: List[Dict[str, Any]] = []
        self._timer: Optional[threading.Timer] = None

    @property
    def pending_count(self) -> int:
        with self._lock:
            return len(self._pending)

    def deliver(self, record: Dict[str, Any]) -> List[Dict[str, Any]]:
        if self.window_s <= 0:
            return self._sink.deliver(record)

        results: List[Dict[str, Any]] = []
        has_batch_sinks = False
        for s in self._sink.sinks:
            if hasattr(s, "send_batch"):
                has_batch_sinks = True
            else:
                try:
                    results.append(s.send(record))
                except Exception as exc:  # noqa: BLE001
                    results.append({"sink": type(s).__name__, "ok": False, "error": str(exc)[:120]})

        if not has_batch_sinks:
            return results

        flush_now = False
        with self._lock:
            self._pending.append(record)
            pending_n = len(self._pending)
            if pending_n >= self.max_events:
                flush_now = True
            elif self._timer is None:
                t = threading.Timer(self.window_s, self.flush)
                t.daemon = True
                self._timer = t
                t.start()

        if flush_now:
            results.extend(self.flush())
        else:
            results.append({"sink": "batch", "ok": True, "queued": True, "pending": pending_n})
        return results

    def flush(self) -> List[Dict[str, Any]]:
        with self._lock:
            if self._timer is not None:
                self._timer.cancel()
                self._timer = None
            if not self._pending:
                return []
            batch = self._pending
            self._pending = []

        results: List[Dict[str, Any]] = []
        for s in self._sink.sinks:
            if not hasattr(s, "send_batch"):
                continue
            try:
                results.append(s.send_batch(batch))
            except Exception as exc:  # noqa: BLE001
                results.append({"sink": type(s).__name__, "ok": False, "error": str(exc)[:120]})
        return results

    def close(self) -> List[Dict[str, Any]]:
        return self.flush()


def create_receiver_server(
    store: AlertStore,
    *,
    host: str = "127.0.0.1",
    port: int = 8395,
    encrypt_secret: str = "",
    expect_key: str = "",
) -> ThreadingHTTPServer:
    """Verified & decrypting HTTP alert receiver (designed to sit behind ``awtunnel``)."""
    enc_key = derive_transport_key(encrypt_secret) if encrypt_secret else None

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def _send(self, code: int, body: dict) -> None:
            raw = json.dumps(body).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def do_GET(self):
            if self.path == "/health":
                self._send(200, {"ok": True, "encrypted_required": enc_key is not None})
            elif self.path.startswith("/events"):
                self._send(200, {"events": store.tail(25)})
            else:
                self._send(404, {"error": "not found"})

        def do_POST(self):
            if self.path != "/ingest":
                self._send(404, {"error": "not found"})
                return
            raw_len = self.headers.get("Content-Length", "0")
            try:
                n = int(raw_len)
            except ValueError:
                self._send(400, {"error": "invalid Content-Length"})
                return
            if n < 0:
                self._send(400, {"error": "negative Content-Length"})
                return
            if n > 262144:
                self._send(413, {"error": "payload too large"})
                return
            raw = self.rfile.read(n)
            try:
                doc = json.loads(raw or b"{}")
                if not isinstance(doc, dict):
                    self._send(400, {"error": "body must be a JSON object"})
                    return
                if doc.get("kind") == "awlert.encrypted":
                    if enc_key is None:
                        self._send(403, {"error": "receiver has no decrypt key"})
                        return
                    envelope = decrypt_envelope(doc, enc_key)
                else:
                    if enc_key is not None:
                        self._send(403, {"error": "plaintext rejected; encrypted envelope required"})
                        return
                    envelope = doc

                ver = verify_alert(envelope, expect_key=expect_key)
                if not ver["ok"]:
                    self._send(403, {"error": "signature or digest failed", "verify": ver})
                    return

                p = envelope.get("payload")
                if not isinstance(p, dict):
                    self._send(400, {"error": "envelope payload must be a JSON object"})
                    return
                raw_down = p.get("down_s")
                down_s = (
                    int(raw_down)
                    if isinstance(raw_down, (int, float)) and not isinstance(raw_down, bool)
                    else None
                )
                raw_extra = p.get("extra")
                ev = AlertEvent(
                    kind=str(p.get("kind") or "info"),
                    service=str(p.get("service") or "remote"),
                    message=str(p.get("message") or ""),
                    severity=str(p.get("severity") or "info"),
                    host=str(p.get("host") or "remote"),
                    event_id=str(p.get("event_id") or "") or ("alt_" + os.urandom(6).hex()),
                    down_s=down_s,
                    old_image=str(p.get("old_image") or ""),
                    new_image=str(p.get("new_image") or ""),
                    revision=str(p.get("revision") or ""),
                    bundle_manifest=str(p.get("bundle_manifest") or ""),
                    bundle_sha256=str(p.get("bundle_sha256") or ""),
                    extra=dict(raw_extra) if isinstance(raw_extra, dict) else {},
                )
                saved = store.record(ev)
                self._send(200, {"accepted": True, "seq": saved["seq"], "verify": ver})
            except Exception as exc:  # noqa: BLE001
                self._send(400, {"error": str(exc)[:200]})

    return ThreadingHTTPServer((host, int(port)), Handler)
