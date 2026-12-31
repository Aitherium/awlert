"""Hardening regression tests for awlert: AwRelaySink, receiver bounds, crypto checks, redaction."""
from __future__ import annotations

import base64
import json
import subprocess
import threading
import urllib.error
import urllib.request

import pytest
from awlert.crypto import (
    decrypt_envelope,
    derive_transport_key,
    sign_alert,
    verify_alert,
)
from awlert.delivery import AwRelaySink, create_receiver_server
from awlert.store import AlertEvent, AlertStore
from awlert.watcher import unit_journal_tail


def test_verify_alert_and_decrypt_reject_malformed_inputs():
    assert verify_alert("not-a-dict")["ok"] is False  # type: ignore[arg-type]

    key = derive_transport_key("test-secret-key")
    with pytest.raises(ValueError):
        decrypt_envelope({"kind": "wrong.kind", "nonce": "", "ciphertext": ""}, key)
    with pytest.raises(ValueError):
        decrypt_envelope(
            {
                "kind": "awlert.encrypted",
                "nonce": base64.b64encode(b"short").decode("ascii"),
                "ciphertext": base64.b64encode(b"0" * 32).decode("ascii"),
            },
            key,
        )


def test_awrelay_sink_uses_in_process_client_and_handles_leading_dash(monkeypatch):
    sent = []

    class _FakeClient:
        def __init__(self, base_url, token=None, nick=None, timeout=6.0):
            self.base_url = base_url
            self.token = token
            self.nick = nick

        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return None

        def send_text(self, channel, text, *, kind="message"):
            sent.append((self.base_url, self.token, self.nick, channel, text, kind))
            return {"ok": True}

    import awrelay.client

    monkeypatch.setattr(awrelay.client, "RelayClient", _FakeClient)
    monkeypatch.setenv("AWRELAY_URL", "https://relay.example")
    monkeypatch.setenv("AWRELAY_TOKEN", "tok-abc")
    monkeypatch.setenv("AWRELAY_NICK", "awlert-node")

    sink = AwRelaySink(channel="#ops")
    assert sink.configured is True
    # Text starting with "-" would have broken CLI argparse without in-process client / "--"
    res = sink.send_text("-# alert summary with leading dash")
    assert res["ok"] is True
    assert sent == [
        (
            "https://relay.example",
            "tok-abc",
            "awlert-node",
            "#ops",
            "-# alert summary with leading dash",
            "finding",
        )
    ]


def test_receiver_rejects_oversized_and_non_dict_and_preserves_fields(tmp_path):
    kp = tmp_path / "k.pem"
    store = AlertStore(tmp_path / "r", key_path=kp)
    srv = create_receiver_server(store, host="127.0.0.1", port=0)
    port = srv.server_address[1]
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        # Oversized body -> 413
        big = b"{" + b" " * 270000 + b"}"
        req_big = urllib.request.Request(
            f"http://127.0.0.1:{port}/ingest",
            data=big,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with pytest.raises(urllib.error.HTTPError) as exc:
            urllib.request.urlopen(req_big, timeout=3)
        assert exc.value.code == 413

        # Non-dict JSON -> 400
        req_arr = urllib.request.Request(
            f"http://127.0.0.1:{port}/ingest",
            data=b"[1,2,3]",
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with pytest.raises(urllib.error.HTTPError) as exc2:
            urllib.request.urlopen(req_arr, timeout=3)
        assert exc2.value.code == 400

        # Valid signed event preserves down_s and bundle_sha256
        ev = AlertEvent(
            kind="restarted",
            service="aither-test",
            message="back online",
            down_s=12,
            bundle_sha256="a" * 64,
        )
        env = sign_alert(ev.to_payload(), key_path=kp)
        req_ok = urllib.request.Request(
            f"http://127.0.0.1:{port}/ingest",
            data=json.dumps(env).encode(),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(req_ok, timeout=3) as r:
            body = json.loads(r.read().decode())
            assert body["accepted"] is True
        tail = store.tail(1)
        data = tail[0].get("data", tail[0])
        assert data["down_s"] == 12
        assert data["bundle_sha256"] == "a" * 64
    finally:
        srv.shutdown()
        srv.server_close()


def test_unit_journal_tail_redacts_bearer_and_api_tokens(monkeypatch):
    sample = "\n".join([
        "normal startup line",
        "Authorization: Bearer super-secret-jwt",
        "loaded key aither_sk_live_1234567890",
        "TOKEN=abcdef",
        "healthy ready",
    ]).encode("utf-8")
    monkeypatch.setattr(subprocess, "check_output", lambda *a, **kw: sample)
    lines = unit_journal_tail("aither-test.service", 20)
    assert lines == ["normal startup line", "healthy ready"]
