"""Tests for awlert: awdit chain, awseal Ed25519, awshare sealed bundles, AES-GCM, watcher."""
from __future__ import annotations

import json
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path

import awshare
import pytest
from awlert.crypto import (
    decrypt_envelope,
    derive_transport_key,
    encrypt_envelope,
    sign_alert,
    verify_alert,
)
from awlert.delivery import BatchingSink, MultiSink, create_receiver_server
from awlert.store import AlertEvent, AlertStore, format_batch
from awlert.watcher import (
    MSG_FAILED,
    MSG_STARTED,
    MSG_STOPPED,
    MSG_STOPPING,
    LifecycleWatcher,
)


class _MemSink:
    def __init__(self):
        self.sent = []

    def send(self, rec):
        self.sent.append(rec)
        return {"sink": "mem", "ok": True}


def test_awseal_sign_verify_and_tamper_detection(tmp_path):
    kp = tmp_path / "k.pem"
    env = sign_alert({"kind": "updated", "service": "awdiscord"}, key_path=kp)
    ver = verify_alert(env)
    assert ver["ok"] and ver["signature_ok"] and ver["content_ok"]

    tampered = json.loads(json.dumps(env))
    tampered["payload"]["service"] = "evil"
    bad = verify_alert(tampered)
    assert bad["ok"] is False and bad["content_ok"] is False and bad["signature_ok"] is False


def test_aes256_gcm_roundtrip_and_receiver_rejects_plaintext(tmp_path):
    kp = tmp_path / "k.pem"
    store = AlertStore(tmp_path / "recv", key_path=kp)
    secret = "fleet-shared-secret-key"
    key = derive_transport_key(secret)

    env = sign_alert({"kind": "started", "service": "aither-dj-sync", "message": "powered on"}, key_path=kp)
    wire = encrypt_envelope(env, key)
    assert decrypt_envelope(wire, key) == env

    srv = create_receiver_server(store, host="127.0.0.1", port=0, encrypt_secret=secret, expect_key=env["pubkey"])
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        # Plaintext must be rejected (403) when encrypt_secret is set
        req_plain = urllib.request.Request(
            f"http://127.0.0.1:{port}/ingest",
            data=json.dumps(env).encode(),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with pytest.raises(urllib.error.HTTPError) as exc:
            urllib.request.urlopen(req_plain, timeout=3)
        assert exc.value.code == 403

        # Encrypted + Ed25519-signed envelope succeeds and lands in awdit!
        req_enc = urllib.request.Request(
            f"http://127.0.0.1:{port}/ingest",
            data=json.dumps(wire).encode(),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(req_enc, timeout=3) as r:
            body = json.loads(r.read().decode())
            assert body["accepted"] is True
            assert body["verify"]["ok"] is True
        assert store.verify()["ok"] is True
    finally:
        srv.shutdown()
        srv.server_close()


def test_store_records_awdit_and_publishes_verified_awshare_bundle(tmp_path):
    kp = tmp_path / "k.pem"
    store = AlertStore(tmp_path / "st", key_path=kp)
    ev = AlertEvent(kind="failed", service="aither-test", message="exit 1", severity="crit")
    rec = store.record(ev, bundle=True, journal_lines=["boom line 1", "boom line 2"])

    assert store.verify()["ok"] is True
    assert ev.bundle_manifest and Path(ev.bundle_manifest).exists()
    assert len(ev.bundle_sha256) == 64
    dest = tmp_path / "fetched"
    awshare.fetch(Path(ev.bundle_manifest), dest, expect_key=rec["envelope"]["pubkey"])
    assert "boom line 1" in (dest / "journal.log").read_text(encoding="utf-8")


def test_watcher_coalesces_image_update_and_bundles_failure(tmp_path):
    kp = tmp_path / "k.pem"
    store = AlertStore(tmp_path / "w", key_path=kp)
    mem = _MemSink()
    metas = iter([
        {"name": "c", "image_id": "1111aaaa2222", "rev": "abc12345"},
        {"name": "c", "image_id": "9999ffff8888", "rev": "def67890"},
    ])
    w = LifecycleWatcher(
        store,
        MultiSink([mem]),
        meta_fn=lambda u: next(metas),
        journal_fn=lambda u, n: ["crash traceback"],
        unit_type_fn=lambda u: "oneshot" if "timer" in u else "notify",
        stop_grace_s=0.5,
    )
    # Periodic oneshot timer starts/stops are silently skipped, but failures still alert
    assert w.handle_systemd("aither-reconcile-timer-job.service", MSG_STARTED) is None
    assert len(mem.sent) == 0

    # Stop -> Start with new image produces ONE "updated" alert with old->new digest + bundle
    w.handle_systemd("aither-pulse.service", MSG_STOPPING)
    w.handle_systemd("aither-pulse.service", MSG_STOPPED)
    w.handle_systemd("aither-pulse.service", MSG_STARTED)
    assert len(mem.sent) == 1
    assert mem.sent[0]["event"].kind == "updated"
    assert mem.sent[0]["event"].old_image == "1111aaaa2222"
    assert mem.sent[0]["event"].new_image == "9999ffff8888"
    assert mem.sent[0]["event"].bundle_manifest

    # Failure emits crit alert + sealed awshare bundle
    w.handle_systemd("aither-pulse.service", MSG_FAILED, "OOM killed")
    assert mem.sent[-1]["event"].kind == "failed"
    assert mem.sent[-1]["event"].bundle_manifest
    assert store.verify()["ok"] is True


class _BatchMemSink:
    def __init__(self):
        self.single = []
        self.batches = []
        self.messages = []

    def send(self, rec):
        self.single.append(rec)
        return {"sink": "batch-mem", "ok": True}

    def send_batch(self, records):
        chunks = format_batch(records, max_chars=1900)
        self.batches.append(list(records))
        self.messages.extend(chunks)
        return {"sink": "batch-mem", "ok": True, "batched": len(records), "messages": len(chunks)}


def test_format_batch_dedups_folds_restarting_and_chunks(tmp_path):
    kp = tmp_path / "k.pem"
    store = AlertStore(tmp_path / "fmt", key_path=kp)
    recs = [
        store.record(AlertEvent(kind="restarting", service="awdiscord", message="restarting / updating")),
        store.record(AlertEvent(kind="restarted", service="awdiscord", message="restarted & back online", down_s=3)),
        store.record(AlertEvent(kind="failed", service="aither-toolcache-repair", message="Failed to start toolcache", severity="crit")),
        store.record(AlertEvent(kind="failed", service="aither-toolcache-repair", message="Failed to start toolcache", severity="crit")),
        store.record(AlertEvent(kind="failed", service="aither-toolcache-repair", message="Failed to start toolcache", severity="crit")),
        store.record(AlertEvent(
            kind="updated",
            service="aither-veil",
            message="updated & back online",
            down_s=13,
            old_image="47da62f72297",
            new_image="24608fc2ddc7",
        )),
    ]

    chunks = format_batch(recs, max_chars=1900)
    assert len(chunks) == 1
    msg = chunks[0]
    assert "📋 **awlert digest**" in msg
    assert "**×3**" in msg
    assert "aither-toolcache-repair" in msg
    assert "47da62f72297" in msg and "24608fc2ddc7" in msg
    # Transient restarting folded away because awdiscord restarted in the same batch
    assert "restarting / updating" not in msg
    assert "restarted & back online" in msg
    assert "🔐 awdit #1–#6" in msg

    # Chunking preserves every item without truncating when max_chars is tight
    many = [
        store.record(AlertEvent(kind="restarted", service=f"aither-svc-{i}", message="restarted & back online", down_s=i + 1))
        for i in range(15)
    ]
    split = format_batch(many, max_chars=450)
    assert len(split) > 1
    assert all(len(c) <= 450 for c in split)
    joined = "\n".join(split)
    for i in range(15):
        assert f"aither-svc-{i}" in joined


def test_batching_sink_coalesces_chat_and_forwards_webhooks_immediately(tmp_path):
    kp = tmp_path / "k.pem"
    store = AlertStore(tmp_path / "b", key_path=kp)
    chat = _BatchMemSink()
    webhook = _MemSink()  # no send_batch -> structured immediate sink

    bsink = BatchingSink(MultiSink([chat, webhook]), window_s=0.15, max_events=10)
    try:
        for i in range(4):
            rec = store.record(AlertEvent(kind="restarted", service=f"aither-s{i}", message="restarted & back online", down_s=2))
            bsink.deliver(rec)

        # Webhooks already got all 4 immediately; chat is still buffered into 1 pending batch
        assert len(webhook.sent) == 4
        assert len(chat.batches) == 0
        assert bsink.pending_count == 4

        time.sleep(0.25)
        assert len(chat.batches) == 1
        assert len(chat.batches[0]) == 4
        assert len(chat.messages) == 1
        assert bsink.pending_count == 0
    finally:
        bsink.close()

    # max_events flushes immediately without waiting for timer
    chat2 = _BatchMemSink()
    bsink2 = BatchingSink(MultiSink([chat2]), window_s=60.0, max_events=3)
    try:
        for i in range(3):
            rec = store.record(AlertEvent(kind="started", service=f"aither-m{i}", message="powered on"))
            bsink2.deliver(rec)
        assert len(chat2.batches) == 1
        assert len(chat2.batches[0]) == 3
        assert len(chat2.messages) == 1
    finally:
        bsink2.close()


def test_watcher_mutes_periodic_repeat_failures_and_unmutes_on_recovery(tmp_path):
    kp = tmp_path / "k.pem"
    store = AlertStore(tmp_path / "rf", key_path=kp)
    mem = _MemSink()
    journal_calls = []

    w = LifecycleWatcher(
        store,
        MultiSink([mem]),
        meta_fn=lambda u: {},
        journal_fn=lambda u, n: journal_calls.append(u) or ["err line"],
        unit_type_fn=lambda u: "oneshot",
        repeat_fail_window_s=1800.0,
        repeat_fail_max=2,
        repeat_fail_mute_s=3600.0,
    )

    # 10 repeated failures from a broken timer produce only 2 alerts + 1 mute notice (and only 2 bundles)
    for _ in range(10):
        w.handle_systemd("aither-toolcache-repair.service", MSG_FAILED, "Failed to start toolcache")

    kinds = [r["event"].kind for r in mem.sent]
    assert kinds == ["failed", "failed", "flapping"]
    assert len(journal_calls) == 2

    # Oneshot recovery (MSG_STARTED) silently clears the failure mute without emitting routine start spam
    assert w.handle_systemd("aither-toolcache-repair.service", MSG_STARTED) is None
    assert len(mem.sent) == 3

    # A subsequent failure after recovery alerts again
    w.handle_systemd("aither-toolcache-repair.service", MSG_FAILED, "Failed again")
    assert len(mem.sent) == 4
    assert mem.sent[-1]["event"].kind == "failed"


def test_store_concurrent_appends_preserve_valid_awdit_chain(tmp_path):
    kp = tmp_path / "k.pem"
    store = AlertStore(tmp_path / "conc", key_path=kp)
    errors = []

    def worker(idx: int):
        try:
            for j in range(5):
                store.record(AlertEvent(kind="info", service=f"svc-{idx}", message=f"msg-{j}"))
        except Exception as exc:  # noqa: BLE001
            errors.append(exc)

    threads = [threading.Thread(target=worker, args=(i,)) for i in range(6)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()

    assert not errors
    ver = store.verify()
    assert ver["ok"] is True and ver["code"] == 0 and ver["records"] == 30


def test_discord_sink_falls_back_to_configured_container(monkeypatch):
    import subprocess
    from awlert.delivery import DiscordOpsSink

    calls = []

    def fake_check_output(cmd, **kwargs):
        calls.append(cmd)
        container = cmd[2]
        if container != "awdiscord":
            raise subprocess.CalledProcessError(125, cmd)
        if cmd[1] == "inspect":
            return b"10.89.2.250\n"
        return json.dumps({"inbox": "tok-123", "ops": "1571414107880431648", "bot": "bot-xyz"}).encode()

    monkeypatch.delenv("AWLERT_DISCORD_CONTAINER", raising=False)
    monkeypatch.delenv("AWDISCORD_INBOX_URL", raising=False)
    monkeypatch.delenv("AWDISCORD_INBOX_TOKEN", raising=False)
    monkeypatch.delenv("AWDISCORD_BOT_TOKEN", raising=False)
    monkeypatch.delenv("DISCORD_BOT_TOKEN", raising=False)
    monkeypatch.setattr(subprocess, "check_output", fake_check_output)

    sink = DiscordOpsSink(container="custom-discord")
    assert sink.container == "awdiscord"
    assert sink._inbox_url == "http://10.89.2.250:8371"
    assert sink._inbox_token == "tok-123"
    assert sink._ops_channel == "1571414107880431648"
    assert sink._bot_token == "bot-xyz"
