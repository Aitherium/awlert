"""CLI entrypoint for ``awlert``.

Exit codes match the aw* contract:
  0 = ok / verified
  1 = real verification failure / tamper detected
  2 = could not judge (missing log, bad input)
"""
from __future__ import annotations

import argparse
import contextlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

import awshare

from awlert.crypto import (
    decrypt_envelope,
    derive_transport_key,
    encrypt_envelope,
    ensure_seal_key,
    verify_alert,
)
from awlert.delivery import BatchingSink, MultiSink, create_receiver_server
from awlert.store import AlertEvent, AlertStore
from awlert.watcher import LifecycleWatcher


def _self_test() -> int:
    """Prove awdit + awseal + awshare + AES-256-GCM encryption + tamper detection."""
    tmp = Path(tempfile.mkdtemp(prefix="awlert-selftest-"))
    try:
        key_path = tmp / "seal.key"
        store = AlertStore(tmp / "state", key_path=key_path)
        ev = AlertEvent(
            kind="updated",
            service="aither-selftest",
            message="self-test atomic roll",
            old_image="aaaa1111bbbb",
            new_image="cccc2222dddd",
            revision="deadbeef",
        )
        rec = store.record(ev, bundle=True, journal_lines=["line 1", "line 2"])
        ver = verify_alert(rec["envelope"])
        assert ver["ok"] and ver["signature_ok"] and ver["content_ok"], f"seal failed: {ver}"

        # Tamper detection
        bad = json.loads(json.dumps(rec["envelope"]))
        bad["payload"]["message"] = "tampered"
        assert verify_alert(bad)["ok"] is False, "tamper was not caught!"

        # AES-256-GCM encryption round-trip
        tkey = derive_transport_key("awlert-self-test-key")
        wire = encrypt_envelope(rec["envelope"], tkey)
        assert wire["kind"] == "awlert.encrypted"
        plain = decrypt_envelope(wire, tkey)
        assert verify_alert(plain, expect_key=ver["pubkey"])["ok"] is True

        # awdit chain verify
        ch = store.verify()
        assert ch["ok"] is True and ch["code"] == 0, f"awdit failed: {ch}"

        # awshare sealed bundle fetch + verify
        fetch_dest = tmp / "fetched"
        awshare.fetch(Path(ev.bundle_manifest), fetch_dest, expect_key=ver["pubkey"])
        assert (fetch_dest / "event.json").exists()

        print(json.dumps({
            "self_test": "PASS",
            "awdit": "ok",
            "awseal": ver["pubkey"][:16] + "...",
            "awshare_bundle": ev.bundle_sha256[:16] + "...",
            "aes256_gcm": "ok",
        }, indent=2))
        return 0
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(
        prog="awlert",
        description="Verifiable, Ed25519-sealed, encrypted fleet lifecycle alerts (awdit + awseal + awshare + awtunnel + awrelay)",
    )
    ap.add_argument("--self-test", action="store_true", help="Prove awdit + awseal + awshare + encryption rules hold")
    sub = ap.add_subparsers(dest="cmd")

    p_emit = sub.add_parser("emit", help="Sign, audit-log, and deliver one lifecycle alert")
    p_emit.add_argument("kind", help="restarting|restarted|updated|started|stopped|failed|migrated|atomic_staged|info")
    p_emit.add_argument("service", help="Service or node name (e.g. awdiscord)")
    p_emit.add_argument("message", nargs="?", default="lifecycle event")
    p_emit.add_argument("--severity", default="info", choices=["info", "warn", "crit"])
    p_emit.add_argument("--bundle", action="store_true", help="Also publish a sealed awshare incident bundle")
    p_emit.add_argument("--no-deliver", action="store_true", help="Only sign & append to awdit without sending to sinks")

    p_watch = sub.add_parser("watch", help="Watch systemd PID 1 + podman + awnix bootc atomic updates forever")
    p_watch.add_argument(
        "--batch-window",
        type=float,
        default=float(os.getenv("AWLERT_BATCH_WINDOW_S", "300")),
        help="Coalesce Discord/relay alerts into one bulk digest every N seconds (0 = immediate, default 300)",
    )
    p_watch.add_argument(
        "--batch-max",
        type=int,
        default=int(os.getenv("AWLERT_BATCH_MAX_EVENTS", "50")),
        help="Flush bulk digest early once N alerts are queued (default 50)",
    )
    sub.add_parser("verify", help="Verify the awdit hash chain (exit 0 ok, 1 problem, 2 missing)")

    p_tail = sub.add_parser("tail", help="Show the last N alerts from the awdit chain")
    p_tail.add_argument("-n", type=int, default=15)

    sub.add_parser("status", help="Show awdit status, awseal pubkey, and configured sinks")

    p_listen = sub.add_parser("listen", help="Run a verified/decrypting alert receiver (optionally via awtunnel)")
    p_listen.add_argument("--host", default="127.0.0.1")
    p_listen.add_argument("--port", type=int, default=8395)
    p_listen.add_argument("--expect-key", default="", help="Pin sender Ed25519 pubkey hex")
    p_listen.add_argument("--tunnel", action="store_true", help="Expose receiver over TLS via awtunnel up")

    args = ap.parse_args(argv)
    if args.self_test:
        return _self_test()
    if not args.cmd:
        ap.print_help()
        return 2

    store = AlertStore()

    if args.cmd == "emit":
        ev = AlertEvent(kind=args.kind, service=args.service, message=args.message, severity=args.severity)
        rec = store.record(ev, bundle=args.bundle)
        deliveries = [] if args.no_deliver else MultiSink().deliver(rec)
        print(json.dumps({
            "seq": rec["seq"],
            "event_id": ev.event_id,
            "sha256": rec["envelope"]["sha256"][:16],
            "pubkey": rec["envelope"]["pubkey"][:16],
            "bundle_manifest": ev.bundle_manifest or None,
            "deliveries": deliveries,
            "formatted": rec["formatted"],
        }, indent=2))
        return 0

    if args.cmd == "verify":
        res = store.verify()
        print(json.dumps(res, indent=2))
        return int(res["code"])

    if args.cmd == "tail":
        rows = store.tail(args.n)
        for r in rows:
            print(json.dumps(r))
        return 0

    if args.cmd == "status":
        pub = ensure_seal_key(store.key_path)
        ver = store.verify()
        print(json.dumps({
            "root": str(store.root),
            "log_path": str(store.log_path),
            "awdit_ok": ver["ok"],
            "awdit_records": ver.get("records"),
            "awseal_pubkey": pub,
            "awrelay_configured": bool(os.getenv("AWRELAY_URL") and os.getenv("AWRELAY_TOKEN")),
            "webhook_configured": bool(os.getenv("AWLERT_WEBHOOK_URL")),
            "encryption_enabled": bool(os.getenv("AWLERT_ENCRYPT_KEY")),
            "batch_window_s": float(os.getenv("AWLERT_BATCH_WINDOW_S", "300")),
            "batch_max_events": int(os.getenv("AWLERT_BATCH_MAX_EVENTS", "50")),
        }, indent=2))
        return 0

    if args.cmd == "watch":
        ensure_seal_key(store.key_path)
        multi = MultiSink()
        sink = BatchingSink(multi, window_s=args.batch_window, max_events=args.batch_max) if args.batch_window > 0 else multi
        watcher = LifecycleWatcher(store, sink)
        return watcher.run_forever()

    if args.cmd == "listen":
        srv = create_receiver_server(
            store,
            host=args.host,
            port=args.port,
            encrypt_secret=os.getenv("AWLERT_ENCRYPT_KEY", ""),
            expect_key=args.expect_key,
        )
        tun_proc = None
        if args.tunnel:
            awtunnel_bin = shutil.which("awtunnel")
            if awtunnel_bin:
                tun_proc = subprocess.Popen([awtunnel_bin, "up", "--port", str(args.port)])
            else:
                tun_proc = subprocess.Popen(
                    [sys.executable, "-m", "awtunnel", "up", "--port", str(args.port)]
                )
        print(f"awlert receiver listening on http://{args.host}:{args.port}/ingest", flush=True)
        try:
            srv.serve_forever()
        except KeyboardInterrupt:
            pass
        finally:
            srv.server_close()
            if tun_proc is not None:
                with contextlib.suppress(OSError):
                    try:
                        tun_proc.terminate()
                        tun_proc.wait(timeout=5)
                    except subprocess.TimeoutExpired:
                        tun_proc.kill()
                        tun_proc.wait(timeout=2)
        return 0

    return 2


if __name__ == "__main__":
    raise SystemExit(main())
