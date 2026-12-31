"""Real-time systemd, podman image-diff, and awnix atomic bootc lifecycle watcher."""
from __future__ import annotations

import collections
import json
import os
import re
import shutil
import signal
import subprocess
import threading
import time
from typing import Any, Callable, Dict, List, Optional, Tuple

from awlert.delivery import BatchingSink, MultiSink
from awlert.store import AlertEvent, AlertStore

# Standard systemd PID 1 catalog MESSAGE_IDs
MSG_STARTING = "7d4958e842da4a758f6c1cdc7b36dcc5"
MSG_STARTED = "39f53479d3a045ac8e11786248231fbf"
MSG_STOPPING = "de5b426a63be47a7b6ac3eaac82e2f6f"
MSG_STOPPED = "9d1aaa27d60140bd96365438aad20286"
MSG_FAILED = "be02cf6855d2428ba40df7e9d022f03d"
MSG_RELOADED = "7b05ebc668384222baa8881179cfda54"

UNIT_RE = re.compile(
    os.getenv(
        "AWLERT_UNIT_RE",
        r"^(?:aither-[A-Za-z0-9_.@-]+|bootc[A-Za-z0-9_.-]*|rpm-ostreed)\.service$",
    )
)
IGNORE_RE = re.compile(
    os.getenv(
        "AWLERT_IGNORE_RE",
        r"^(?:aither-license|aither-awlert|aither-lifecycle-herald|aither-.*-timer|"
        r"aither-.*-backup|aither-.*-watchdog|aither-.*-volume|aither-network)\.service$",
    )
)

STOP_GRACE_S = float(os.getenv("AWLERT_STOP_GRACE_S", "6.0"))
RESTART_WINDOW_S = float(os.getenv("AWLERT_RESTART_WINDOW_S", "90.0"))
STORM_WINDOW_S = float(os.getenv("AWLERT_STORM_WINDOW_S", "300.0"))
STORM_MAX_EVENTS = int(os.getenv("AWLERT_STORM_MAX_EVENTS", "4"))
STORM_MUTE_S = float(os.getenv("AWLERT_STORM_MUTE_S", "600.0"))
# Periodic failing timers (e.g. every 3-10m) slip under the 5m storm window; mute after 2 repeats in 30m.
REPEAT_FAIL_WINDOW_S = float(os.getenv("AWLERT_REPEAT_FAIL_WINDOW_S", "1800.0"))
REPEAT_FAIL_MAX = int(os.getenv("AWLERT_REPEAT_FAIL_MAX", "2"))
REPEAT_FAIL_MUTE_S = float(os.getenv("AWLERT_REPEAT_FAIL_MUTE_S", "3600.0"))


def short_unit(unit: str) -> str:
    return unit[:-8] if unit.endswith(".service") else unit


def systemd_unit_type(unit: str) -> str:
    """Return systemd ``Type`` (e.g. ``simple``, ``notify``, ``oneshot``) for ``unit``."""
    try:
        return subprocess.check_output(
            ["systemctl", "show", "-p", "Type", "--value", unit],
            timeout=3, stderr=subprocess.DEVNULL,
        ).decode("utf-8", "replace").strip().lower()
    except Exception:  # noqa: BLE001
        return ""


def podman_container_meta(unit: str) -> Dict[str, str]:
    """Return ``{name, image_id, rev}`` for the podman container backing ``unit``."""
    try:
        out = subprocess.check_output(
            [
                "podman", "ps", "-a",
                "--filter", f"label=PODMAN_SYSTEMD_UNIT={unit}",
                "--format", "{{.Names}}|{{.ImageID}}|{{.Labels}}",
            ],
            timeout=4, stderr=subprocess.DEVNULL,
        ).decode("utf-8", "replace").strip()
        if not out:
            return {}
        parts = out.splitlines()[0].split("|", 2)
        name = parts[0]
        img = (parts[1] if len(parts) > 1 else "")[:12]
        labels = parts[2] if len(parts) > 2 else ""
        m = re.search(r"org\.opencontainers\.image\.revision[=:]\s*([0-9a-f]{6,40})", labels)
        rev = m.group(1)[:8] if m else ""
        return {"name": name, "image_id": img, "rev": rev}
    except Exception:  # noqa: BLE001
        return {}


_SECRET_LINE_RE = re.compile(
    r"(?:(?:TOKEN|SECRET|PASSWORD|API_KEY)\s*=|Authorization:\s*Bearer\s+\S+|\baither_sk_\S+|\bghp_[A-Za-z0-9]{20,}|\bsk-[A-Za-z0-9_-]{20,})",
    re.IGNORECASE,
)


def unit_journal_tail(unit: str, lines: int = 60) -> List[str]:
    """Collect the last ``lines`` of journalctl output for incident bundling."""
    try:
        out = subprocess.check_output(
            ["journalctl", "-u", unit, "-n", str(lines), "--no-pager"],
            timeout=4, stderr=subprocess.DEVNULL,
        ).decode("utf-8", "replace")
        # Redact obvious token/secret/bearer lines before sealing into an incident bundle
        return [
            ln for ln in out.splitlines()
            if not _SECRET_LINE_RE.search(ln)
        ]
    except Exception:  # noqa: BLE001
        return []


def read_bootc_snapshot() -> Dict[str, str]:
    """Read current awnix atomic bootc deployment digests (booted / staged / rollback)."""
    if not shutil.which("bootc"):
        return {}
    try:
        raw = subprocess.check_output(
            ["bootc", "status", "--json"],
            timeout=5, stderr=subprocess.DEVNULL,
        ).decode("utf-8", "replace")
        doc = json.loads(raw or "{}")
        st = doc.get("status") or {}

        def _digest(slot: Any) -> str:
            if not isinstance(slot, dict):
                return ""
            img = slot.get("image") or {}
            ref = str((img.get("image") or {}).get("image") or "")
            dig = str(img.get("imageDigest") or "")[:19]
            ver = str(img.get("version") or "")
            return " ".join(x for x in (ref, ver, dig) if x).strip()

        return {
            "booted": _digest(st.get("booted")),
            "staged": _digest(st.get("staged")),
            "rollback": _digest(st.get("rollback")),
        }
    except Exception:  # noqa: BLE001
        return {}


class LifecycleWatcher:
    """Coalesces systemd, podman, and bootc transitions into signed awlert records."""

    def __init__(
        self,
        store: AlertStore,
        sink: MultiSink | BatchingSink,
        *,
        meta_fn: Callable[[str], Dict[str, str]] = podman_container_meta,
        journal_fn: Callable[[str, int], List[str]] = unit_journal_tail,
        unit_type_fn: Callable[[str], str] = systemd_unit_type,
        stop_grace_s: float = STOP_GRACE_S,
        repeat_fail_window_s: float = REPEAT_FAIL_WINDOW_S,
        repeat_fail_max: int = REPEAT_FAIL_MAX,
        repeat_fail_mute_s: float = REPEAT_FAIL_MUTE_S,
    ) -> None:
        self.store = store
        self.sink = sink
        self._meta = meta_fn
        self._journal = journal_fn
        self._unit_type_fn = unit_type_fn
        self._unit_types: Dict[str, str] = {}
        self._stop_grace_s = stop_grace_s
        self._repeat_fail_window_s = repeat_fail_window_s
        self._repeat_fail_max = repeat_fail_max
        self._repeat_fail_mute_s = repeat_fail_mute_s
        self._lock = threading.Lock()
        self._stopped_at: Dict[str, float] = {}
        self._stop_timers: Dict[str, threading.Timer] = {}
        self._last_meta: Dict[str, Dict[str, str]] = {}
        self._event_times: Dict[str, collections.deque] = {}
        self._muted_until: Dict[str, float] = {}
        self._fail_times: Dict[str, collections.deque] = {}
        self._fail_muted_until: Dict[str, float] = {}

    def _is_oneshot(self, unit: str) -> bool:
        with self._lock:
            cached = self._unit_types.get(unit)
        if cached is None:
            cached = self._unit_type_fn(unit)
            with self._lock:
                self._unit_types[unit] = cached
        return cached == "oneshot"

    def _allow_failure(self, unit: str, now: float) -> Tuple[bool, bool]:
        if now < self._fail_muted_until.get(unit, 0.0):
            return False, False
        dq = self._fail_times.setdefault(unit, collections.deque())
        while dq and now - dq[0] > self._repeat_fail_window_s:
            dq.popleft()
        dq.append(now)
        if len(dq) > self._repeat_fail_max:
            self._fail_muted_until[unit] = now + self._repeat_fail_mute_s
            return False, True
        return True, False

    def _clear_fail_mute(self, unit: str) -> None:
        self._fail_muted_until.pop(unit, None)
        self._fail_times.pop(unit, None)

    def _allow(self, unit: str, now: float) -> Tuple[bool, bool]:
        if now < self._muted_until.get(unit, 0.0):
            return False, False
        dq = self._event_times.setdefault(unit, collections.deque())
        while dq and now - dq[0] > STORM_WINDOW_S:
            dq.popleft()
        dq.append(now)
        if len(dq) > STORM_MAX_EVENTS:
            self._muted_until[unit] = now + STORM_MUTE_S
            return False, True
        return True, False

    def emit(
        self,
        unit: str,
        event: AlertEvent,
        *,
        bundle: bool = False,
        journal_lines: List[str] | None = None,
    ) -> Optional[Dict[str, Any]]:
        now = time.monotonic()
        with self._lock:
            ok, storm = self._allow(unit, now)
        if storm:
            ev = AlertEvent(
                kind="flapping",
                service=short_unit(unit),
                severity="warn",
                message=f"flapping ({STORM_MAX_EVENTS + 1}+ lifecycle events in 5m) — alerts muted for {int(STORM_MUTE_S // 60)}m",
            )
            rec = self.store.record(ev)
            self.sink.deliver(rec)
            return rec
        if not ok:
            return None
        rec = self.store.record(event, bundle=bundle, journal_lines=journal_lines or ())
        self.sink.deliver(rec)
        return rec

    def _cancel_stop_timer(self, unit: str) -> None:
        t = self._stop_timers.pop(unit, None)
        if t is not None:
            t.cancel()

    def handle_systemd(self, unit: str, msg_id: str, message: str = "") -> Optional[Dict[str, Any]]:
        if not unit or not UNIT_RE.match(unit) or IGNORE_RE.match(unit):
            return None
        # Periodic Type=oneshot timer units only alert on failure (never routine start/stop spam)
        if msg_id != MSG_FAILED and self._is_oneshot(unit):
            if msg_id == MSG_STARTED:
                with self._lock:
                    self._clear_fail_mute(unit)
            return None
        name = short_unit(unit)
        now = time.monotonic()

        if msg_id == MSG_STOPPING:
            with self._lock:
                if unit not in self._last_meta:
                    m = self._meta(unit)
                    if m:
                        self._last_meta[unit] = m
                self._stopped_at[unit] = now
            if unit.endswith("awdiscord.service"):
                return self.emit(
                    unit,
                    AlertEvent(kind="restarting", service=name, message="restarting / updating — back in ~15s"),
                )
            return None

        if msg_id == MSG_STOPPED:
            with self._lock:
                self._stopped_at.setdefault(unit, now)
                self._cancel_stop_timer(unit)
                t = threading.Timer(self._stop_grace_s, self._confirm_stopped, args=(unit,))
                t.daemon = True
                self._stop_timers[unit] = t
                t.start()
            return None

        if msg_id == MSG_STARTING:
            with self._lock:
                self._cancel_stop_timer(unit)
            return None

        if msg_id == MSG_STARTED:
            with self._lock:
                self._cancel_stop_timer(unit)
                self._clear_fail_mute(unit)
                down_since = self._stopped_at.pop(unit, None)
                prev_meta = dict(self._last_meta.get(unit) or {})
            new_meta = self._meta(unit)
            if new_meta:
                with self._lock:
                    self._last_meta[unit] = new_meta
            if down_since is not None and (now - down_since) <= RESTART_WINDOW_S:
                down_s = max(1, int(round(now - down_since)))
                old_img = prev_meta.get("image_id", "")
                new_img = new_meta.get("image_id", "")
                new_rev = new_meta.get("rev", "")
                if old_img and new_img and old_img != new_img:
                    return self.emit(
                        unit,
                        AlertEvent(
                            kind="updated",
                            service=name,
                            message="updated & back online",
                            down_s=down_s,
                            old_image=old_img,
                            new_image=new_img,
                            revision=new_rev,
                        ),
                        bundle=True,
                    )
                return self.emit(
                    unit,
                    AlertEvent(kind="restarted", service=name, message="restarted & back online", down_s=down_s),
                )
            return self.emit(
                unit,
                AlertEvent(
                    kind="started",
                    service=name,
                    message="powered on",
                    new_image=new_meta.get("image_id", ""),
                    revision=new_meta.get("rev", ""),
                ),
            )

        if msg_id == MSG_FAILED:
            with self._lock:
                self._cancel_stop_timer(unit)
                self._stopped_at.setdefault(unit, now)
                ok_fail, repeated = self._allow_failure(unit, now)
            if repeated:
                mute_min = max(1, int(round(self._repeat_fail_mute_s / 60)))
                win_min = max(1, int(round(self._repeat_fail_window_s / 60)))
                return self.emit(
                    unit,
                    AlertEvent(
                        kind="flapping",
                        service=name,
                        severity="warn",
                        message=f"failing repeatedly ({self._repeat_fail_max + 1}+ times in {win_min}m) — failure alerts muted for {mute_min}m",
                    ),
                )
            if not ok_fail:
                return None
            lines = self._journal(unit, 60)
            return self.emit(
                unit,
                AlertEvent(
                    kind="failed",
                    service=name,
                    severity="crit",
                    message=(message or "service failed").strip()[:160],
                ),
                bundle=True,
                journal_lines=lines,
            )

        if msg_id == MSG_RELOADED:
            return self.emit(
                unit,
                AlertEvent(kind="reloaded", service=name, message="reloaded configuration"),
            )
        return None

    def _confirm_stopped(self, unit: str) -> None:
        with self._lock:
            self._stop_timers.pop(unit, None)
            if unit not in self._stopped_at:
                return
        self.emit(
            unit,
            AlertEvent(kind="stopped", service=short_unit(unit), severity="warn", message="shut down / stopped"),
        )

    def watch_bootc_loop(self, stop_evt: threading.Event, interval_s: float = 30.0) -> None:
        prev = read_bootc_snapshot()
        while not stop_evt.is_set():
            if stop_evt.wait(interval_s):
                break
            cur = read_bootc_snapshot()
            if not cur or cur == prev:
                continue
            if cur.get("staged") and cur.get("staged") != prev.get("staged"):
                self.emit(
                    "bootc.service",
                    AlertEvent(
                        kind="atomic_staged",
                        service="awnix-atomic",
                        message=f"atomic update staged: `{cur['staged']}` (ready for switch/reboot)",
                        new_image=cur["staged"],
                    ),
                    bundle=True,
                )
            if cur.get("booted") and cur.get("booted") != prev.get("booted"):
                self.emit(
                    "bootc.service",
                    AlertEvent(
                        kind="atomic_booted",
                        service="awnix-atomic",
                        message="atomic OS migrated to new deployment",
                        old_image=prev.get("booted", ""),
                        new_image=cur["booted"],
                    ),
                    bundle=True,
                )
            prev = cur

    def run_forever(self) -> int:
        stop_evt = threading.Event()
        active_proc: List[Optional[subprocess.Popen]] = [None]

        def _handle_stop(signum, _frame):
            stop_evt.set()
            p = active_proc[0]
            if p is not None:
                try:
                    p.terminate()
                except OSError:
                    pass

        for sig in (signal.SIGTERM, signal.SIGINT):
            try:
                signal.signal(sig, _handle_stop)
            except (ValueError, OSError):
                pass

        threading.Thread(
            target=self.watch_bootc_loop, args=(stop_evt,),
            name="awlert-bootc", daemon=True,
        ).start()
        batch_info = ""
        if isinstance(self.sink, BatchingSink) and self.sink.window_s > 0:
            batch_info = f" (bulk digest window={int(self.sink.window_s)}s, max={self.sink.max_events})"
        print(f"[awlert] watching systemd PID 1 + podman updates + awnix bootc atomic state{batch_info}", flush=True)
        cmd = ["journalctl", "-f", "-n", "0", "-o", "json", "_PID=1"]
        try:
            while not stop_evt.is_set():
                proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
                active_proc[0] = proc
                try:
                    assert proc.stdout is not None
                    for line in proc.stdout:
                        if stop_evt.is_set():
                            break
                        line = line.strip()
                        if not line:
                            continue
                        try:
                            rec = json.loads(line)
                        except ValueError:
                            continue
                        unit = str(rec.get("UNIT") or rec.get("USER_UNIT") or "")
                        msg_id = str(rec.get("MESSAGE_ID") or "")
                        message = str(rec.get("MESSAGE") or "")
                        if unit and msg_id:
                            self.handle_systemd(unit, msg_id, message)
                except KeyboardInterrupt:
                    stop_evt.set()
                    break
                finally:
                    active_proc[0] = None
                    try:
                        proc.terminate()
                        proc.wait(timeout=3)
                    except subprocess.TimeoutExpired:
                        try:
                            proc.kill()
                            proc.wait(timeout=2)
                        except OSError:
                            pass
                    except OSError:
                        pass
                if not stop_evt.is_set():
                    stop_evt.wait(2.0)
        finally:
            stop_evt.set()
            if hasattr(self.sink, "close"):
                self.sink.close()
        return 0
