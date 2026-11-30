"""Background jobs: scheduled backups, and early warnings about disk space and certificates.

They run in their own thread, so a slow disk or a large backup cannot delay rule expiry. A job
that fails is audited, shown in readiness, and tried again. It never stops the firewall.

* ``NGFW_BACKUP_EVERY_H`` - hours between scheduled backups (0, the default, turns them off)
* ``NGFW_BACKUP_KEEP`` - how many *scheduled* backups to keep. Manual backups are never deleted
* ``NGFW_TLS_CERT_FILE`` - a PEM certificate to watch, if something other than Caddy renews it
* ``NGFW_MIN_FREE_MB`` - free disk space below which readiness fails
"""
from __future__ import annotations

import logging
import os
import shutil
import threading
import time

from . import backup

log = logging.getLogger("ngfw.maintenance")


def _number(name: str, default: float, low: float, high: float) -> float:
    raw = os.getenv(name, "")
    try:
        v = float(raw) if raw else default
    except ValueError:
        v = float("nan")
    if not low <= v <= high:        # also catches NaN
        raise ValueError(f"{name} must be a number from {low:g} to {high:g}, not {raw!r}")
    return v


def settings() -> dict:
    return {"every_h": _number("NGFW_BACKUP_EVERY_H", 0, 0, 24 * 31), "keep": int(_number("NGFW_BACKUP_KEEP", 7, 1, 1000)),
            "min_free_mb": _number("NGFW_MIN_FREE_MB", 200, 0, 1e9), "cert": os.getenv("NGFW_TLS_CERT_FILE", "")}


def certificate(path: str, now: float | None = None) -> dict:
    """Days until the first certificate in a PEM file expires."""
    from cryptography import x509
    now = time.time() if now is None else now
    try:
        with open(path, "rb") as f:
            cert = x509.load_pem_x509_certificate(f.read(1 << 20))
    except (OSError, ValueError) as e:
        return {"path": path, "status": "unreadable", "detail": str(e)[:200]}
    start, end = cert.not_valid_before_utc.timestamp(), cert.not_valid_after_utc.timestamp()
    days = (end - now) / 86400
    status = ("not_yet_valid" if now < start else "expired" if days <= 0 else "expiring_soon" if days < 21 else "ok")
    return {"path": path, "status": status, "days_left": round(days, 1), "expires": end}


def free_mb(path: str) -> float:
    path = os.path.abspath(path)
    while not os.path.isdir(path):
        path = os.path.dirname(path)
    return shutil.disk_usage(path).free / 1e6


class Maintenance:
    def __init__(self, ngfw, store, policy_path: str, backup_dir, tick: float = 30.0):
        self.ngfw, self.store, self.policy, self.backup_dir, self.tick = ngfw, store, policy_path, backup_dir, tick
        self.cfg = settings()           # a bad setting stops startup
        self.backup_error: str | None = None
        self.next_try = 0.0
        self.disk_ok = True
        self.cert: dict | None = None
        self._cert_checked = 0.0
        self._cert_warned = ""
        self.stop = threading.Event()
        self.thread = threading.Thread(target=self._run, name="maintenance", daemon=True)

    def start(self) -> None:
        self.thread.start()

    def close(self) -> None:
        self.stop.set()
        if self.thread.is_alive():
            self.thread.join(timeout=10)

    def _run(self) -> None:
        while not self.stop.wait(self.tick):
            try:
                self.run_once()
            except Exception:
                log.exception("maintenance failed")

    def run_once(self, now: float | None = None) -> None:
        now = time.time() if now is None else now
        self._disk()
        self._certificate(now)
        self._backup(now)

    def _disk(self) -> None:
        free = free_mb(os.path.dirname(os.path.abspath(self.ngfw.audit.path)))
        ok = free >= self.cfg["min_free_mb"]
        if ok != self.disk_ok:
            self.disk_ok = ok
            self.ngfw.record_admin("system", "DISK_SPACE_OK" if ok else "DISK_SPACE_LOW",
                                   f"{free:.0f} MB free (the minimum is {self.cfg['min_free_mb']:.0f} MB)",
                                   "info" if ok else "critical")

    def _certificate(self, now: float) -> None:
        if not self.cfg["cert"] or now - self._cert_checked < 3600:
            return
        self._cert_checked = now
        self.cert = certificate(self.cfg["cert"], now)
        key = f"{self.cert['status']}:{int(now // 86400)}"      # a reminder once a day
        if self.cert["status"] != "ok" and key != self._cert_warned:
            self._cert_warned = key
            self.ngfw.record_admin("system", "CERTIFICATE_PROBLEM",
                                   f"{self.cert['path']}: {self.cert['status'].replace('_', ' ')}"
                                   + (f", {self.cert['days_left']} day(s) left" if "days_left" in self.cert else ""),
                                   "high" if self.cert["status"] == "expiring_soon" else "critical")

    def _backup(self, now: float) -> None:
        if not self.cfg["every_h"] or now < self.next_try:
            return
        folder = self.backup_dir()
        mine = [b for b in backup.listing(folder) if b["scheduled"]]
        newest = max((b["created"] for b in mine), default=0.0)
        # a file dated in the future (after a clock change) must not stop backups
        if newest <= now and now - newest < self.cfg["every_h"] * 3600:
            return
        try:
            name = os.path.basename(backup.create(self.store, self.ngfw.audit, self.policy, folder, scheduled=True))
        except Exception as e:
            first, self.backup_error = self.backup_error is None, f"{type(e).__name__}: {e}"[:300]
            self.next_try = now + 600
            log.error("scheduled backup failed: %s", e)
            if first:
                self.ngfw.record_admin("system", "BACKUP_FAILED", f"scheduled backup failed: {self.backup_error}", "high")
            return
        self.backup_error = None
        self.ngfw.record_admin("system", "BACKUP_CREATE", f"scheduled backup {name} created and verified")
        # only after a new backup was verified, and only ones that this job made
        mine = sorted((b for b in backup.listing(folder) if b["scheduled"]), key=lambda b: -b["created"])
        for old in mine[self.cfg["keep"]:]:
            if old["name"] != name:
                os.unlink(os.path.join(folder, old["name"]))
                self.ngfw.record_admin("system", "BACKUP_DELETE",
                                       f"deleted old scheduled backup {old['name']} (keeping {self.cfg['keep']})")

    def status(self) -> dict:
        return {"backup_every_h": self.cfg["every_h"], "backup_keep": self.cfg["keep"], "backup_error": self.backup_error,
                "disk_ok": self.disk_ok, "certificate": self.cert}

    def checks(self) -> dict[str, bool]:
        out = {"disk_space": self.disk_ok}
        if self.cfg["every_h"]:
            out["scheduled_backups"] = self.backup_error is None
        if self.cfg["cert"]:
            out["certificate"] = self.cert is None or self.cert["status"] in ("ok", "expiring_soon")
        return out
