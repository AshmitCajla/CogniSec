"""Retention keeps a verifiable audit log. Known detection limits are recorded, not hidden."""
import time

import pytest

from ngfw.audit import AuditLog
from ngfw.compliance.retention import RetentionPolicy, pseudonymise, purge_expired
from ngfw.firewall.protections import ProtectionConfig, ProtectionEngine

KEY = "k" * 40


def test_compaction_gives_a_valid_log_and_keeps_the_original(tmp_path):
    p, now = str(tmp_path / "a.jsonl"), time.time()
    log = AuditLog(p, KEY)
    for days in (400, 300, 10, 1):
        log.append({"type": "flow", "ts": now - days * 86400, "n": days})
    out = purge_expired(p, RetentionPolicy("cert-in"), now=now, key=KEY)
    assert (out["purged"], out["kept"]) == (2, 2)
    new = AuditLog.verify(out["output"], KEY)
    assert new["valid"] and new["records_checked"] == 3
    assert AuditLog(out["output"], KEY).search(kind="retention_compaction")[0]["original_last_hash"] == log.prev
    assert AuditLog.verify(p, KEY)["records_checked"] == 4          # the original is unchanged
    with pytest.raises(FileExistsError):
        purge_expired(p, RetentionPolicy("cert-in"), now=now, key=KEY)
    hold = purge_expired(p, RetentionPolicy("hold", legal_hold=True), str(tmp_path / "h"), now, KEY)
    assert hold["purged"] == 0


def test_damaged_log_is_not_compacted(tmp_path):
    p = str(tmp_path / "a.jsonl")
    AuditLog(p, KEY).append({"ts": 1.0})
    with open(p, "a") as f:
        f.write("{}\n")
    with pytest.raises(ValueError, match="damaged"):
        purge_expired(p, RetentionPolicy("x"), key=KEY)


def test_pseudonyms_need_a_real_key(monkeypatch):
    monkeypatch.delenv("PSEUDONYM_KEY", raising=False)
    with pytest.raises(ValueError):
        pseudonymise({"user": "ann"})
    a, b = (pseudonymise({"user": "ann"}, key=k * 20)["user"] for k in "xy")
    assert a.startswith("px_") and a != b


def scan(gap_s, ports=200):
    e = ProtectionEngine(ProtectionConfig())
    feats = {"proto_tcp": 1, "fwd_pkts": 1, "syn_cnt": 1, "fwd_bytes": 60}
    return any(e.check("198.51.100.1", "10.0.0.1", p, feats, ts=1000 + p * gap_s) for p in range(1, ports + 1)
               if p not in ProtectionConfig().auth_ports)


def test_known_limit_slow_scans_evade_the_rate_based_rules():
    """Documents a real limitation: these rules are NOT immune to evasion."""
    assert scan(0.1)            # fast scan: caught
    assert not scan(1.0)        # one port a second: about 11 in each 10-second window, below 15
