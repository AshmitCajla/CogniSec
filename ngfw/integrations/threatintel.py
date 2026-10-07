"""Threat-intelligence ingestion: STIX/TAXII 2.1 and MISP.

Pulls indicators of compromise (malicious IPs, domains, JA3 hashes) from external feeds and
exposes fast membership checks the pipeline uses to (a) short-circuit to a block on a known-bad
peer and (b) raise the UEBA/risk weight of flows that touch a listed indicator. Feeds refresh
on a schedule. With no feed configured it runs empty (offline-safe).

Config (env):
  TAXII_URL, TAXII_COLLECTION, TAXII_USER, TAXII_PASS
  MISP_URL, MISP_KEY
  INTEL_STATIC=path/to/indicators.json  (for air-gapped / lab use)
"""
from __future__ import annotations

import ipaddress
import json
import logging
import os
import threading
import time

log = logging.getLogger("ngfw.intel")


class ThreatIntel:
    def __init__(self, refresh_s: int = 3600, store=None):
        self.ips: set[str] = set()
        self.nets: list = []
        self.domains: set[str] = set()
        self.ja3: set[str] = set()
        self.meta: dict = {"sources": [], "indicators": 0, "last_refresh": None}
        self.refresh_s = refresh_s
        self.store = store
        self._lock = threading.Lock()

    # ---- membership checks (hot path) --------------------------------------------------
    def is_bad_ip(self, ip: str) -> bool:
        if ip in self.ips:
            return True
        if self.nets:
            try:
                a = ipaddress.ip_address(ip)
                return any(a in n for n in self.nets)
            except ValueError:
                return False
        return False

    def is_bad_domain(self, sni: str) -> bool:
        if not sni:
            return False
        d = sni.lower()
        return d in self.domains or any(d.endswith("." + z) for z in self.domains)

    def is_bad_ja3(self, ja3: str) -> bool:
        return ja3 in self.ja3

    def match(self, flow: dict) -> list[str]:
        hits = []
        for ip in (flow.get("src_ip"), flow.get("dst_ip")):
            if ip and self.is_bad_ip(str(ip)):
                hits.append(f"ip:{ip}")
        if self.is_bad_domain(flow.get("sni", "")):
            hits.append("domain")
        return hits

    # ---- loading -----------------------------------------------------------------------
    def _add(self, ip=None, domain=None, ja3=None) -> None:
        if ip:
            if "/" in str(ip):
                try:
                    self.nets.append(ipaddress.ip_network(ip, strict=False))
                except ValueError:
                    pass
            else:
                self.ips.add(str(ip))
        if domain:
            self.domains.add(domain.lower())
        if ja3:
            self.ja3.add(ja3)

    def load_static(self, path: str) -> int:
        d = json.load(open(path))
        for i in d.get("ips", []):
            self._add(ip=i)
        for dom in d.get("domains", []):
            self._add(domain=dom)
        for j in d.get("ja3", []):
            self._add(ja3=j)
        self.meta["sources"].append(f"static:{os.path.basename(path)}")
        return len(d.get("ips", [])) + len(d.get("domains", [])) + len(d.get("ja3", []))

    def load_taxii(self) -> int:
        """STIX 2.1 indicators via a TAXII 2.1 collection. Parses the common ipv4/domain patterns."""
        try:
            from taxii2client.v21 import Collection  # optional dep
        except Exception:
            log.info("taxii2-client not installed; skipping TAXII feed")
            return 0
        url = os.getenv("TAXII_URL")
        if not url:
            return 0
        coll = Collection(f"{url}/collections/{os.environ['TAXII_COLLECTION']}/",
                          user=os.getenv("TAXII_USER"), password=os.getenv("TAXII_PASS"))
        n = 0
        for obj in coll.get_objects().get("objects", []):
            if obj.get("type") != "indicator":
                continue
            pat = obj.get("pattern", "")
            if "ipv4-addr:value" in pat:
                self._add(ip=pat.split("'")[1]); n += 1
            elif "domain-name:value" in pat:
                self._add(domain=pat.split("'")[1]); n += 1
            elif "ja3" in pat.lower():
                self._add(ja3=pat.split("'")[1]); n += 1
        self.meta["sources"].append("taxii")
        return n

    def load_misp(self) -> int:
        url, key = os.getenv("MISP_URL"), os.getenv("MISP_KEY")
        if not url:
            return 0
        import urllib.request
        req = urllib.request.Request(f"{url}/attributes/restSearch",
                                     data=json.dumps({"returnFormat": "json", "type": ["ip-dst", "domain", "ja3-fingerprint-md5"]}).encode(),
                                     headers={"Authorization": key, "Accept": "application/json",
                                              "Content-Type": "application/json"})
        data = json.loads(urllib.request.urlopen(req, timeout=15).read())
        n = 0
        for attr in data.get("response", {}).get("Attribute", []):
            t, v = attr.get("type"), attr.get("value")
            if t == "ip-dst":
                self._add(ip=v)
            elif t == "domain":
                self._add(domain=v)
            elif t and "ja3" in t:
                self._add(ja3=v)
            n += 1
        self.meta["sources"].append("misp")
        return n

    def refresh(self) -> dict:
        with self._lock:
            self.ips.clear(); self.nets.clear(); self.domains.clear(); self.ja3.clear()
            self.meta["sources"] = []
            total = 0
            static = os.getenv("INTEL_STATIC")
            if static and os.path.exists(static):
                total += self.load_static(static)
            try:
                total += self.load_taxii()
            except Exception as e:
                log.warning("TAXII load failed: %s", e)
            try:
                total += self.load_misp()
            except Exception as e:
                log.warning("MISP load failed: %s", e)
            self.meta["indicators"] = len(self.ips) + len(self.nets) + len(self.domains) + len(self.ja3)
            self.meta["last_refresh"] = time.time()
            return dict(self.meta)

    def start(self) -> None:
        def loop():
            while True:
                self.refresh()
                time.sleep(self.refresh_s)
        self.refresh()
        threading.Thread(target=loop, daemon=True).start()
