"""Conservative IOC enrichment; offline by default, allowlist required online."""
import ipaddress
import json
import time
from pathlib import Path
from urllib.parse import quote
from urllib.request import Request, urlopen
from urllib.error import HTTPError, URLError


class Enricher:
    def __init__(self, path, *, online=False, api_key=None, allowed=(), ttl=86400):
        self.path = Path(path)
        self.online = online
        self.api_key = api_key
        self.allowed = set(allowed)
        self.ttl = ttl
        if self.path.exists():
            self.cache = json.loads(self.path.read_text(encoding="utf-8"))
        else:
            self.cache = {}

    def save(self):
        self.path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.path.with_suffix(".tmp")
        tmp.write_text(json.dumps(self.cache, indent=2), encoding="utf-8")
        tmp.replace(self.path)

    @staticmethod
    def public_indicator(kind, value):
        if kind == "ip":
            try:
                return ipaddress.ip_address(value).is_global
            except ValueError:
                return False
        domain = value.lower().rstrip(".")
        return "." in domain and not domain.endswith((".test", ".example", ".invalid", ".localhost", ".local", ".internal", ".onion"))

    def enrich(self, kind, value):
        key = f"{kind}:{value}"
        base = {"type": kind, "value": value}
        entry = self.cache.get(key)
        if entry and time.time() - entry.get("saved_at", 0) <= self.ttl:
            return {**base, **entry, "retrieved_from": "cache"}
        if not self.online:
            return {**base, "status": "not_enriched", "reason": "offline cache miss"}
        if not self.public_indicator(kind, value) or value not in self.allowed:
            return {**base, "status": "not_enriched", "reason": "non-public or not explicitly allowlisted"}
        endpoint = {"ip": "ip_addresses", "domain": "domains"}[kind]
        if not self.api_key:
            return {**base, "status": "not_enriched", "reason": "VT_API_KEY missing"}
        url = f"https://www.virustotal.com/api/v3/{endpoint}/{quote(value, safe='')}"
        req = Request(url, headers={"x-apikey": self.api_key, "Accept": "application/json"})
        try:
            with urlopen(req, timeout=8) as response:
                data = json.load(response)["data"]["attributes"]
            stats = data.get("last_analysis_stats", {})
            entry = {"status": "enriched", "provider": "VirusTotal", "analysis_stats": stats, "saved_at": time.time()}
            self.cache[key] = entry
            self.save()
            return {**base, **entry, "retrieved_from": "api"}
        except HTTPError as exc:
            return {**base, "status": "not_enriched", "reason": f"API HTTP {exc.code}"}
        except (URLError, TimeoutError, ValueError, KeyError) as exc:
            return {**base, "status": "not_enriched", "reason": type(exc).__name__}
