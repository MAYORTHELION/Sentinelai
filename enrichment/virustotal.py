"""IOC enrichment via the VirusTotal v3 API.

Looks up IPs, domains, and file hashes extracted from alerts and attaches a
reputation summary. Results are cached in-process to avoid burning the (small)
public-API rate limit on duplicate indicators.

Set the VT_API_KEY environment variable to enable live lookups. Without a key
the client returns a clearly-labelled 'skipped' result so the rest of the
pipeline keeps working offline.
"""
import requests

from config import VT_API_KEY, VT_BASE_URL, VT_REQUEST_TIMEOUT, VT_ENABLED

# VirusTotal endpoint per indicator type.
_ENDPOINTS = {
    "ip": "/ip_addresses/{value}",
    "domain": "/domains/{value}",
    "hash": "/files/{value}",
}


class VirusTotalClient:
    def __init__(self, api_key: str = VT_API_KEY, enabled: bool = VT_ENABLED):
        self.api_key = api_key
        self.enabled = enabled
        self._cache = {}
        self._session = requests.Session()
        if api_key:
            self._session.headers.update({"x-apikey": api_key})

    def lookup(self, ioc_type: str, value: str) -> dict:
        cache_key = (ioc_type, value)
        if cache_key in self._cache:
            return self._cache[cache_key]

        if ioc_type not in _ENDPOINTS:
            result = {"status": "unsupported", "type": ioc_type, "value": value}
            self._cache[cache_key] = result
            return result

        if not self.enabled:
            result = {
                "status": "skipped",
                "type": ioc_type,
                "value": value,
                "reason": "VT_API_KEY not configured",
            }
            self._cache[cache_key] = result
            return result

        url = VT_BASE_URL + _ENDPOINTS[ioc_type].format(value=value)
        try:
            resp = self._session.get(url, timeout=VT_REQUEST_TIMEOUT)
        except requests.RequestException as exc:
            result = {"status": "error", "type": ioc_type, "value": value,
                      "error": str(exc)}
            self._cache[cache_key] = result
            return result

        if resp.status_code == 404:
            result = {"status": "not_found", "type": ioc_type, "value": value}
        elif resp.status_code == 200:
            result = self._summarize(ioc_type, value, resp.json())
        else:
            result = {
                "status": "error", "type": ioc_type, "value": value,
                "error": f"HTTP {resp.status_code}",
            }
        self._cache[cache_key] = result
        return result

    @staticmethod
    def _summarize(ioc_type: str, value: str, payload: dict) -> dict:
        attrs = (payload.get("data") or {}).get("attributes", {})
        stats = attrs.get("last_analysis_stats", {}) or {}
        malicious = stats.get("malicious", 0)
        suspicious = stats.get("suspicious", 0)
        harmless = stats.get("harmless", 0)
        undetected = stats.get("undetected", 0)
        total = malicious + suspicious + harmless + undetected

        if malicious >= 5:
            verdict = "malicious"
        elif malicious > 0 or suspicious > 0:
            verdict = "suspicious"
        else:
            verdict = "clean"

        return {
            "status": "ok",
            "type": ioc_type,
            "value": value,
            "verdict": verdict,
            "malicious": malicious,
            "suspicious": suspicious,
            "harmless": harmless,
            "detection_ratio": f"{malicious + suspicious}/{total}" if total else "0/0",
            "reputation": attrs.get("reputation"),
            "country": attrs.get("country"),
            "permalink": f"https://www.virustotal.com/gui/{_gui_path(ioc_type)}/{value}",
        }


def _gui_path(ioc_type: str) -> str:
    return {"ip": "ip-address", "domain": "domain", "hash": "file"}.get(ioc_type, "search")


# Module-level singleton so the cache is shared across calls.
_client = VirusTotalClient()


def enrich_alert(alert: dict, client: VirusTotalClient = None) -> dict:
    """Look up every IOC on an alert and attach an 'enrichment' summary.

    Bumps the alert severity to Critical if any IOC is confirmed malicious.
    """
    client = client or _client
    results = []
    worst = None
    for ioc in alert.get("iocs", []):
        res = client.lookup(ioc["type"], ioc["value"])
        results.append(res)
        if res.get("verdict") == "malicious":
            worst = "malicious"
        elif res.get("verdict") == "suspicious" and worst != "malicious":
            worst = "suspicious"

    alert["enrichment"] = {"results": results, "worst_verdict": worst}
    if worst == "malicious":
        alert["severity"] = "Critical"
    return alert


def enrich_alerts(alerts, client: VirusTotalClient = None):
    client = client or _client
    return [enrich_alert(a, client) for a in alerts]
