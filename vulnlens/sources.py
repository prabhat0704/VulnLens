from pathlib import Path
from threading import Lock
import json
import time
import httpx
from .models import Vulnerability, normalize_cve
from .storage import now

DATA = Path(__file__).resolve().parents[1] / "data"
NVD = "https://services.nvd.nist.gov/rest/json/cves/2.0"
KEV = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"

class SourceError(Exception):
    pass

class Sources:
    def __init__(self, settings, store, client=None):
        self.settings, self.store = settings, store
        self.client = client or httpx.Client(timeout=15, follow_redirects=False, trust_env=settings.mode == "live")
        self.demo = {r["cve"]:r for r in json.loads((DATA/"demo_cves.json").read_text())}
        self._kev = None
        self._kev_at = 0
        self._lock = Lock()

    def cisa(self):
        with self._lock:
            if self._kev is None or time.monotonic()-self._kev_at > 3600:
                response = self.client.get(KEV)
                response.raise_for_status()
                self._kev = {v["cveID"]:v for v in response.json()["vulnerabilities"]}
                self._kev_at = time.monotonic()
            return self._kev

    def lookup(self, cve):
        cve = normalize_cve(cve)
        if self.settings.mode == "demo":
            if cve not in self.demo:
                raise SourceError("Not available in offline demo corpus. Switch to live mode.")
            return Vulnerability(**self.demo[cve], provenance="offline educational snapshot; not current", retrieved_at=now())
        cached = self.store.get(cve)
        if cached:
            return cached
        try:
            headers = {"apiKey":self.settings.nvd_key} if self.settings.nvd_key else {}
            response = self.client.get(NVD, params={"cveId":cve}, headers=headers)
            response.raise_for_status()
            items = response.json()["vulnerabilities"]
            if not items:
                raise SourceError("No NVD record found.")
            raw = items[0]["cve"]
            description = next((x["value"] for x in raw.get("descriptions",[]) if x.get("lang")=="en"), "Description unavailable.")
            score = severity = version = None
            for key in ("cvssMetricV40","cvssMetricV31","cvssMetricV30","cvssMetricV2"):
                if raw.get("metrics",{}).get(key):
                    metric = raw["metrics"][key][0]
                    cvss = metric["cvssData"]
                    score, severity, version = cvss.get("baseScore"), cvss.get("baseSeverity",metric.get("baseSeverity")), cvss.get("version")
                    break
            cwes = sorted({x["value"] for w in raw.get("weaknesses",[]) for x in w.get("description",[]) if x["value"].startswith("CWE-")})
            affected = []
            def walk(obj):
                if isinstance(obj,dict):
                    if obj.get("vulnerable") is True and isinstance(obj.get("criteria"),str):
                        ranges = ", ".join(f"{k}={obj[k]}" for k in ("versionStartIncluding","versionStartExcluding","versionEndIncluding","versionEndExcluding") if k in obj)
                        affected.append(obj["criteria"] + (" (" + ranges + ")" if ranges else ""))
                    for value in obj.values(): walk(value)
                elif isinstance(obj,list):
                    for value in obj: walk(value)
            walk(raw.get("configurations",[]))
            kev = None
            mitigation = None
            try:
                catalog = self.cisa()
                kev = cve in catalog
                if kev: mitigation = catalog[cve].get("requiredAction")
            except (httpx.HTTPError, ValueError, KeyError, TypeError):
                pass
            result = Vulnerability(cve=cve, description=description, score=score, severity=severity,
                cvss_version=version,cwes=cwes,affected=list(dict.fromkeys(affected))[:30],
                references=[x["url"] for x in raw.get("references",[]) if x.get("url","").startswith("https://")][:20],
                kev=kev,mitigation=mitigation,provenance="NVD API; CISA KEV when available",retrieved_at=now())
            self.store.put(result)
            return result
        except (httpx.HTTPError, ValueError, KeyError, TypeError) as exc:
            raise SourceError("Upstream CVE data unavailable or malformed. Retry later.") from exc
