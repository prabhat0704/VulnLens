from pathlib import Path
from threading import Lock
import json
import time
import httpx
from .models import Vulnerability, DiscoveryPage, normalize_cve
from datetime import date, timedelta
import re
from .storage import now

DATA = Path(__file__).resolve().parents[1] / "data"
NVD = "https://services.nvd.nist.gov/rest/json/cves/2.0"
KEV = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
KEV_MIRROR = "https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities.json"

class SourceError(Exception):
    pass

class Sources:
    def __init__(self, settings, store, client=None):
        self.settings, self.store = settings, store
        self.client = client or httpx.Client(timeout=15, follow_redirects=False, trust_env=settings.mode == "live")
        self.demo = {r["cve"]:r for r in json.loads((DATA/"demo_cves.json").read_text())}
        self._kev = None
        self._kev_at = 0
        self._kev_failed_at = None
        self._kev_source = None
        self._lock = Lock()

    def cisa(self):
        with self._lock:
            if self._kev_failed_at is not None and time.monotonic()-self._kev_failed_at < 60:
                raise SourceError("CISA KEV temporarily unavailable.")
            if self._kev is None or time.monotonic()-self._kev_at > 3600:
                for endpoint in (KEV, KEV_MIRROR):
                    try:
                        response = self.client.get(endpoint)
                        response.raise_for_status()
                        data = response.json()
                        rows = data["vulnerabilities"]
                        if not isinstance(rows, list) or not rows or (data.get("count") is not None and data["count"] != len(rows)):
                            raise ValueError("Invalid or incomplete KEV catalog")
                        catalog = {v["cveID"]: v for v in rows}
                        if len(catalog) != len(rows) or any(not isinstance(key, str) or not key.startswith("CVE-") for key in catalog):
                            raise ValueError("Malformed KEV records")
                        self._kev = catalog
                        self._kev_source = endpoint
                        self._kev_at = time.monotonic()
                        self._kev_failed_at = None
                        break
                    except (httpx.HTTPError, ValueError, KeyError, TypeError):
                        continue
                else:
                    self._kev_failed_at = time.monotonic()
                    raise SourceError("Both CISA KEV endpoints unavailable or invalid.")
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
            if raw.get("id", cve) != cve:
                raise SourceError("NVD returned a different CVE identifier.")
            result = self._normalize(raw, cve)
            self.store.put(result)
            return result
        except (httpx.HTTPError, ValueError, KeyError, TypeError) as exc:
            raise SourceError("Upstream CVE data unavailable or malformed. Retry later.") from exc

    def _normalize(self, raw, cve):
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
        except (httpx.HTTPError, ValueError, KeyError, TypeError, SourceError):
            pass
        result = Vulnerability(cve=cve, description=description, published=raw.get("published"), score=score, severity=severity,
            cvss_version=version,cwes=cwes,affected=list(dict.fromkeys(affected))[:30],
            references=[x["url"] for x in raw.get("references",[]) if x.get("url","").startswith("https://")][:20],
            kev=kev,mitigation=mitigation,
            provenance="NVD API; " + ("CISA KEV: " + self._kev_source if kev is not None else "CISA KEV unavailable"),
            retrieved_at=now())
        return result

    def discover(self, keyword="", severity=None, cwe=None, kev_only=False,
                 published_from=None, published_to=None, offset=0, limit=10):
        """Server-side bounded NVD discovery; never accept arbitrary upstream URLs."""
        keyword = keyword.strip()
        if len(keyword)>120 or not 1<=limit<=20 or not 0<=offset<=10000:
            raise ValueError("Invalid search bounds.")
        if severity not in (None,"LOW","MEDIUM","HIGH","CRITICAL"):
            raise ValueError("Invalid CVSS v3 severity.")
        if cwe and not re.fullmatch(r"CWE-[0-9]{1,6}",cwe):
            raise ValueError("Expected CWE identifier.")
        if bool(published_from) != bool(published_to):
            raise ValueError("Provide both publication dates.")
        if published_from and (published_to < published_from or published_to-published_from>=timedelta(days=120)):
            raise ValueError("Publication window must be 120 days or less.")
        if not (keyword or severity or cwe or kev_only or published_from):
            raise ValueError("Provide at least one discovery filter.")
        note="NVD keyword matches descriptions; severity filter uses CVSS v3; results ordered by NVD."
        if self.settings.mode=="demo":
            if published_from:
                raise ValueError("Publication-date filtering requires live mode.")
            rows=[self.lookup(id) for id in self.demo]
            rows=[r for r in rows if (not keyword or all(w in (r.description+" "+" ".join(r.affected)+" "+r.cve).lower() for w in keyword.lower().split())) and
                  (not severity or r.severity==severity) and (not cwe or cwe in r.cwes) and (not kev_only or r.kev is True)]
            return DiscoveryPage(records=rows[offset:offset+limit],total=len(rows),offset=offset,limit=limit,mode="demo",note="Offline examples only; not current or comprehensive.")
        params={"startIndex":offset,"resultsPerPage":limit,"noRejected":""}
        if keyword: params["keywordSearch"]=keyword
        if severity: params["cvssV3Severity"]=severity
        if cwe: params["cweId"]=cwe
        if kev_only: params["hasKev"]=""
        if published_from:
            params["pubStartDate"]=published_from.isoformat()+"T00:00:00.000"
            params["pubEndDate"]=published_to.isoformat()+"T23:59:59.999"
        key=json.dumps(params,sort_keys=True)
        cached=self.store.get_search(key)
        if cached: return DiscoveryPage.model_validate(cached)
        try:
            headers={"apiKey":self.settings.nvd_key} if self.settings.nvd_key else {}
            response=self.client.get(NVD,params=params,headers=headers)
            response.raise_for_status()
            data=response.json()
            records=[]
            for item in data["vulnerabilities"][:limit]:
                raw=item["cve"]
                rec=self._normalize(raw,normalize_cve(raw["id"]))
                self.store.put(rec)
                records.append(rec)
            page=DiscoveryPage(records=records,total=data["totalResults"],offset=offset,limit=limit,mode="live",note=note)
            self.store.put_search(key,page.model_dump())
            return page
        except (httpx.HTTPError,ValueError,KeyError,TypeError) as exc:
            raise SourceError("NVD discovery unavailable or malformed. Retry later.") from exc
