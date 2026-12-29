# REST API
Base URL: http://127.0.0.1:8000. Interactive schema: /docs, JSON schema: /openapi.json.
| Method | Route | Purpose |
| --- | --- | --- |
| GET | /health | Mode, retriever and LLM configured flag |
| GET | /cve/{cve} | Normalized vulnerability record |
| POST | /ask | Research question (3–2000 characters), top_k (1–8) |
| GET | /history?limit=20 | Recent research history; limit 1–50 |
POST /ask accepts {"question":"Explain SQL injection","top_k":3}.
Response includes answer, evidence (id/title/text/url/source), tool_trace, mode, generator,
retriever and warnings. CVE responses include description, CVSS, severity, CPE indicators,
CWE identifiers, references, nullable KEV, mitigation and retrieval timestamp.
Invalid inputs return 422. Unavailable CVE data returns 502; the research endpoint can return
partial evidence and warnings. A configured key is not a guarantee that the provider is reachable.

## GET /discover
Find public CVE records without knowing the CVE ID. Parameters:
- keyword: optional description keyword(s), maximum 120 characters.
- severity: LOW, MEDIUM, HIGH or CRITICAL (NVD CVSS v3).
- cwe: CWE-NNN identifier.
- kev_only: true to limit NVD matches to KEV.
- published_from / published_to: ISO dates, both supplied, up to 120 days.
- offset: 0-10000; limit: 1-20.

At least one filter is required. Returns records, total, offset, limit, mode and note. The total
represents upstream matching records; KEV enrichment may be unknown if CISA is unavailable.
Demo mode uses only three static snapshots and does not support publication date filters.
Searches are cached for five minutes in SQLite, capped at 128 cache entries.
