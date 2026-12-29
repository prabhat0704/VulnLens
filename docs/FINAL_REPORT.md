# VulnLens verification report
## Implementation
The project implements offline and live-source adapters, JSON normalization, SQLite, a curated
CWE/OWASP corpus, lexical retrieval, optional Sentence Transformers/FAISS, Gemini REST function
calling, evidence fallback, FastAPI, Streamlit, Docker configuration and CI.

## Verified results
- Nine pytest tests passed (nine subtests). Coverage includes mocked source parsing, cache reuse,
  unknown KEV on failure, official mirror fallback, constrained tool execution and rejection of
  invalid or absent evidence citations.
- Streamlit AppTest rendered and exercised lookup and research against a running FastAPI server
  in the initial implementation. Python compilation passed.
- Live lookup of CVE-2021-44228 returned HTTP 200, CVSS 10.0 and KEV true. The CISA
  primary endpoint returned 403 in the test environment; CISA's official GitHub mirror
  returned a valid catalog. The source provenance records which endpoint was used.
- Live research API returned HTTP 200 with evidence.
- Ten hand-authored retrieval questions in data/evaluation_queries.json: lexical top-1 hit
  rate 0.90, mean recall@3 1.00, mean precision@3 0.40, mean query latency 0.13 ms.
  Latency is environment-dependent. Precision divides by requested k, including missing slots.

- Dense retrieval with all-MiniLM-L6-v2 and FAISS executed on CPU: top-1 hit rate 1.00,
  mean recall@3 1.00, mean precision@3 0.40, mean query latency 27.61 ms; first setup
  (including model download/loading) 36.04 seconds. Same ten queries, not an independent benchmark.

- Windows local validation: nine tests and nine subtests passed; live NVD and primary CISA KEV
  API confirmed CVE-2021-44228 (HTTP 200, CVSS 10.0, KEV true).
- Live Gemini 3.5 Flash-Lite agent verification passed (HTTP 200, tool trace: search_knowledge,
  lookup_cve). An earlier model returned HTTP 404 despite appearing in the listing; changing
  the configured model resolved the issue without changing the API key.

- Windows end-to-end Streamlit AppTest against a running local FastAPI server passed: zero
  dashboard exceptions, backend connection, live CVE lookup, and a displayed Gemini answer.

- Windows dense retrieval passed the same ten-query evaluation: top-1 hit rate 1.00,
  recall@3 1.00, precision@3 0.40, mean query latency 6.62 ms.
- Combined live FastAPI research request passed with semantic retrieval and Gemini 3.5
  Flash-Lite: HTTP 200, actual lookup_cve tool call and four evidence items.

## Reproduction
Run `python -m pytest -q` and `python -m vulnlens.verify`.
Opt into provider checks with `--live --semantic --gemini --output verification.json`.
A missing API key is reported as blocked, not passed.

## Interpretation and limitations
The query set is a small illustrative check against ten curated passages, not a held-out benchmark.
Mocks cannot establish provider compatibility. Citation IDs are validated structurally, not by
independent semantic entailment. Gemini live generation was verified on Windows using a user-managed API key. Docker
runtime verification subsequently passed (see below).
The MVP is not a production vulnerability scanner or security risk scoring system.
No AWS deployment or comprehensive evaluation of factual correctness is claimed.

## Next steps
Collect a held-out labeled query set, review factual claims manually, quantify latency and costs,
expand the curated corpus, and add authentication before external deployment.

## Expanded verification
The corpus now contains 40 manually curated passages; the evaluation contains 45 hand-authored
queries (40 relevant, five unrelated). On Windows the lexical baseline measured top-1 hit 0.625,
recall@3 0.775, precision@3 0.275 and mean query latency 0.26 ms; semantic measured 0.825,
0.950, 0.333 and 7.14 ms. Both abstained on all five unrelated queries. These results are not an
independent benchmark; retrieval ranking misses remain. 23 pytest tests and nine subtests passed.
Live discovery with SQL injection, CWE-89, HIGH severity returned HTTP 200 and three records
from 2493 matching records at the time of testing. The public demo AppTest rendered with zero
exceptions and returned RCE evidence. Live lookup and Gemini lookup tool verification passed
again. Docker execution was subsequently verified; public hosting was subsequently verified (see below).

Full dashboard AppTest against a local FastAPI backend also found Apache CVEs with zero exceptions. A live Gemini request returned HTTP 200, invoking search_knowledge and discover_cves and returning three CVE evidence records.

## Docker runtime verification

The user built the Compose services on Windows Docker Desktop (Docker CLI 29.10.2,
Compose 5.8.1). Their `docker compose ps` screenshot showed `vulnlens-api-1` up and
healthy on 127.0.0.1:8000 and `vulnlens-dashboard-1` up on 127.0.0.1:8501.
Direct Docker management API access was denied to the assistant, so container identity
and status are evidenced by the user-provided output. Independent HTTP checks on the
running services returned:

| Check | Observed result |
| --- | --- |
| API health | HTTP 200; live, semantic, Gemini configured |
| Streamlit health | HTTP 200, ok |
| CVE lookup | HTTP 200; CVE-2021-44228, CVSS 10.0, CRITICAL, KEV true |
| Discovery | HTTP 200; SQL injection/CWE-89, 3 returned of 11,163 matches |
| Research | HTTP 200; Gemini 3.5 Flash-Lite, semantic, 3 evidence items, search_knowledge, no warnings |
| History | HTTP 200; one requested record |
| Invalid CVE | HTTP 422 |

This is a smoke test, not a load test or independent factual-answer benchmark. Public
Streamlit hosting is separate from the local containerized deployment.

## Public demonstration deployment

Live application: [https://vulnlens-prabhat0704.streamlit.app/](https://vulnlens-prabhat0704.streamlit.app/). Streamlit Community Cloud deployed the
public repository `prabhat0704/VulnLens`, branch `main`, entry point `streamlit_app.py`.
Public sharing was confirmed enabled. No API credentials were supplied to the hosted app.
The restricted demo uses lexical retrieval and public NVD/CISA data, a temporary SQLite
cache, bounded inputs, at most five discovery records and a seven-second process-wide
request gate. Gemini, dense embeddings, shared research history and the local FastAPI
server are not exposed by this demo.

| Hosted smoke check | Observed result |
| --- | --- |
| Page load | VulnLens restricted public demo rendered |
| CVE lookup | CVE-2021-44228, CVSS 10.0, CRITICAL, KEV Listed |
| Discovery | SQL injection, five records of 23,792 matches at test time |
| Concept search | Remote code execution evidence and MITRE CWE reference |
| Invalid CVE | Rejected with expected identifier format |
| Request gate | Rapid repeated lookup rejected with seven-second wait message |
| Sharing | Make this app public checked |

The checks are a hosted smoke test, not a penetration test or uptime guarantee. The
full AI application still runs locally with the user-managed Gemini credentials.
