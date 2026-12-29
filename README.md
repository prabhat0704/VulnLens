# VulnLens
**AI-powered vulnerability intelligence and research assistant**

VulnLens consolidates public vulnerability evidence into a single research workflow. It connects
cybersecurity fundamentals with Python backend development, retrieval-augmented generation (RAG),
and constrained LLM tool calling. This is a local-first educational prototype, not a scanner,
automated penetration tester, or production vulnerability management system.

## Features
- Discover CVEs by description keyword, CVSS v3 severity, CWE, CISA KEV and a bounded publication window, with paginated results.
- Forty attributed cybersecurity knowledge passages, including RCE and AI security.
- Lookup CVE records via NVD and cross-reference CISA's Known Exploited Vulnerabilities catalog.
- Inspect severity, affected CPE indicators, weakness identifiers, mitigations and provenance.
- Search curated, attributed OWASP/MITRE knowledge passages using token overlap or
  Sentence Transformers + FAISS cosine similarity.
- Ask research questions and compare up to three explicitly mentioned CVEs.
- Optional Gemini generation with read-only tool calls and citation-ID validation.
- Evidence-only mode without a key; offline examples are clearly labeled.
- SQLite cache and research history, FastAPI OpenAPI docs, Streamlit dashboard and JSON export.

## Architecture
```mermaid
flowchart TD
 U[Streamlit dashboard] --> A[FastAPI]
 A --> R[Research agent]
 R --> N[NVD and CISA adapters]
 R --> V[Lexical or dense retrieval]
 V --> K[Curated MITRE and OWASP knowledge]
 N --> S[(SQLite cache)]
 R --> G[Optional Gemini API]
 G --> P[Validate and allowlist tool calls]
 P --> R
 R --> H[(Research history)]
 R --> U
```

## Quick start (Python 3.11 or 3.12)
Download or clone the repository, open the root directory in VS Code, then:
```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
Copy-Item .env.example .env
python -m uvicorn vulnlens.main:app --host 127.0.0.1 --port 8000
```
On Linux/macOS, use `source .venv/bin/activate` and `cp .env.example .env`.
Open a second terminal, activate the same environment, then:
```bash
python -m streamlit run frontend/app.py
```
Dashboard: http://localhost:8501. API documentation: http://localhost:8000/docs.
Try `CVE-2021-44228`, `Explain broken object authorization`, or
`Compare CVE-2021-44228 and CVE-2014-0160`.

### Enable live data and Gemini
Edit your local .env:
```dotenv
VULNLENS_MODE=live
GEMINI_API_KEY=your_key_here
GEMINI_MODEL=gemini-3.5-flash-lite
```
Create a key at https://aistudio.google.com/apikey; check model availability and billing/quota
before use. An NVD key is optional. Never commit keys or paste them into shared messages.
Gemini receives your questions and selected public evidence when enabled. Without a key the system
returns evidence rather than pretending to generate an AI answer.

### Enable semantic RAG
```bash
python -m pip install torch --index-url https://download.pytorch.org/whl/cpu
python -m pip install -r requirements-semantic.txt
```
Set `VULNLENS_RETRIEVER=semantic` in .env and restart the backend. The first startup downloads
all-MiniLM-L6-v2; FAISS indexes normalized passage vectors in memory. No GPU is required.
The default lexical baseline is intentionally lightweight.

### Public demonstration
**[Live public demo](https://vulnlens-prabhat0704.streamlit.app/)** | Hosted on Streamlit Community Cloud from `streamlit_app.py` on `main`. This restricted demo
uses lexical retrieval and the public NVD/CISA endpoints, with a seven-second process-wide request
limit, no Gemini key, no shared user history and an ephemeral cache. It is intentionally different
from the full local AI application. No paid backend is needed. Public deployment, live CVE lookup,
keyword discovery, concept retrieval, invalid-input rejection and the request gate were verified.

### Docker
Copy .env.example to .env, then `docker compose up --build`. Both services publish only on
loopback by default. Enable dense retrieval by setting VULNLENS_DOCKER_SEMANTIC=true and
VULNLENS_RETRIEVER=semantic in .env, then rebuild; the image is larger.
Docker Compose was built and run on Windows using Docker Desktop. The user supplied
`docker compose ps` output confirming the API was healthy and the dashboard was running;
HTTP smoke tests passed for both on loopback, including live semantic retrieval and Gemini.
To start again: `docker compose up -d`; to stop: `docker compose stop`.
Use `docker compose up --build -d` after source or dependency changes.

## API examples
Discover CVEs with `GET /discover?keyword=SQL%20injection&cwe=CWE-89&severity=HIGH&limit=10`.
Filter by `kev_only=true`, both `published_from` and `published_to` (up to 120 days), and
page using `offset`. A keyword matches NVD descriptions, not an exact product inventory.

```bash
curl http://localhost:8000/cve/CVE-2021-44228
curl -X POST http://localhost:8000/ask -H "Content-Type: application/json" -d '{"question":"Explain SQL injection","top_k":3}'
curl http://localhost:8000/history
```
Use Swagger UI if quoting differs on Windows.

## Evaluation
Run `python -m pip install -r requirements-dev.txt` and `python -m pytest -q`.
Current run: 23 tests passed (nine subtests), including mocked upstream integration, caching,
input validation, official KEV mirror fallback, tool restrictions and rejection of ungrounded output. Streamlit AppTest also
rendered the dashboard and exercised CVE lookup and research against a local backend.
Run repeatable verification and retrieval evaluation:
```bash
python -m vulnlens.verify
python -m vulnlens.verify --semantic --live --gemini --output verification.json
```
The flags are opt-in; Gemini requires your own key and semantic retrieval requires the optional
dependencies and model download. Results distinguish passed, failed and blocked checks.
The lexical baseline achieved recall@3 1.00, precision@3 0.40 and top-1 hit rate 0.90
on ten hand-authored queries. Dense Sentence Transformers/FAISS retrieval achieved recall@3 1.00,
precision@3 0.40 and top-1 hit rate 1.00 on the same set. Live NVD and both CISA KEV endpoint/mirror checks passed. Gemini 3.5 Flash-Lite generation
and a real lookup_cve function call passed on Windows.
These tests do not establish real-world answer accuracy or robustness. See the final report.

### Expanded evaluation (45 queries)
| Retrieval | Top-1 hit | Recall@3 | Precision@3 | Mean query latency | Unrelated-query abstention |
|---|---:|---:|---:|---:|---:|
| Lexical | 62.5% | 77.5% | 27.5% | 0.26 ms | 5/5 |
| Semantic | 82.5% | 95.0% | 33.3% | 7.14 ms | 5/5 |

Forty positive queries and five unrelated queries; hand-authored, not an independent benchmark.
Metrics on positive queries only except abstention and average latency. Results are machine-specific.
See [evaluation details](docs/EVALUATION_RESULTS.json).

## Documentation
- [Project overview](docs/PROJECT_OVERVIEW.md)
- [Architecture](docs/ARCHITECTURE.md)
- [API](docs/API_DOCUMENTATION.md)
- [Learning guide](docs/LEARNING_GUIDE.md)
- [Security and limitations](docs/SECURITY.md)
- [Development log](docs/DEVELOPMENT_LOG.md)
- [Final report](docs/FINAL_REPORT.md)

## Sources and limitations
[NVD APIs](https://nvd.nist.gov/developers/vulnerabilities),
[CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog),
[MITRE CWE](https://cwe.mitre.org/), [OWASP](https://owasp.org/).
The local corpus contains original educational paraphrases with links, not a comprehensive mirror.
NVD data may be incomplete; absence from KEV does not indicate safety. CVSS is not business risk.
CPE indicators do not by themselves prove that a particular deployment is vulnerable.
Live data, Gemini credentials and semantic retrieval require external access. No AWS deployment.

The expanded dashboard discovery passed an AppTest against a local FastAPI backend. Live Gemini also successfully invoked the discovery tool and returned three CVE evidence records.
