# VulnLens MVP report
## Implementation
The project implements offline and live-source adapters, JSON normalization, SQLite, a curated
CWE/OWASP corpus, lexical retrieval, optional Sentence Transformers/FAISS, Gemini REST function
calling, evidence fallback, FastAPI, Streamlit, Docker configuration and CI.
## Verified results
Python 3.12: seven test methods passed (nine subtests), including top-1 lexical ranking for five
hand-selected queries (5/5), a missing-evidence query, mocked NVD/CISA parsing, cache reuse,
unknown KEV on failure, mock Gemini function call, invalid citation fallback, and denied tools.
Streamlit AppTest rendered successfully and showed lookup and research results from a running
local FastAPI server. Python compilation passed.
## Interpretation
These are small implementation checks, not a benchmark or claim of generalization. A mock
validates our request/response handling but cannot prove provider compatibility.
## Outstanding verification
Live NVD/CISA, a real Gemini key, dense embedding model download and FAISS execution, Docker build,
GitHub-hosted CI, and end-to-end factual evaluation have not been verified in this run.
## Next steps
Collect a held-out labeled query set; compare recall@k and precision@k for both retrieval modes,
review citations and factual claims manually, quantify latency and costs, expand the curated
corpus, and add authentication before external deployment.
