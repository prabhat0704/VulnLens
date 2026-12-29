# VulnLens: project overview

## Motivation
Vulnerability research requires combining authoritative records, known exploitation evidence and
security guidance. Build a local-first research assistant that retrieves public evidence, organizes
it, and produces source-grounded explanations rather than trusting a language model's memory.

## Plan before implementation
1. Define data and API schemas; implement NVD/CISA adapters and a clearly labeled offline corpus.
2. Store normalized records and research history in SQLite.
3. Build retrieval over a curated, attributed CWE/OWASP knowledge corpus with semantic embeddings
   and FAISS; provide a lightweight offline lexical baseline.
4. Integrate Gemini with controlled read-only function calling and evidence-bound citations.
5. Expose a FastAPI backend and Streamlit dashboard.
6. Evaluate retrieval, source provenance, error handling and security controls; document limitations.
7. Package for local development and Docker, validate tests, then publish when authorized.

## Success criteria
CVE lookup, known exploitation status (including unknown), concept retrieval, structured evidence,
source-linked answers, comparison, history, and a bounded tool loop. Runs without a paid key in
evidence-only demo mode. No scanning or exploitation features. No promises of production security.

## Final expansion
Add CVE discovery, a forty-passage curated corpus, a 45-query retrieval evaluation, expanded adversarial tests, a restricted public demo, and Docker runtime validation when an engine is available.
