# Architecture
Streamlit submits JSON requests to FastAPI. Pydantic validates request length and identifiers.
Sources uses fixed HTTPS endpoints, extracts CVSS and CPE indicators, joins CISA KEV by CVE ID,
and caches normalized records for one hour. CISA failure is represented as unknown.
Store uses parameterized SQLite statements and context-managed connections.
Retriever loads short pre-chunked curated passages. Lexical mode ranks unique overlapping tokens;
semantic mode embeds each passage and query, normalizes vectors, and uses FAISS IndexFlatIP.
For normalized vectors, dot product equals cosine similarity. The semantic score threshold is a
heuristic, not a calibrated confidence score. ResearchAgent gathers CVE records and retrieved
passages, builds context and optionally calls Gemini. Gemini can propose lookup_cve or
search_knowledge; Python validates arguments and limits tool calls to four. Results are sent
back as function responses. Output cites evidence IDs; identifiers are checked, not semantic truth.
Fallback returns extracted evidence with explicit provenance. History records queries and responses.

## Discovery and public demonstration
Discovery follows the same fixed-host source adapter as lookup. NVD query parameters are bounded
and validated; results are normalized through a shared parser and enriched with the cached KEV
catalog. A bounded discovery tool can return at most three CVE evidence records per model call.
The local dashboard and FastAPI remain separate. The standalone public Streamlit entrypoint
uses the same source and retrieval modules in-process, lexical retrieval, an ephemeral shared cache,
no LLM credential and no persisted user history. Its process-wide seven-second gate is a
best-effort capacity control, not production-grade authentication or distributed rate limiting.
