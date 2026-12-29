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
