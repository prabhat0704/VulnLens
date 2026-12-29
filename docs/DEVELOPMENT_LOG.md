# Development log
- Phase 0: defined project scope and success criteria before implementation.
- Phases 1–3: configuration, validated CVE models, demo corpus, live NVD/CISA adapters and SQLite cache/history implemented.
- Phases 4–6: lexical baseline, optional Sentence Transformers/FAISS, Gemini REST function calling with bounded read-only tools, evidence-only fallback.
- Phases 7–8: FastAPI routes and Streamlit research dashboard added.
- Phase 9: initial tests exposed an environment SOCKS proxy dependency; offline mode now ignores
  proxy configuration and live requirements include SOCKS support. Seven test methods pass.
  Streamlit AppTest verified display, CVE lookup and research against a running FastAPI process.
- Phase 10: README, architecture/API/learning/security/final report, Docker and CI added.
  Live provider credentials and dense retrieval remain unverified.
