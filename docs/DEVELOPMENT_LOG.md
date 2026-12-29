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
- Phase 11: tested live NVD and CISA endpoints; official CISA mirror fallback preserves provenance
  and unknown KEV state on failure. Tightened evidence/citation validation. Nine tests pass.
- Phase 12: added a ten-query evaluation corpus and opt-in reproducible verification CLI;
  measured lexical retrieval and verified live lookup. Gemini still requires user credentials.
  Docker configuration now selects the CPU Torch wheel for optional semantic mode.
- Phase 13: installed CPU Torch, Sentence Transformers and FAISS; downloaded the MiniLM model
  and executed dense evaluation successfully. See the final report for measured metrics.
- Phase 14: cloned on Windows; ran nine tests and nine subtests successfully, verified primary
  CISA/NVD live sources and Gemini 3.5 Flash-Lite generation with an actual lookup_cve tool call.
  Updated the default model after Gemini 2.5 Flash returned HTTP 404 for the new project.
- Phase 15: Windows Streamlit AppTest against live FastAPI; connection, CVE metrics and real
  Gemini answer displayed with zero exceptions.
- Phase 16: Windows CPU semantic retrieval verified (ten-query evaluation), and full live
  semantic + Gemini + NVD/CISA agent request passed with four evidence items.
