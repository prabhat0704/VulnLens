# Learning guide
## 1. APIs and security data
HTTP connects a client to a server; GET retrieves data and POST submits a body. JSON is the
serialization format. Inspect the NVD adapter and trace a CVE from API response to Pydantic record.
CVE identifies a vulnerability, CWE classifies a weakness, CVSS measures technical severity.
KEV records known exploitation evidence. Exercise: add a new demo record with attributed references.
## 2. Databases
SQLite stores tables locally; parameter placeholders prevent data becoming SQL syntax.
Inspect cache and history; write a parameterized read function and test cache expiry.
## 3. RAG
A language model generates text from context; retrieval selects evidence before generation.
The curated passages are already chunked. Embeddings encode text as vectors; a normalized
dot product ranks similarity. FAISS is an index, not a relational database.
Exercise: compare lexical search against the semantic mode using paraphrased queries.
## 4. LLM and agent
The Gemini API receives system instructions plus question and evidence. Function calling
returns structured proposals instead of executing Python itself. The agent loops through
proposal, validation, execution and result. Exercise: add a safe read-only CWE lookup,
including a declared schema, validation and test.
## 5. Security
Treat model output as untrusted. Validate all tool parameters, keep URLs fixed and avoid
shell execution. Test denied calls in your own local application. Do not supply confidential data.
## 6. Interview
Explain why RAG reduces but does not eliminate hallucination, why CISA KEV is tri-state,
why CVSS differs from risk, why tools are independent from the model, and how you would
evaluate retrieval with held-out labeled queries and factual accuracy with human review.
This extends image/video ML experience into text inference, software engineering and AI security.
