# Security model
Local single-user prototype; do not expose its API to the public internet. No authentication,
tenant isolation, rate limiting or production DLP is implemented. History is plain SQLite;
delete the local runtime directory when no longer needed. Do not enter secrets or private data.
API keys are environment variables; never commit .env. Public provider requests have fixed hosts,
timeouts and no redirects. Agent tools are allowlisted, read-only and argument-validated. There
is no shell, arbitrary URL fetch, scanning, arbitrary SQL or destructive tool. The output uses
plain text in the dashboard. Retrieved information is untrusted; system instructions, tool
validation and citation checking are defense layers but cannot guarantee prompt-injection resistance
or factual accuracy. No live exploitation testing is conducted.

## Discovery and adversarial evaluation
Discovery cannot accept arbitrary URLs or shell commands. Validated keyword, CWE, severity,
publication window and page bounds only reach the fixed NVD endpoint. The agent tool has a
three-record limit and shares the existing tool budget. Mock adversarial tests exercise unknown
tools, injected extra arguments, overlong inputs, grounding rejection and exhausted tool budgets.
These are implementation-level tests, not proof that every prompt injection fails. The public demo
does not load Gemini keys or persist user history; it uses a temporary SQLite cache, a process-wide
request gate and bounded searches, with no private data intended. It is not an authenticated
public production service. Do not submit private asset names or secrets.

## Hosted demonstration
The public app is available at https://vulnlens-prabhat0704.streamlit.app/. The dedicated `streamlit_app.py` entry point
instantiates settings with empty Gemini and NVD keys, uses fixed public upstream
endpoints, lexical retrieval, temporary SQLite, bounded inputs and a process-wide
request gate. The full local API, shared research history and Gemini tool execution are
not available to visitors. Invalid CVE input and a rapid repeat request were rejected
in a live browser smoke test. This gate is per process, not a distributed rate limiter.
The hosting provider may impose resource limits or sleep the app. No production
security guarantee is claimed. The user approved Streamlit OAuth access separately;
review or revoke that integration in GitHub settings if no longer needed.
