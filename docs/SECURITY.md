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
