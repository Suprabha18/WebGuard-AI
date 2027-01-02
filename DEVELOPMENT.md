# WebGuard AI Development Checklist

Status labels: `verified`, `implemented but untested`, `partial`, `not implemented`.

| Phase | Task | Description | Status | Files Modified | Testing Performed | Remaining Issues |
| --- | --- | --- | --- | --- | --- | --- |
| 1 | 1.1 | Use `certifi` CA bundle for TLS verification, calculate expiry with `ssl.cert_time_to_seconds`, map `SSLCertVerificationError.verify_code` to explicit statuses, return `ssl_valid` as `True`/`False`/`None`, and keep `ssl_error` short and safe. | verified | `app/security/ssl_checker.py`, `tests/test_ssl_checker.py`, `DEVELOPMENT.md` | Installed `pytest` 9.2.0 in `venv`. Ran `.\venv\Scripts\python.exe -m pytest -v` (27 passed in 3.09s). Ran live `POST /scan` against `https://example.com`: `ssl_valid: true`, `ssl_status: "Valid"`, `days_until_expiry: 52`, `security_score: 45` (up +30 from earlier 15). Also observed offline DNS failure in sandbox returning `ssl_valid: null`, `ssl_status: "Connection Failed"`, `ssl_error: "DNS lookup failed."`. | `scoring_engine.py` still scores `ssl_valid = None` as failed until Task 1.4. `http_redirect` and `header_checker` still return raw exception strings until Task 1.5. Custom ports / IPv6 for TLS socket not yet handled (Task 1.2). |
| 1 | 1.2 | Real HTTPS probe, independent HTTP check, record redirect hops and final destination, handle loops, max 10 hops, relative `Location`, non-HTTP scheme stops, credential stripping, cross-host flag, streaming requests, custom ports, IPv6, and Phase 3 `validate_hop_url` hook. | verified | `app/security/ssl_checker.py`, `tests/test_ssl_checker.py`, `DEVELOPMENT.md` | Ran `.\venv\Scripts\python.exe -m pytest -v` (41 passed). Ran live `analyze_website()` against `https://example.com` (score 45, 1 hop HTTP 200), `http://example.com` (score 45, `https_enabled: true`), and `https://github.com` (score 95, 2 hops HTTP 301 → HTTPS 200). | `scoring_engine.py` still scores `None` as failed (Task 1.4). `header_checker.py` still returns raw exception strings and doesn't validate values (Tasks 1.3 & 1.5). `header_checker.py` and the certificate socket do not use `validate_hop_url`. A TLS protocol or cipher mismatch is reported as `https_enabled` `False`. `validate_hop_url` is a pass-through hook until Phase 3 SSRF protection. |
| 1 | 1.3 | Validate all six security headers by value, not just presence; report inspected response. | not implemented | — | — | Pending approval. |
| 1 | 1.4 | Mark failed/unrun checks as `unknown` instead of `failed`, return `Undetermined` level for incomplete scans, exclude unknown checks from Gemini findings. | not implemented | — | — | Pending approval. |
| 1 | 1.5 | Structured, safe errors for invalid URLs, timeouts, DNS, connection, and TLS failures. | not implemented | — | — | Pending approval. |
| 2 | 2.1 | Diagnose Gemini with safe server-side logging, migrate off deprecated default `gemini-2.5-flash`, add timeout. | not implemented | — | — | Currently returns `unavailable` in live scan. Pending Phase 1 and approval. |
| 2 | 2.2 | Return explanation, impact, severity, defensive exploitation implications, and remediation per finding. | not implemented | — | — | Pending approval. |
| 2 | 2.3 | Treat scanned data as untrusted; validate AI output schema and reject findings not matching a scanner check ID. | not implemented | — | — | Pending approval. |
| 2 | 2.4 | Add small AI provider interface between scanner and Gemini (do not add Ollama yet). | not implemented | — | — | Pending approval. |
| 3 | 3.1 | Strict HTTP/HTTPS URL validation; reject embedded credentials. | not implemented | — | — | Pending approval. |
| 3 | 3.2 | SSRF protection (IPv4/IPv6 blocked ranges, resolved IP pinning against DNS rebinding, redirect revalidation, ignore env proxies). | not implemented | — | — | Pending approval. |
| 3 | 3.3 | Connect/read timeouts, overall scan deadline, redirect/response size limits, rate limiting. | not implemented | — | — | Pending approval. |
| 3 | 3.4 | Send Gemini minimum evidence only and validate output. | not implemented | — | — | Pending approval. |
| 4 | 4.x | Responsive plain HTML/CSS/JS frontend dashboard served by FastAPI (safe text rendering, no `innerHTML`). | not implemented | — | — | Pending backend stabilization and approval. |
| 5 | 5.1 | Scan history with timestamps and comparison (SQLite). | not implemented | — | — | Pending approval. |
| 5 | 5.2 | PDF report generation. | not implemented | — | — | Pending approval. |
| 5 | 5.3 | End-to-end test matrix and performance checks. | not implemented | — | — | Pending approval. |
| 5 | 5.4 | Update README, docs, screenshots, pin dependencies, secret hygiene check. | not implemented | — | — | `pytest` was installed in `venv` for Task 1.1; pin when finalizing dependencies. |

## Repository Notes

- Local untracked file present before Task 1.1: `diagnose_ssl.py` (not modified).
- `.env` was never opened, printed, logged, or committed.
- No commits or pushes have been made.
