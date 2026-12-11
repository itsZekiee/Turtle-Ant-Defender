# Defensive-Only Scope & Authorization Policy

**Turtle Ant - Defender** is strictly a **blue-hat, defensive-only cybersecurity diagnostic agent** designed for developers and security engineers auditing their own codebases, configurations, dependencies, and authorized staging/local environments.

## Core Guardrails

1. **No Offensive Exploitation:** This project never ships exploit payloads, automated attack runners, credential stuffers, or destructive fuzzers.
2. **Explicit Target Authorization:** Runtime HTTP/header/cookie diagnostics only allow loopback targets (`localhost`, `127.0.0.1`, `::1`) by default. Any non-local hostname must be explicitly authorized via `--allow-host`.
3. **Automatic Secret Redaction:** Secret detectors redact matched values before writing JSON/Markdown reports so credentials are never copied into logs, artifacts, or CI outputs.
4. **Non-Destructive Verification Candidates:** Findings that warrant live confirmation are exported to `verification_candidates.json` with safe, read-only or staging-fixture verification instructions.

## 10 Priority-Ranked Diagnostic Categories

| Rank | Category | Primary Focus |
|---:|---|---|
| 1 | Broken Access Control & Authorization Bypasses | Missing ownership/IDOR checks, missing API role guards, trusting client prices/roles |
| 2 | Security Misconfigurations & Leaked Secrets / Endpoints | Hardcoded secrets/keys, exposed debug/admin paths, verbose traces, permissive CORS/buckets |
| 3 | Injection Flaws (XSS, SQL/NoSQL & Command Injection) | DOM sinks (`innerHTML`), concatenated queries, unsanitized shell arguments |
| 4 | Software Supply Chain & Outdated Dependencies | Lockfile CVEs, unpinned/risky packages, over-privileged CI/CD workflows |
| 5 | Authentication, Session & Token Weaknesses | JWT/session flaws, missing cookie flags (`HttpOnly`/`Secure`/`SameSite`), missing rate limits |
| 6 | SSRF, Unsafe File Uploads & Audit Logging Gaps | Unvalidated outbound fetches to private/metadata IPs, unsafe uploads, missing audit trails |
| 7 | Business Logic & Workflow Bypasses | Step-order skips, negative quantities/amounts, single-use promo bypasses |
| 8 | Race Conditions & Exceptional Condition Handling | TOCTOU/double-spend risks, fail-open error handling, partial unrolled transactions |
| 9 | Cryptographic & Transport Weaknesses | Weak password hashes (MD5/SHA-1), hardcoded keys, weak RNG, missing HTTPS/HSTS/TLS |
| 10 | Insecure Deserialization, Data Integrity & CSRF | Untrusted deserialization, unsigned payloads, missing CSRF/Origin guards |
