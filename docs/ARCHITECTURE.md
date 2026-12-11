# Turtle Ant - Defender Architecture

```
+-------------------------------------------------------------------+
|                     Turtle Ant - Defender CLI                     |
|                       (Go 1.22 — cli/)                            |
|                                                                   |
|  Target Discovery & Scope Guardrails (internal/scope)             |
|        |                                                          |
|        v                                                          |
|  Scan Scheduler & Unified Finding Bus (internal/engine)           |
|   |-- Phase 2: Static AST, Secrets, Config, Supply-Chain          |
|   |-- Phase 2: Semgrep / Gitleaks / OSV-Scanner adapters          |
|   |-- Phase 3: Safe Runtime HTTP/Cookie/SSRF & Concurrency Probes |
|        |                                                          |
|        v                                                          |
|  Deterministic Deduplication + Reachability + Baseline Filter     |
|        |                                                          |
|        +--> finding.schema.json Report (JSON)                     |
|        +--> Developer Actionable Report (Markdown)                |
|        +--> verification_candidates.json (Safe Checks)            |
|        +--> Local Read-Only API (127.0.0.1:8787 via `serve`)      |
+-------------------------------------------------------------------+
                                 |
                                 v
+-------------------------------------------------------------------+
|                     Diagnostic Web UI (web/)                      |
|                   TypeScript + React + Vite                       |
|  - Filter by Category Rank (1-10), Severity, Reachability, Status |
|  - Inspect Evidence (Redacted), Remediation & Safe Verification   |
|  - Export .turtle-ant-baseline.json for CI Allowlist Management   |
+-------------------------------------------------------------------+
```

## Directory Layout

- `cli/` — Go CLI orchestrator, models, scope guardrails, report writers, sample generator, and unit tests.
- `web/` — TypeScript + React (Vite) diagnostic dashboard for viewing and triaging generated reports.
- `schemas/` — JSON Schemas (`finding.schema.json`, `verification_candidates.schema.json`).
- `rules/` — Declarative Semgrep and Gitleaks defensive rule configurations.
- `docs/` — Defensive scope policy, architecture notes, and sample reports.
