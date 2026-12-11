# Turtle Ant - Defender

An open-source, **defensive-only** cybersecurity testing and diagnostic agent (Go CLI + TypeScript/React Web UI) that inspects source code, configurations, dependencies, and authorized runtime/workflow behavior to produce actionable vulnerability reports across **10 priority-ranked security categories**.

> **Defensive-Only Commitment:** Turtle Ant - Defender is strictly a blue-hat diagnostic tool for auditing codebases and environments you own or are explicitly authorized to test. It never executes offensive exploits or destructive payloads, automatically redacts detected secrets before writing reports, and restricts runtime targets to loopback addresses unless explicitly allowlisted via `--allow-host`. See [docs/DEFENSIVE_SCOPE.md](docs/DEFENSIVE_SCOPE.md).

---

## Table of Contents

1. [10-Category Priority Lineup](#10-category-priority-lineup)
2. [Prerequisites](#prerequisites)
3. [Installation & Setup](#installation--setup)
4. [CLI Command Reference](#cli-command-reference)
5. [End-to-End Usage Workflows](#end-to-end-usage-workflows)
6. [Web UI Usage & Scripts](#web-ui-usage--scripts)
7. [Baseline & Allowlist Management](#baseline--allowlist-management)
8. [CI/CD Exit Codes](#cicd-exit-codes)
9. [Running Tests & Verification](#running-tests--verification)
10. [Output Artifacts & Schemas](#output-artifacts--schemas)
11. [Repository Layout & Roadmap](#repository-layout--roadmap)

---

## 10-Category Priority Lineup

Every finding emitted by Turtle Ant - Defender is mapped to one of 10 priority-ranked defensive categories:

| Rank | Category | What It Detects |
|---:|---|---|
| **1** | Broken Access Control & Authorization Bypasses | Missing object-level ownership/IDOR checks, missing API/server-action role guards, trusting client-side prices/roles |
| **2** | Security Misconfigurations & Leaked Secrets / Endpoints | Hardcoded secrets/keys/tokens (auto-redacted), exposed debug/admin paths (`actuator`, `phpinfo`, `.git`), verbose stack traces, permissive CORS/buckets |
| **3** | Injection Flaws (XSS, SQL/NoSQL & Command Injection) | Unescaped DOM sinks (`innerHTML`), string-concatenated queries, unsanitized shell arguments |
| **4** | Software Supply Chain & Outdated Dependencies | Known CVEs in lockfiles, unpinned/risky packages, over-privileged CI/CD workflows |
| **5** | Authentication, Session & Token Weaknesses | Session/JWT flaws, missing cookie flags (`HttpOnly`, `Secure`, `SameSite`), missing token rotation/revocation, missing rate limits |
| **6** | SSRF, Unsafe File Uploads & Audit Logging Gaps | Outbound server fetches targeting private/internal/metadata IP ranges, unsafe file uploads, missing auth/access audit logs |
| **7** | Business Logic & Workflow Bypasses | Step-order skips, negative quantities/amounts, single-use promo/rule bypasses |
| **8** | Race Conditions & Exceptional Condition Handling | Concurrency/TOCTOU flaws (double-spends, quota bypasses), fail-open error handling, unrolled partial transactions |
| **9** | Cryptographic & Transport Weaknesses | Weak password hashes (MD5/SHA-1), hardcoded/reused keys, weak randomness, missing HTTPS/HSTS/TLS protections |
| **10** | Insecure Deserialization, Data Integrity & CSRF | Untrusted serialized objects, unsigned payloads/artifacts, missing CSRF/Origin protections on cookie-authenticated mutations |

---

## Prerequisites

- **Go** `1.22+` (for the CLI orchestrator — zero external Go dependencies in Phase 1)
- **Node.js** `20+` and **npm** `10+` (for the TypeScript + React Web UI)
- **Git** `2.35+`
- *(Optional, used by Phase 2 adapters)*: `semgrep`, `gitleaks`, `osv-scanner`

---

## Installation & Setup

### Quick Start in Windows Command Prompt (`cmd.exe`)

**Option A — One-line installer (recommended, no Go required once a release is published):**
```bat
curl -fsSL https://raw.githubusercontent.com/itsZekiee/Turtle-Ant-Defender/main/scripts/install.cmd -o %TEMP%\install-turtle-ant.cmd && %TEMP%\install-turtle-ant.cmd
```
*(Downloads the latest Windows binary with SHA-256 verification into `%LOCALAPPDATA%\TurtleAnt\bin` and adds it to your User `PATH`. Automatically falls back to `go install` if Go is present and no release tag exists yet.)*

**Option B — One-command install via Go (`Go 1.22+`):**
```bat
go install github.com/itsZekiee/Turtle-Ant-Defender/cli/cmd/turtle-ant@main
```

Once installed, open a new `C:\Windows\System32\cmd.exe` window anywhere and run:
```bat
:: Launch the interactive intro menu (use ↑/↓ arrow keys + Enter)
turtle-ant

:: Or scan any authorized Git repository directly by pasting its link
turtle-ant https://github.com/owner/repo
```

> **Maintainers:** Push a tag (`git tag v0.2.0 && git push origin v0.2.0`) to trigger [.github/workflows/release.yml](.github/workflows/release.yml) and automatically publish prebuilt Windows/Linux/macOS binaries + `checksums.txt`.

---

### 1. Clone the Repository (Build From Source)

```bash
git clone https://github.com/itsZekiee/Turtle-Ant-Defender.git
cd Turtle-Ant-Defender
```

In Windows `cmd.exe`, you can immediately run `turtle-ant` in the repo root — [turtle-ant.cmd](turtle-ant.cmd) automatically compiles `cli\bin\turtle-ant.exe` on first run.

### 2. Build the Go CLI

**Windows (PowerShell):**
```powershell
cd cli
go build -o bin/turtle-ant.exe ./cmd/turtle-ant
.\bin\turtle-ant.exe version
cd ..
```

**macOS / Linux:**
```bash
cd cli
go build -o bin/turtle-ant ./cmd/turtle-ant
./bin/turtle-ant version
cd ..
```

> You can also run commands directly without building a binary using `go run ./cmd/turtle-ant <command> [flags]` from inside `cli/`.

### 3. Install & Build the Web UI

```bash
cd web
npm install
npm run build
cd ..
```

### 4. Local Environment Configuration (Optional)

Copy `.env.example` to `.env` if you want local environment overrides. **Never commit `.env` or real credentials** (`.env` and key files are ignored in `.gitignore`).

```powershell
Copy-Item .env.example .env
```

---

## CLI Command Reference

All CLI commands follow the pattern:

```text
turtle-ant <command> [flags]
```

### `turtle-ant sample`

Generates a schema-compliant synthetic diagnostic report containing 10 realistic findings (one per category rank 1–10), with secret evidence redacted, plus a Markdown summary and `verification_candidates.json`.

| Flag | Default | Description |
|---|---|---|
| `--out-json` | `docs/samples/sample-report.json` | Destination path for JSON report (`finding.schema.json`) |
| `--out-md` | `docs/samples/sample-report.md` | Destination path for Markdown developer report |
| `--out-candidates` | `docs/samples/verification_candidates.json` | Destination path for safe verification candidates JSON |

**Example:**
```powershell
# From cli/
go run ./cmd/turtle-ant sample `
  --out-json ../docs/samples/sample-report.json `
  --out-md ../docs/samples/sample-report.md `
  --out-candidates ../docs/samples/verification_candidates.json
```

---

### `turtle-ant` (Interactive Launcher)

Running `turtle-ant` with no arguments opens the startup banner and an interactive `↑`/`↓` + `Enter` command selector (`scan`, `sample`, `serve`, `help`, `version`, `exit`). Selecting `scan` lets you paste either a local path or a Git repository link (`https://...` or `git@...`).

---

### `turtle-ant scan`

Runs registered defensive analyzers against an authorized local directory or remote Git repository URL (via a hardened shallow clone with hooks and symlinks disabled), deduplicates findings deterministically, applies optional baseline suppressions, writes JSON/Markdown/`verification_candidates.json` outputs, and optionally enforces a CI severity gate.

| Flag | Default | Description |
|---|---|---|
| `--target` | `.` | Local directory path (or pasted Git repository URL) to inspect |
| `--repo` | *(empty)* | Remote Git repository URL (`https://...` or `git@...`) to shallow-clone into a temporary workspace and scan defensively |
| `--branch` | *(default branch)* | Optional Git branch or tag to checkout when scanning a repository URL |
| `--name` | *(basename / repo name)* | Friendly display name for the scanned project |
| `--url` | *(empty)* | Optional authorized staging/local URL (`http://` or `https://`) for safe diagnostic checks |
| `--allow-host` | *(empty)* | Comma-separated explicitly authorized non-local hostnames (required whenever `--url` is not `localhost`/`127.0.0.1`/`::1`) |
| `--exclude` | *(empty)* | Comma-separated relative directories or glob patterns to skip (in addition to `.git`, `node_modules`, `vendor`, `dist`, `build`, `.next`, `.venv`, `__pycache__`, `target`) |
| `--baseline` | *(empty)* | Path to a `.turtle-ant-baseline.json` allowlist/baseline file |
| `--out-json` | `reports/turtle-ant-report.json` | Output path for JSON report |
| `--out-md` | `reports/turtle-ant-report.md` | Output path for Markdown report |
| `--out-candidates` | `reports/verification_candidates.json` | Output path for safe verification candidates |
| `--analyzers` | `all` | Comma-separated built-in analyzers: `all`, `static-ast`, `secrets-scanner`, `config-audit`, `supply-chain`, `workflow-audit`, `runtime-http` |
| `--probe-rate-limit` | `false` | Enable safe 3-request rate-limit header inspection when `--url` is provided |
| `--enable-external` | `false` | Also invoke installed optional open-source engines (`semgrep`, `gitleaks`, `osv-scanner`) |
| `--semgrep-rules` | `rules/semgrep` | Path to defensive Semgrep rules directory (used with `--enable-external`) |
| `--gitleaks-config` | `rules/gitleaks/gitleaks.toml` | Path to Gitleaks config file (used with `--enable-external`) |
| `--fail-on` | *(empty)* | Fail with exit code `3` if any **open** finding meets or exceeds severity: `CRITICAL`, `HIGH`, `MEDIUM`, `LOW`, or `INFO` |
| `--no-color` | `false` | Disable ANSI colors in terminal output (also honors `NO_COLOR`) |

**Examples:**

```bat
:: Scan a Git repository directly in cmd.exe
turtle-ant https://github.com/owner/repo
turtle-ant scan --repo https://github.com/owner/repo --branch main
```

```powershell
# Basic static scan of a repository
.\cli\bin\turtle-ant.exe scan --target . --name "my-service"

# Scan using specific built-in analyzers + optional installed open-source engines
.\cli\bin\turtle-ant.exe scan `
  --target . `
  --analyzers static-ast,secrets-scanner,config-audit,supply-chain `
  --enable-external

# Scan with exclusions, baseline file, and CI failure threshold
.\cli\bin\turtle-ant.exe scan `
  --target C:\path\to\app `
  --exclude "fixtures/**,generated/**" `
  --baseline .turtle-ant-baseline.json `
  --out-json reports/turtle-ant-report.json `
  --out-md reports/turtle-ant-report.md `
  --out-candidates reports/verification_candidates.json `
  --fail-on HIGH

# Scan with an authorized local runtime target (loopback allowed by default)
.\cli\bin\turtle-ant.exe scan --target . --url http://127.0.0.1:3000

# Scan with an explicitly authorized staging hostname
.\cli\bin\turtle-ant.exe scan `
  --target . `
  --url https://staging.internal.example `
  --allow-host staging.internal.example
```

> **Scope Guardrail:** Running `--url https://example.com` without `--allow-host example.com` will immediately abort with an authorization guardrail error.

---

### `turtle-ant serve`

Starts a lightweight, read-only local HTTP server bound to loopback (`127.0.0.1`) so the Web UI can load a generated JSON report directly.

| Flag | Default | Description |
|---|---|---|
| `--report` | `docs/samples/sample-report.json` | Path to the JSON report file to serve |
| `--addr` | `127.0.0.1:8787` | Local bind address (keep on `127.0.0.1` for safety) |
| `--cors-origin` | `http://localhost:5173` | Allowed origin for the local Web UI dev server |

**Endpoints exposed:**
- `GET /api/health` — Returns tool name, version, and `defensive_only: true`.
- `GET /api/report` — Returns the JSON report configured via `--report`.

**Example:**
```powershell
.\cli\bin\turtle-ant.exe serve `
  --report reports/turtle-ant-report.json `
  --addr 127.0.0.1:8787 `
  --cors-origin http://127.0.0.1:5173
```

---

### `turtle-ant version` / `turtle-ant help`

```powershell
.\cli\bin\turtle-ant.exe version
.\cli\bin\turtle-ant.exe help
.\cli\bin\turtle-ant.exe scan -h
```

---

## End-to-End Usage Workflows

### Workflow A: Quick Tour Using the Sample Report + Web UI

1. **Terminal 1 — Generate & serve the sample report (requires Go):**
   ```powershell
   cd cli
   go run ./cmd/turtle-ant sample
   go run ./cmd/turtle-ant serve --report ../docs/samples/sample-report.json --cors-origin http://127.0.0.1:5173
   ```
2. **Terminal 2 — Start the Web UI:**
   ```powershell
   cd web
   npm run dev
   ```
3. Open `http://127.0.0.1:5173` in your browser:
   - The built-in 10-category sample report loads immediately (even without starting the Go CLI).
   - Click **Connect CLI Server** to fetch the live report from `http://127.0.0.1:8787/api/report`.
   - Or click **Load Report JSON** to open any local `turtle-ant-report.json` directly in the browser.

### Workflow B: Local Repository Audit & Markdown Review

```powershell
.\cli\bin\turtle-ant.exe scan `
  --target C:\Users\you\projects\my-api `
  --out-json reports/my-api-report.json `
  --out-md reports/my-api-report.md `
  --out-candidates reports/my-api-candidates.json
```

Review `reports/my-api-report.md` in your editor or upload `reports/my-api-report.json` into the Web UI for interactive triage.

---

## Web UI Usage & Scripts

Run from inside `web/` (or from repo root using `npm --prefix web <script>`):

| Command | Description |
|---|---|
| `npm run dev` | Starts Vite dev server at `http://127.0.0.1:5173` |
| `npm run typecheck` | Runs strict TypeScript checking (`tsc --noEmit`) |
| `npm run build` | Runs TypeScript check + production bundle build to `web/dist/` |
| `npm run preview` | Previews the production build locally |

### Web UI Capabilities
- **Multi-facet Filtering:** Filter findings by **Category Rank (1–10)**, **Severity** (`CRITICAL`–`INFO`), **Reachability** (`public`, `authenticated`, `internal_only`, `unknown`), **Status** (`open`, `baselined`, `suppressed`, `needs_verification`, `resolved`), and full-text search across rule IDs, files, endpoints, CWEs, and tags.
- **Finding Inspector:** Displays exact file/line or endpoint location, reachability & auth-guard detection status, redacted code evidence, deterministic SHA-256 fingerprint, step-by-step remediation guidance, and safe verification instructions.
- **Baseline / Allowlist Export:** Toggle findings with **Add to Baseline** and click **Export Baseline** to download `.turtle-ant-baseline.json`.

---

## Baseline & Allowlist Management

Every finding receives a deterministic SHA-256 `fingerprint` computed from its rule ID, category rank, location, and matched pattern. To suppress accepted or legacy findings across scans without hiding new issues:

1. Export `.turtle-ant-baseline.json` from the Web UI (or create one manually):
   ```json
   {
     "schema_version": "1.0.0",
     "entries": [
       {
         "fingerprint": "9a4e1c20f8b14d2ea01b77c4e291f0a1",
         "rule_id": "TAD-BAC-001",
         "reason": "Tracked in SEC-142; scheduled for next sprint",
         "approved_by": "security-review",
         "expires_at": "2027-01-15T00:00:00Z"
       }
     ]
   }
   ```
2. Pass it to the CLI:
   ```powershell
   .\cli\bin\turtle-ant.exe scan --target . --baseline .turtle-ant-baseline.json --fail-on HIGH
   ```
   Baselined findings are marked `"status": "baselined"` in reports and are excluded from triggering `--fail-on` CI failures.

---

## CI/CD Exit Codes

| Exit Code | Meaning |
|---:|---|
| `0` | Success — scan/command completed and no open findings exceeded `--fail-on` |
| `1` | Runtime or scope error (e.g., invalid target path, blocked unauthorized host, I/O error) |
| `2` | Invalid CLI usage or unrecognized flag/severity value |
| `3` | CI quality gate triggered — one or more **open** findings met or exceeded `--fail-on` |

---

## Running Tests & Verification

### Go CLI Unit Tests
```powershell
cd cli
go test -v ./...
```

### Web UI Typecheck & Production Build
```powershell
npm --prefix web run typecheck
npm --prefix web run build
```

### Validate JSON Schema Syntax
```powershell
node -e "JSON.parse(require('fs').readFileSync('schemas/finding.schema.json','utf8')); JSON.parse(require('fs').readFileSync('schemas/verification_candidates.schema.json','utf8')); console.log('Schemas OK');"
```

---

## Output Artifacts & Schemas

- [schemas/finding.schema.json](schemas/finding.schema.json) — Canonical JSON Schema (Draft 2020-12) for diagnostic reports.
- [schemas/verification_candidates.schema.json](schemas/verification_candidates.schema.json) — Schema for `verification_candidates.json`, listing open findings recommended for safe, non-destructive verification.
- `*.md` report — Developer-friendly Markdown summary with severity/category breakdowns, redacted snippets, remediation steps, and verification guidance.

---

## Repository Layout & Roadmap

```text
.
├── cli/         # Go CLI orchestrator, scope guardrails, finding bus, report & sample generators
├── web/         # TypeScript + React (Vite) diagnostic dashboard & baseline manager
├── schemas/     # JSON Schemas (finding.schema.json, verification_candidates.schema.json)
├── rules/       # Declarative Semgrep & Gitleaks defensive rule packs
├── docs/        # Defensive scope policy, architecture notes, and sample reports
└── reports/     # Local scan output directory (gitignored except .gitkeep)
```

### Phased Build Plan

- **Phase 1 (Complete):** Repo bootstrap, `finding.schema.json`, Go CLI skeleton + 10-category sample report generator, TypeScript/React Web UI skeleton, starter Semgrep/Gitleaks rules, and documentation.
- **Phase 2 (Complete):** Built-in static code (`static-ast`), secrets (`secrets-scanner` with mandatory redaction), config (`config-audit`), and supply-chain/CI (`supply-chain`) analyzers covering Categories 1–5 & 9–10, optional Semgrep/Gitleaks/OSV-Scanner adapters, expanded Semgrep rules, and fixture test suite.
- **Phase 3 (Complete):** Workflow/SSRF/upload/audit/business-logic/concurrency analyzer (`workflow-audit`, Categories 6–8), safe runtime HTTP/header/CORS/cookie/debug-path/rate-limit probes (`runtime-http`), SSRF egress validator, bounded concurrency & workflow test helpers (`internal/verify`), reachability-prioritized deduplication & static-runtime correlation, and enriched `verification_candidates.json`.
- **Phase 4 (Next):** Web UI polish, sample GitHub Actions CI workflow, generated release sample artifacts, and final documentation.

For architecture diagrams and security boundaries, see [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) and [docs/DEFENSIVE_SCOPE.md](docs/DEFENSIVE_SCOPE.md).
