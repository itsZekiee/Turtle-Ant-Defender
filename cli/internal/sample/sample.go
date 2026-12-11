package sample

import (
	"time"

	"github.com/itsZekiee/Turtle-Ant-Defender/cli/internal/engine"
	"github.com/itsZekiee/Turtle-Ant-Defender/cli/internal/model"
)

// GenerateReport produces a schema-compliant defensive sample report covering all 10 priority categories.
func GenerateReport() model.Report {
	raw := []model.Finding{
		{
			RuleID:       "TAD-BAC-001",
			Title:        "Missing Object-Level Ownership Check on Invoice Endpoint",
			Description:  "The GET /api/invoices/:id handler fetches an invoice directly by route parameter without verifying that invoice.ownerId matches the authenticated session user.",
			CategoryRank: 1,
			Severity:     model.SeverityCritical,
			Confidence:   "HIGH",
			Status:       "open",
			Analyzer:     "sample-generator",
			Location: model.LocationInfo{
				File:      "src/api/invoices/handler.ts",
				StartLine: 42,
				EndLine:   55,
				Endpoint:  "/api/invoices/:id",
				Method:    "GET",
			},
			Reachability: model.ReachabilityInfo{
				State:             "authenticated",
				AuthGuardDetected: true,
				Entrypoint:        "Express router /api/invoices/:id",
				Notes:             "Authentication middleware is present, but object-level authorization (IDOR guard) is missing.",
			},
			Evidence: model.EvidenceInfo{
				Snippet:        "const invoice = await db.invoices.findUnique({ where: { id: req.params.id } });\nreturn res.json(invoice);",
				Redacted:       false,
				MatchedPattern: "findUnique-by-req-param-without-owner-filter",
				Context:        "Handler returns tenant record solely by user-controlled identifier.",
			},
			Remediation: model.RemediationInfo{
				Summary: "Scope database queries by the authenticated principal's tenant/user ID and enforce centralized policy checks.",
				Steps: []string{
					"Filter invoice queries with `{ id: req.params.id, ownerId: req.user.id }` or verify `invoice.ownerId === req.user.id` before returning data.",
					"Return HTTP 404 or 403 consistently when ownership verification fails.",
					"Add an automated authorization matrix integration test covering cross-tenant access attempts.",
				},
				CWE:   []string{"CWE-639"},
				OWASP: []string{"A01:2021-Broken Access Control"},
			},
			Verification: model.VerificationInfo{
				CandidateForRuntimeCheck: true,
				SafeCheckType:            "authz-matrix-test",
				Steps: []string{
					"Run staging unit/integration test with two seeded test accounts (User A and User B).",
					"Verify GET /api/invoices/<user-a-invoice-id> using User B's session returns HTTP 403 or 404.",
				},
			},
			Tags: []string{"idor", "bola", "access-control"},
		},
		{
			RuleID:       "TAD-SEC-002",
			Title:        "Hardcoded API Secret and Permissive Wildcard CORS Policy",
			Description:  "A static bearer secret was detected in configuration alongside `Access-Control-Allow-Origin: *` with credentials enabled.",
			CategoryRank: 2,
			Severity:     model.SeverityCritical,
			Confidence:   "HIGH",
			Status:       "open",
			Analyzer:     "sample-generator",
			Location: model.LocationInfo{
				File:      "config/gateway.yaml",
				StartLine: 14,
				EndLine:   21,
				Endpoint:  "/api/*",
				Method:    "OPTIONS",
			},
			Reachability: model.ReachabilityInfo{
				State:             "public",
				AuthGuardDetected: false,
				Entrypoint:        "API gateway global CORS middleware",
				Notes:             "Publicly reachable configuration affects all API responses.",
			},
			Evidence: model.EvidenceInfo{
				Snippet:        "api_token: \"sk_live_REDACTED_0000\"\ncors:\n  allow_origin: \"*\"\n  allow_credentials: true",
				Redacted:       true,
				MatchedPattern: "secret-key-literal-and-wildcard-cors",
				Context:        "Secret value was automatically redacted before report serialization.",
			},
			Remediation: model.RemediationInfo{
				Summary: "Rotate the exposed key, load secrets from a secret manager, and restrict CORS origins to an explicit allowlist.",
				Steps: []string{
					"Revoke and rotate the leaked token immediately and purge it from Git history.",
					"Inject runtime secrets via environment variables or a KMS/Vault secret manager.",
					"Replace `allow_origin: \"*\"` with explicit trusted frontend origins.",
				},
				CWE:   []string{"CWE-798", "CWE-942"},
				OWASP: []string{"A05:2021-Security Misconfiguration"},
			},
			Verification: model.VerificationInfo{
				CandidateForRuntimeCheck: true,
				SafeCheckType:            "http-header-inspect",
				Steps: []string{
					"Send a passive OPTIONS request with an untrusted Origin header to the authorized staging endpoint.",
					"Confirm Access-Control-Allow-Origin does not reflect untrusted origins or wildcard with credentials.",
				},
			},
			Tags: []string{"secrets", "cors", "misconfiguration"},
		},
		{
			RuleID:       "TAD-INJ-003",
			Title:        "String-Concatenated SQL Query with Unsanitized Search Parameter",
			Description:  "User-controlled `req.query.q` is interpolated directly into a raw SQL template string instead of using parameterized bindings.",
			CategoryRank: 3,
			Severity:     model.SeverityCritical,
			Confidence:   "HIGH",
			Status:       "open",
			Analyzer:     "sample-generator",
			Location: model.LocationInfo{
				File:      "src/repositories/productRepo.ts",
				StartLine: 28,
				EndLine:   32,
				Endpoint:  "/api/products/search",
				Method:    "GET",
			},
			Reachability: model.ReachabilityInfo{
				State:             "public",
				AuthGuardDetected: false,
				Entrypoint:        "GET /api/products/search",
				Notes:             "Public catalog endpoint passes query parameter directly to database layer.",
			},
			Evidence: model.EvidenceInfo{
				Snippet:        "const sql = `SELECT id, name, price FROM products WHERE name ILIKE '%${query}%'`;\nreturn db.query(sql);",
				Redacted:       false,
				MatchedPattern: "template-literal-sql-query",
				Context:        "Direct string interpolation inside db.query().",
			},
			Remediation: model.RemediationInfo{
				Summary: "Use parameterized queries or typed query builder bindings for all SQL statements.",
				Steps: []string{
					"Rewrite the query using bound placeholders: `db.query('SELECT id, name, price FROM products WHERE name ILIKE $1', ['%' + query + '%'])`.",
					"Validate and bound input length before executing search queries.",
				},
				CWE:   []string{"CWE-89"},
				OWASP: []string{"A03:2021-Injection"},
			},
			Verification: model.VerificationInfo{
				CandidateForRuntimeCheck: false,
				SafeCheckType:            "unit-test",
				Steps: []string{
					"Add a unit test verifying special characters (quotes, wildcards) are passed as query parameters rather than interpolated SQL.",
				},
			},
			Tags: []string{"sqli", "injection"},
		},
		{
			RuleID:       "TAD-SCA-004",
			Title:        "Outdated Dependency with Known High-Severity CVE & Unpinned GitHub Action",
			Description:  "Package `lodash@4.17.19` in package-lock.json has known prototype pollution advisories, and `.github/workflows/ci.yml` uses a floating `@main` action ref.",
			CategoryRank: 4,
			Severity:     model.SeverityHigh,
			Confidence:   "HIGH",
			Status:       "open",
			Analyzer:     "sample-generator",
			Location: model.LocationInfo{
				File:      "package-lock.json",
				StartLine: 184,
				EndLine:   190,
				Package:   "lodash",
				Version:   "4.17.19",
			},
			Reachability: model.ReachabilityInfo{
				State:             "internal_only",
				AuthGuardDetected: false,
				Entrypoint:        "Build and runtime dependency graph",
				Notes:             "Upgrade recommended; check transitive usage of merge/template helpers.",
			},
			Evidence: model.EvidenceInfo{
				Snippet:        "\"node_modules/lodash\": { \"version\": \"4.17.19\" }",
				Redacted:       false,
				MatchedPattern: "osv-known-vulnerable-version",
				Context:        "Advisory GHSA-35jh-r3h4-6jhm fixed in lodash >= 4.17.21.",
			},
			Remediation: model.RemediationInfo{
				Summary: "Upgrade vulnerable dependencies to patched versions and pin CI/CD actions to immutable commit SHAs.",
				Steps: []string{
					"Upgrade `lodash` to `>= 4.17.21` and regenerate lockfiles.",
					"Pin third-party GitHub Actions to full 40-character commit SHAs with least-privilege `permissions:`.",
				},
				CWE:   []string{"CWE-1104", "CWE-829"},
				OWASP: []string{"A06:2021-Vulnerable and Outdated Components"},
			},
			Verification: model.VerificationInfo{
				CandidateForRuntimeCheck: false,
				SafeCheckType:            "dependency-audit",
				Steps: []string{
					"Re-run OSV-Scanner and `npm audit` after updating the lockfile to verify zero known high/critical advisories.",
				},
			},
			Tags: []string{"sca", "cve", "supply-chain"},
		},
		{
			RuleID:       "TAD-AUTH-005",
			Title:        "Session Cookie Missing HttpOnly, Secure, and SameSite Flags",
			Description:  "The login response issues a session cookie without `HttpOnly`, `Secure`, or `SameSite=Lax/Strict` attributes and lacks login rate limiting.",
			CategoryRank: 5,
			Severity:     model.SeverityHigh,
			Confidence:   "HIGH",
			Status:       "open",
			Analyzer:     "sample-generator",
			Location: model.LocationInfo{
				File:      "src/auth/session.ts",
				StartLine: 61,
				EndLine:   68,
				Endpoint:  "/api/auth/login",
				Method:    "POST",
			},
			Reachability: model.ReachabilityInfo{
				State:             "public",
				AuthGuardDetected: false,
				Entrypoint:        "POST /api/auth/login",
				Notes:             "Authentication entrypoint exposed publicly.",
			},
			Evidence: model.EvidenceInfo{
				Snippet:        "res.cookie('sid', token, { httpOnly: false, secure: false });",
				Redacted:       false,
				MatchedPattern: "insecure-session-cookie-options",
				Context:        "Cookie accessible to client scripts and transmitted over plain HTTP.",
			},
			Remediation: model.RemediationInfo{
				Summary: "Harden session cookie attributes, rotate session IDs on login, and apply brute-force rate limiting.",
				Steps: []string{
					"Set `{ httpOnly: true, secure: true, sameSite: 'lax', path: '/' }` on session cookies.",
					"Regenerate session identifiers upon privilege change or login and invalidate on logout.",
					"Configure IP + account rate limiting on `/api/auth/login`.",
				},
				CWE:   []string{"CWE-614", "CWE-1004", "CWE-307"},
				OWASP: []string{"A07:2021-Identification and Authentication Failures"},
			},
			Verification: model.VerificationInfo{
				CandidateForRuntimeCheck: true,
				SafeCheckType:            "cookie-flag-inspect",
				Steps: []string{
					"Inspect `Set-Cookie` headers returned by the authorized staging login endpoint.",
					"Verify `HttpOnly`, `Secure`, and `SameSite` flags are present.",
				},
			},
			Tags: []string{"cookies", "session", "auth"},
		},
		{
			RuleID:       "TAD-SSRF-006",
			Title:        "Unvalidated Server-Side Fetch URL Without Private-IP Egress Guard",
			Description:  "Webhook preview fetcher calls `fetch(req.body.callbackUrl)` without restricting protocols or blocking RFC1918/loopback/cloud-metadata IP ranges.",
			CategoryRank: 6,
			Severity:     model.SeverityHigh,
			Confidence:   "MEDIUM",
			Status:       "open",
			Analyzer:     "sample-generator",
			Location: model.LocationInfo{
				File:      "src/services/webhookPreview.ts",
				StartLine: 19,
				EndLine:   29,
				Endpoint:  "/api/webhooks/test",
				Method:    "POST",
			},
			Reachability: model.ReachabilityInfo{
				State:             "authenticated",
				AuthGuardDetected: true,
				Entrypoint:        "POST /api/webhooks/test",
				Notes:             "Requires authenticated user, lacks outbound destination allowlist and audit logging.",
			},
			Evidence: model.EvidenceInfo{
				Snippet:        "const resp = await fetch(req.body.callbackUrl, { method: 'POST', body: payload });",
				Redacted:       false,
				MatchedPattern: "unvalidated-outbound-fetch",
				Context:        "No DNS resolution IP validation or redirect restriction detected before outbound call.",
			},
			Remediation: model.RemediationInfo{
				Summary: "Enforce an HTTPS domain allowlist, resolve DNS prior to connecting, block private/link-local/metadata IP ranges, and log all egress denials.",
				Steps: []string{
					"Allow only `https://` URLs matching approved webhook domains.",
					"Resolve the hostname and reject loopback, RFC1918, link-local (`169.254.169.254`), and IPv6 ULA addresses; disable automatic redirects.",
					"Emit structured security audit logs on rejected destinations and auth failures.",
				},
				CWE:   []string{"CWE-918", "CWE-778"},
				OWASP: []string{"A10:2021-Server-Side Request Forgery", "A09:2021-Security Logging and Monitoring Failures"},
			},
			Verification: model.VerificationInfo{
				CandidateForRuntimeCheck: true,
				SafeCheckType:            "ssrf-allowlist-check",
				Steps: []string{
					"Run unit tests verifying the URL validator rejects loopback (`127.0.0.1`), RFC1918 (`10.0.0.1`), and link-local metadata addresses before any socket is opened.",
				},
			},
			Tags: []string{"ssrf", "audit-logging"},
		},
		{
			RuleID:       "TAD-BIZ-007",
			Title:        "Checkout Handler Accepts Client-Supplied Unit Price and Negative Quantity",
			Description:  "The cart checkout endpoint trusts `item.unitPrice` from the JSON request body and does not validate `item.quantity > 0`.",
			CategoryRank: 7,
			Severity:     model.SeverityHigh,
			Confidence:   "MEDIUM",
			Status:       "open",
			Analyzer:     "sample-generator",
			Location: model.LocationInfo{
				File:      "src/api/checkout/createOrder.ts",
				StartLine: 34,
				EndLine:   47,
				Endpoint:  "/api/checkout/orders",
				Method:    "POST",
			},
			Reachability: model.ReachabilityInfo{
				State:             "authenticated",
				AuthGuardDetected: true,
				Entrypoint:        "POST /api/checkout/orders",
				Notes:             "Missing server-side catalog lookup and workflow state check.",
			},
			Evidence: model.EvidenceInfo{
				Snippet:        "const total = items.reduce((sum, i) => sum + i.unitPrice * i.quantity, 0);",
				Redacted:       false,
				MatchedPattern: "client-supplied-price-calculation",
				Context:        "Totals calculated from request payload instead of authoritative catalog prices.",
			},
			Remediation: model.RemediationInfo{
				Summary: "Compute prices exclusively from server-side catalog records and validate positive integer bounds and workflow state transitions.",
				Steps: []string{
					"Look up authoritative prices by SKU/product ID on the server.",
					"Reject non-integer or `<= 0` quantities with HTTP 400.",
					"Enforce explicit server-side state machine transitions for checkout steps.",
				},
				CWE:   []string{"CWE-840", "CWE-20"},
				OWASP: []string{"A04:2021-Insecure Design"},
			},
			Verification: model.VerificationInfo{
				CandidateForRuntimeCheck: false,
				SafeCheckType:            "unit-test",
				Steps: []string{
					"Add unit tests asserting negative quantities and tampered client prices are rejected or ignored.",
				},
			},
			Tags: []string{"business-logic", "workflow"},
		},
		{
			RuleID:       "TAD-RACE-008",
			Title:        "Non-Atomic Promo Redemption Check-Then-Act (TOCTOU Risk)",
			Description:  "Promo code redemption checks `promo.redeemedCount < promo.maxUses` in memory before performing a separate non-transactional update, enabling concurrent double-redemption.",
			CategoryRank: 8,
			Severity:     model.SeverityMedium,
			Confidence:   "MEDIUM",
			Status:       "open",
			Analyzer:     "sample-generator",
			Location: model.LocationInfo{
				File:      "src/services/promoService.ts",
				StartLine: 51,
				EndLine:   67,
				Endpoint:  "/api/promos/redeem",
				Method:    "POST",
			},
			Reachability: model.ReachabilityInfo{
				State:             "authenticated",
				AuthGuardDetected: true,
				Entrypoint:        "POST /api/promos/redeem",
				Notes:             "No row-level lock, unique constraint, or conditional atomic update detected.",
			},
			Evidence: model.EvidenceInfo{
				Snippet:        "if (promo.redeemedCount < promo.maxUses) {\n  await db.promos.update({ where: { code }, data: { redeemedCount: promo.redeemedCount + 1 } });\n}",
				Redacted:       false,
				MatchedPattern: "check-then-act-non-atomic-counter",
				Context:        "Separate read and write without optimistic lock or atomic conditional increment.",
			},
			Remediation: model.RemediationInfo{
				Summary: "Use an atomic conditional database update or transactional row lock (`SELECT ... FOR UPDATE`) with idempotency keys.",
				Steps: []string{
					"Perform an atomic update: `UPDATE promos SET redeemed_count = redeemed_count + 1 WHERE code = $1 AND redeemed_count < max_uses` and verify affected row count == 1.",
					"Enforce a unique `(user_id, promo_id)` constraint for single-use codes and roll back cleanly on partial failure.",
				},
				CWE:   []string{"CWE-362", "CWE-367"},
				OWASP: []string{"A04:2021-Insecure Design"},
			},
			Verification: model.VerificationInfo{
				CandidateForRuntimeCheck: true,
				SafeCheckType:            "concurrency-harness",
				Steps: []string{
					"Run a local integration concurrency test dispatching 10 parallel redemptions against a single-use test coupon and assert exactly 1 succeeds.",
				},
			},
			Tags: []string{"toctou", "race-condition", "concurrency"},
		},
		{
			RuleID:       "TAD-CRYPTO-009",
			Title:        "Weak Password Hash (SHA-1) and Missing Strict-Transport-Security Header",
			Description:  "Legacy user credential helper hashes passwords with unsalted SHA-1, and the HTTP server does not emit an HSTS header.",
			CategoryRank: 9,
			Severity:     model.SeverityHigh,
			Confidence:   "HIGH",
			Status:       "open",
			Analyzer:     "sample-generator",
			Location: model.LocationInfo{
				File:      "src/auth/password.ts",
				StartLine: 11,
				EndLine:   16,
			},
			Reachability: model.ReachabilityInfo{
				State:             "internal_only",
				AuthGuardDetected: false,
				Entrypoint:        "User registration & login password verifier",
				Notes:             "Directly affects stored credential strength.",
			},
			Evidence: model.EvidenceInfo{
				Snippet:        "return crypto.createHash('sha1').update(password).digest('hex');",
				Redacted:       false,
				MatchedPattern: "weak-password-hash-sha1",
				Context:        "Fast, unsalted hash algorithm used for password storage.",
			},
			Remediation: model.RemediationInfo{
				Summary: "Migrate password hashing to Argon2id or bcrypt with per-user salts and enable HSTS over TLS 1.2+.",
				Steps: []string{
					"Replace SHA-1 password hashing with Argon2id (or bcrypt/scrypt) using a vetted library.",
					"Add transparent hash-upgrade logic upon successful user login.",
					"Emit `Strict-Transport-Security: max-age=31536000; includeSubDomains` on HTTPS responses.",
				},
				CWE:   []string{"CWE-916", "CWE-319"},
				OWASP: []string{"A02:2021-Cryptographic Failures"},
			},
			Verification: model.VerificationInfo{
				CandidateForRuntimeCheck: true,
				SafeCheckType:            "http-header-inspect",
				Steps: []string{
					"Inspect HTTPS response headers on the authorized target to verify Strict-Transport-Security is set.",
					"Verify unit tests confirm Argon2id/bcrypt hash format for newly created accounts.",
				},
			},
			Tags: []string{"crypto", "hsts", "password-hashing"},
		},
		{
			RuleID:       "TAD-DESER-010",
			Title:        "State-Changing Cookie-Authenticated Route Missing CSRF Token Validation",
			Description:  "The `POST /api/account/email` endpoint relies on session cookies for authentication without verifying an anti-CSRF token or enforcing strict `Origin`/`Fetch-Metadata` checks.",
			CategoryRank: 10,
			Severity:     model.SeverityMedium,
			Confidence:   "HIGH",
			Status:       "open",
			Analyzer:     "sample-generator",
			Location: model.LocationInfo{
				File:      "src/api/account/updateEmail.ts",
				StartLine: 15,
				EndLine:   27,
				Endpoint:  "/api/account/email",
				Method:    "POST",
			},
			Reachability: model.ReachabilityInfo{
				State:             "authenticated",
				AuthGuardDetected: true,
				Entrypoint:        "POST /api/account/email",
				Notes:             "Cookie-based auth without CSRF middleware on state-mutating route.",
			},
			Evidence: model.EvidenceInfo{
				Snippet:        "router.post('/account/email', requireSessionCookie, updateEmailHandler);",
				Redacted:       false,
				MatchedPattern: "cookie-auth-post-without-csrf-guard",
				Context:        "No CSRF middleware or Origin/Sec-Fetch-Site validation attached to router.",
			},
			Remediation: model.RemediationInfo{
				Summary: "Require synchronizer/double-submit CSRF tokens and validate `Origin` / `Sec-Fetch-Site` headers on all cookie-authenticated mutations.",
				Steps: []string{
					"Attach CSRF protection middleware globally to all state-changing routes.",
					"Validate `Sec-Fetch-Site` and `Origin` headers against the application's trusted origin.",
					"Pair with `SameSite=Lax` or `SameSite=Strict` session cookies.",
				},
				CWE:   []string{"CWE-352"},
				OWASP: []string{"A08:2021-Software and Data Integrity Failures"},
			},
			Verification: model.VerificationInfo{
				CandidateForRuntimeCheck: true,
				SafeCheckType:            "http-header-inspect",
				Steps: []string{
					"Run a staging integration test sending a state-changing request without a CSRF token and confirm HTTP 403 rejection.",
				},
			},
			Tags: []string{"csrf", "integrity"},
		},
	}

	normalized := engine.DeduplicateAndNormalize(raw, nil)
	return engine.BuildReport(model.Report{
		SchemaVersion: model.SchemaVersion,
		Tool: model.ToolInfo{
			Name:    model.ToolName,
			Version: model.ToolVersion,
			Mode:    "sample",
		},
		ScanID:      "sample-phase1-001",
		GeneratedAt: time.Now().UTC().Format(time.RFC3339),
		Target: model.TargetInfo{
			Name:      "demo-vulnerable-app (synthetic fixture)",
			RootPath:  "./examples/demo-app",
			BaseURL:   "http://127.0.0.1:3000",
			GitBranch: "main",
		},
		Scope: model.ScopeInfo{
			DefensiveOnly:     true,
			AuthorizedTargets: []string{"./examples/demo-app", "http://127.0.0.1:3000"},
			ExcludedPaths:     []string{"node_modules", ".git", "dist"},
			AnalyzersEnabled:  []string{"sample-generator"},
		},
		Findings: normalized,
	})
}
