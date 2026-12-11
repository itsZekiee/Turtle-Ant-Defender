package static

import (
	"context"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/itsZekiee/Turtle-Ant-Defender/cli/internal/engine"
	"github.com/itsZekiee/Turtle-Ant-Defender/cli/internal/model"
)

// Analyzer performs defensive static source-code analysis covering Categories 1, 3, 5, 9, and 10.
type Analyzer struct{}

func New() *Analyzer {
	return &Analyzer{}
}

func (a *Analyzer) Name() string {
	return "static-ast"
}

var supportedSourceExts = map[string]bool{
	".js":   true,
	".jsx":  true,
	".ts":   true,
	".tsx":  true,
	".mjs":  true,
	".cjs":  true,
	".py":   true,
	".go":   true,
	".java": true,
	".php":  true,
	".rb":   true,
	".cs":   true,
}

type staticRule struct {
	RuleID         string
	Title          string
	Description    string
	CategoryRank   int
	Severity       model.Severity
	Confidence     string
	Pattern        *regexp.Regexp
	NegativeFilter *regexp.Regexp // Optional line/window exclusion to reduce false positives
	WindowLines    int            // Optional +/- lines to inspect with NegativeFilter
	Reachability   string
	Remediation    model.RemediationInfo
	Verification   model.VerificationInfo
	Tags           []string
	MatchedKey     string
}

var (
	authGuardHintRe = regexp.MustCompile(`(?i)\b(requireAuth|authenticate|isAuthenticated|verifyToken|jwtMiddleware|authMiddleware|login_required|permission_required|PreAuthorize|Authorize|requireRole|checkOwnership)\b`)
	ownershipHintRe = regexp.MustCompile(`(?i)\b(ownerId|owner_id|userId|user_id|tenantId|tenant_id|req\.user|current_user|auth\.uid|checkOwnership|canAccess)\b`)
	sanitizerHintRe = regexp.MustCompile(`(?i)\b(DOMPurify|sanitizeHtml|escapeHtml|xssFilters)\b`)
	csrfHintRe      = regexp.MustCompile(`(?i)\b(csurf|csrfProtection|verifyCsrf|validateCsrf|checkOrigin|Sec-Fetch-Site)\b`)
	rateLimitHintRe = regexp.MustCompile(`(?i)\b(rateLimit|rateLimiter|throttle|limiter|slowDown|@limiter\.limit)\b`)
)

var rules = []staticRule{
	// Category 1: Broken Access Control & Authorization Bypasses
	{
		RuleID:       "TAD-BAC-101",
		Title:        "Potential IDOR / Missing Object-Level Ownership Filter",
		Description:  "Database lookup directly references a user-supplied route or query ID without an evident ownership or tenant filter in surrounding handler logic.",
		CategoryRank: 1,
		Severity:     model.SeverityHigh,
		Confidence:   "MEDIUM",
		Pattern:      regexp.MustCompile(`(?i)(findUnique|findById|findOne|findByPk|get_object_or_404|objects\.get)\s*\([^)]*(req\.params\.|req\.query\.|request\.args|params\[)`),
		NegativeFilter: ownershipHintRe,
		WindowLines:  6,
		Reachability: "authenticated",
		MatchedKey:   "direct-object-lookup-without-owner-check",
		Remediation: model.RemediationInfo{
			Summary: "Scope object queries by the authenticated principal's user or tenant ID and verify ownership before returning or mutating data.",
			Steps: []string{
				"Include `ownerId: req.user.id` (or equivalent tenant scope) in the database query predicate.",
				"Verify resource ownership centrally via an authorization policy helper before sending the response.",
				"Add an integration test asserting cross-user access returns HTTP 403 or 404.",
			},
			CWE:   []string{"CWE-639"},
			OWASP: []string{"A01:2021-Broken Access Control"},
		},
		Verification: model.VerificationInfo{
			CandidateForRuntimeCheck: true,
			SafeCheckType:            "authz-matrix-test",
			Steps: []string{
				"Using two seeded staging accounts (User A and User B), verify User B cannot read or modify User A's resource ID.",
			},
		},
		Tags: []string{"idor", "bola", "access-control"},
	},
	{
		RuleID:       "TAD-BAC-102",
		Title:        "Trusting Client-Supplied Role, Admin Flag, or Price Field",
		Description:  "Request payload fields such as `role`, `isAdmin`, `permissions`, or `unitPrice` are read directly from client input, risking privilege escalation or price tampering.",
		CategoryRank: 1,
		Severity:     model.SeverityHigh,
		Confidence:   "MEDIUM",
		Pattern:      regexp.MustCompile(`(?i)\b(req\.body|request\.json|request\.form|payload|input)\.(isAdmin|is_admin|role|roles|permissions|unitPrice|unit_price|price|discountPercent)\b`),
		Reachability: "authenticated",
		MatchedKey:   "client-controlled-privilege-or-price-field",
		Remediation: model.RemediationInfo{
			Summary: "Never derive authorization roles or authoritative pricing from client-controlled request fields.",
			Steps: []string{
				"Load roles and permissions exclusively from verified server-side session or identity claims.",
				"Look up authoritative prices and discounts from server-side catalog records.",
				"Use explicit allowlist schemas (e.g. Zod/Pydantic) to prevent mass-assignment of privileged properties.",
			},
			CWE:   []string{"CWE-602", "CWE-915"},
			OWASP: []string{"A01:2021-Broken Access Control"},
		},
		Verification: model.VerificationInfo{
			CandidateForRuntimeCheck: false,
			SafeCheckType:            "unit-test",
			Steps: []string{
				"Add unit tests confirming extra `role`, `isAdmin`, or `price` keys in request JSON are rejected or ignored.",
			},
		},
		Tags: []string{"mass-assignment", "privilege-escalation", "access-control"},
	},
	{
		RuleID:         "TAD-BAC-103",
		Title:          "Privileged Admin Route Declared Without Evident Auth/Role Middleware",
		Description:    "An `/admin` or `/internal` HTTP route registration does not reference an authentication or role-guard middleware inline.",
		CategoryRank:   1,
		Severity:       model.SeverityCritical,
		Confidence:     "MEDIUM",
		Pattern:        regexp.MustCompile(`(?i)(app|router)\.(get|post|put|patch|delete)\s*\(\s*['"][^'"]*/(admin|internal|staff|superuser)[^'"]*['"]\s*,\s*(async\s*)?(\(|[a-zA-Z0-9_]+\s*\))`),
		NegativeFilter: authGuardHintRe,
		WindowLines:    3,
		Reachability:   "public",
		MatchedKey:     "admin-route-without-auth-guard",
		Remediation: model.RemediationInfo{
			Summary: "Attach authentication and explicit role-based access control middleware to all administrative endpoints.",
			Steps: []string{
				"Require authenticated session verification and `requireRole('admin')` middleware on the router or handler.",
				"Default-deny access when role claims are missing or unrecognized.",
			},
			CWE:   []string{"CWE-862", "CWE-306"},
			OWASP: []string{"A01:2021-Broken Access Control"},
		},
		Verification: model.VerificationInfo{
			CandidateForRuntimeCheck: true,
			SafeCheckType:            "authz-matrix-test",
			Steps: []string{
				"Send an unauthenticated and standard-user request to the staging admin route and verify HTTP 401/403.",
			},
		},
		Tags: []string{"missing-authz", "admin", "access-control"},
	},

	// Category 3: Injection Flaws (XSS, SQL/NoSQL & Command Injection)
	{
		RuleID:         "TAD-INJ-301",
		Title:          "Potential DOM XSS via Unsanitized HTML Sink",
		Description:    "Direct assignment to `innerHTML`, `outerHTML`, `document.write`, or `dangerouslySetInnerHTML` without an evident HTML sanitizer can allow script injection.",
		CategoryRank:   3,
		Severity:       model.SeverityHigh,
		Confidence:     "HIGH",
		Pattern:        regexp.MustCompile(`(\.innerHTML\s*=|\.outerHTML\s*=|document\.write\s*\(|dangerouslySetInnerHTML\s*=\s*\{\{)`),
		NegativeFilter: sanitizerHintRe,
		WindowLines:    2,
		Reachability:   "public",
		MatchedKey:     "unsanitized-dom-html-sink",
		Remediation: model.RemediationInfo{
			Summary: "Render untrusted strings as plain text (`textContent` / JSX interpolation) or sanitize with a vetted library such as DOMPurify.",
			Steps: []string{
				"Replace `element.innerHTML = value` with `element.textContent = value` where markup is not needed.",
				"If rich HTML is required, sanitize with `DOMPurify.sanitize(value)` and enforce a strict Content-Security-Policy.",
			},
			CWE:   []string{"CWE-79"},
			OWASP: []string{"A03:2021-Injection"},
		},
		Verification: model.VerificationInfo{
			CandidateForRuntimeCheck: false,
			SafeCheckType:            "unit-test",
			Steps: []string{
				"Add component tests verifying HTML metacharacters (`<script>`, `<img>`) are escaped or stripped before DOM insertion.",
			},
		},
		Tags: []string{"xss", "dom-sink", "injection"},
	},
	{
		RuleID:       "TAD-INJ-302",
		Title:        "Potential SQL/NoSQL Injection via Dynamic Query String Interpolation",
		Description:  "A database query appears to interpolate or concatenate dynamic input directly into SQL or `$where` expressions instead of using parameterized bindings.",
		CategoryRank: 3,
		Severity:     model.SeverityCritical,
		Confidence:   "HIGH",
		Pattern:      regexp.MustCompile("(?i)((query|execute|exec|raw)\\s*\\(\\s*(`[^`]*\\$\\{|f[\"'][^\"']*\\{|[\"']\\s*(SELECT|INSERT|UPDATE|DELETE)\\b[^\"']*[\"']\\s*\\+)|\\$where\\s*:\\s*(req\\.|[`'\"]))"),
		Reachability: "public",
		MatchedKey:   "interpolated-database-query",
		Remediation: model.RemediationInfo{
			Summary: "Use parameterized prepared statements or typed ORM query builders for all database queries.",
			Steps: []string{
				"Replace string concatenation/template literals with bound parameters (`$1`, `?`, or named parameters).",
				"Avoid MongoDB `$where` JavaScript evaluation; use structured query operators with strict schema validation.",
			},
			CWE:   []string{"CWE-89", "CWE-943"},
			OWASP: []string{"A03:2021-Injection"},
		},
		Verification: model.VerificationInfo{
			CandidateForRuntimeCheck: false,
			SafeCheckType:            "unit-test",
			Steps: []string{
				"Add repository unit tests verifying special SQL/NoSQL characters are safely bound as parameters.",
			},
		},
		Tags: []string{"sqli", "nosqli", "injection"},
	},
	{
		RuleID:       "TAD-INJ-303",
		Title:        "Potential OS Command Injection via Shell Execution",
		Description:  "Dynamic input is passed into a shell execution API (`exec`, `execSync`, `os.system`, `subprocess(..., shell=True)`, or `eval`).",
		CategoryRank: 3,
		Severity:     model.SeverityCritical,
		Confidence:   "HIGH",
		Pattern:      regexp.MustCompile(`(?i)(child_process\.)?(exec|execSync)\s*\([^)]*(\$\{|\+|req\.|input|arg)|os\.system\s*\(|subprocess\.(run|Popen|call)\s*\([^)]*shell\s*=\s*True|\beval\s*\([^)]*(req\.|input|user|data)`),
		Reachability: "authenticated",
		MatchedKey:   "shell-command-execution",
		Remediation: model.RemediationInfo{
			Summary: "Avoid invoking OS shells with dynamic arguments; use argument arrays (`execFile`/`spawn` with `shell: false`) and strict allowlists.",
			Steps: []string{
				"Replace `exec`/`os.system`/`shell=True` with `execFile` or `subprocess.run([binary, arg1], shell=False)`.",
				"Validate dynamic arguments against an explicit regex or enum allowlist.",
			},
			CWE:   []string{"CWE-78", "CWE-94"},
			OWASP: []string{"A03:2021-Injection"},
		},
		Verification: model.VerificationInfo{
			CandidateForRuntimeCheck: false,
			SafeCheckType:            "unit-test",
			Steps: []string{
				"Add unit tests confirming shell metacharacters (`;`, `|`, `$(...)`) are rejected by input validation.",
			},
		},
		Tags: []string{"cmdi", "rce", "injection"},
	},

	// Category 5: Authentication, Session & Token Weaknesses
	{
		RuleID:       "TAD-AUTH-501",
		Title:        "Insecure Session Cookie Flags (HttpOnly / Secure Disabled)",
		Description:  "Cookie configuration explicitly disables `httpOnly` or `secure`, exposing session tokens to client-side script access or cleartext interception.",
		CategoryRank: 5,
		Severity:     model.SeverityHigh,
		Confidence:   "HIGH",
		Pattern:      regexp.MustCompile(`(?i)(httpOnly\s*:\s*false|secure\s*:\s*false|SESSION_COOKIE_HTTPONLY\s*=\s*False|SESSION_COOKIE_SECURE\s*=\s*False|sameSite\s*:\s*['"]none['"])`),
		Reachability: "public",
		MatchedKey:   "insecure-cookie-flags",
		Remediation: model.RemediationInfo{
			Summary: "Set `HttpOnly: true`, `Secure: true`, and `SameSite: 'lax'` (or `'strict'`) on all authentication and session cookies.",
			Steps: []string{
				"Update cookie options to `{ httpOnly: true, secure: true, sameSite: 'lax' }`.",
				"If cross-site cookies require `SameSite: 'none'`, pair strictly with `Secure: true` and short TTLs.",
			},
			CWE:   []string{"CWE-614", "CWE-1004"},
			OWASP: []string{"A07:2021-Identification and Authentication Failures"},
		},
		Verification: model.VerificationInfo{
			CandidateForRuntimeCheck: true,
			SafeCheckType:            "cookie-flag-inspect",
			Steps: []string{
				"Inspect `Set-Cookie` headers returned by the authorized staging login endpoint to verify `HttpOnly`, `Secure`, and `SameSite`.",
			},
		},
		Tags: []string{"cookies", "session", "auth"},
	},
	{
		RuleID:       "TAD-AUTH-502",
		Title:        "Unsafe JWT Verification or Algorithm Confusion Risk",
		Description:  "JWT handling decodes tokens without cryptographic verification, permits the `none` algorithm, or disables signature/expiration validation.",
		CategoryRank: 5,
		Severity:     model.SeverityCritical,
		Confidence:   "HIGH",
		Pattern:      regexp.MustCompile(`(?i)(jwt\.decode\s*\(|algorithms\s*:\s*\[[^\]]*['"]none['"]|verify_signature['"]?\s*:\s*False|ignoreExpiration\s*:\s*true)`),
		Reachability: "public",
		MatchedKey:   "unsafe-jwt-verification",
		Remediation: model.RemediationInfo{
			Summary: "Always verify JWT signatures using an explicit algorithm allowlist and enforce token expiration (`exp`) and issuer (`iss`) claims.",
			Steps: []string{
				"Replace `jwt.decode(...)` with `jwt.verify(token, secretOrPublicKey, { algorithms: ['RS256'] })` (or `HS256` with strong secret).",
				"Never allow `none` in `algorithms`, and never set `ignoreExpiration: true` in production.",
			},
			CWE:   []string{"CWE-347", "CWE-287"},
			OWASP: []string{"A07:2021-Identification and Authentication Failures"},
		},
		Verification: model.VerificationInfo{
			CandidateForRuntimeCheck: false,
			SafeCheckType:            "unit-test",
			Steps: []string{
				"Add unit tests verifying unsigned (`alg: none`), tampered, and expired JWTs are rejected with HTTP 401.",
			},
		},
		Tags: []string{"jwt", "token", "auth"},
	},
	{
		RuleID:         "TAD-AUTH-503",
		Title:          "Authentication Endpoint Missing Evident Rate-Limit Protection",
		Description:    "A login or password-reset route handler does not appear to attach rate-limiting or lockout middleware.",
		CategoryRank:   5,
		Severity:       model.SeverityMedium,
		Confidence:     "LOW",
		Pattern:        regexp.MustCompile(`(?i)(app|router)\.post\s*\(\s*['"][^'"]*/(login|signin|forgot-password|reset-password)[^'"]*['"]`),
		NegativeFilter: rateLimitHintRe,
		WindowLines:    5,
		Reachability:   "public",
		MatchedKey:     "auth-endpoint-missing-rate-limit",
		Remediation: model.RemediationInfo{
			Summary: "Protect authentication and password-recovery endpoints with IP + account rate limits and exponential backoff.",
			Steps: []string{
				"Attach rate-limiting middleware (e.g. `express-rate-limit` or API gateway throttling) to `/login` and password reset routes.",
				"Log repeated failed attempts for security monitoring.",
			},
			CWE:   []string{"CWE-307"},
			OWASP: []string{"A07:2021-Identification and Authentication Failures"},
		},
		Verification: model.VerificationInfo{
			CandidateForRuntimeCheck: true,
			SafeCheckType:            "http-header-inspect",
			Steps: []string{
				"Verify `RateLimit-*` / `Retry-After` headers and HTTP 429 behavior on the staging login endpoint using a low-volume test.",
			},
		},
		Tags: []string{"rate-limit", "brute-force", "auth"},
	},

	// Category 9: Cryptographic & Transport Weaknesses
	{
		RuleID:       "TAD-CRYPTO-901",
		Title:        "Weak Cryptographic Hash Algorithm (MD5 / SHA-1)",
		Description:  "MD5 or SHA-1 is deprecated for password hashing and collision-resistant integrity checks.",
		CategoryRank: 9,
		Severity:     model.SeverityHigh,
		Confidence:   "HIGH",
		Pattern:      regexp.MustCompile(`(?i)(crypto\.createHash\s*\(\s*['"](md5|sha1)['"]\s*\)|hashlib\.(md5|sha1)\s*\(|\b(md5|sha1)\.New\s*\(|MessageDigest\.getInstance\s*\(\s*['"](MD5|SHA-?1)['"]\s*\))`),
		Reachability: "internal_only",
		MatchedKey:   "weak-hash-md5-sha1",
		Remediation: model.RemediationInfo{
			Summary: "Use Argon2id/bcrypt/scrypt for password hashing and SHA-256 or SHA-3 for non-password cryptographic digests.",
			Steps: []string{
				"Replace MD5/SHA-1 password hashes with Argon2id or bcrypt with per-user salts.",
				"Replace MD5/SHA-1 integrity digests with SHA-256 or HMAC-SHA256.",
			},
			CWE:   []string{"CWE-328", "CWE-916"},
			OWASP: []string{"A02:2021-Cryptographic Failures"},
		},
		Verification: model.VerificationInfo{
			CandidateForRuntimeCheck: false,
			SafeCheckType:            "unit-test",
			Steps: []string{
				"Add unit tests confirming password hashes use Argon2id/bcrypt prefixes and non-password digests use SHA-256+.",
			},
		},
		Tags: []string{"crypto", "weak-hash"},
	},
	{
		RuleID:       "TAD-CRYPTO-902",
		Title:        "TLS Certificate Validation Disabled",
		Description:  "TLS certificate verification is explicitly bypassed (`rejectUnauthorized: false`, `InsecureSkipVerify: true`, `verify=False`, or `NODE_TLS_REJECT_UNAUTHORIZED=0`), enabling MITM attacks.",
		CategoryRank: 9,
		Severity:     model.SeverityCritical,
		Confidence:   "HIGH",
		Pattern:      regexp.MustCompile(`(?i)(rejectUnauthorized\s*:\s*false|InsecureSkipVerify\s*:\s*true|NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*['"]?0|requests\.(get|post|put|delete|request)\s*\([^)]*verify\s*=\s*False)`),
		Reachability: "internal_only",
		MatchedKey:   "tls-cert-validation-disabled",
		Remediation: model.RemediationInfo{
			Summary: "Keep TLS certificate validation enabled and trust custom internal CAs via a CA bundle rather than disabling verification.",
			Steps: []string{
				"Remove `rejectUnauthorized: false` / `InsecureSkipVerify: true` / `verify=False`.",
				"If connecting to an internal PKI service, supply the trusted root CA certificate explicitly.",
			},
			CWE:   []string{"CWE-295"},
			OWASP: []string{"A02:2021-Cryptographic Failures"},
		},
		Verification: model.VerificationInfo{
			CandidateForRuntimeCheck: false,
			SafeCheckType:            "code-review",
			Steps: []string{
				"Verify HTTP clients reject self-signed or mismatched certificates in integration tests.",
			},
		},
		Tags: []string{"tls", "mitm", "crypto"},
	},
	{
		RuleID:       "TAD-CRYPTO-903",
		Title:        "Non-Cryptographic Randomness Used in Security Context",
		Description:  "Predictable PRNG (`Math.random()` or Python `random.*`) is used near token, secret, nonce, session, or password generation.",
		CategoryRank: 9,
		Severity:     model.SeverityMedium,
		Confidence:   "MEDIUM",
		Pattern:      regexp.MustCompile(`(?i)(token|secret|nonce|session|password|reset|otp|csrf|key)[^\n]{0,40}(Math\.random\s*\(|random\.(choice|randint|random)\s*\()`),
		Reachability: "internal_only",
		MatchedKey:   "weak-prng-security-context",
		Remediation: model.RemediationInfo{
			Summary: "Use a cryptographically secure PRNG (`crypto.randomBytes`, `crypto.randomUUID`, Python `secrets`, or Go `crypto/rand`).",
			Steps: []string{
				"Replace `Math.random()` with `crypto.randomBytes(32).toString('hex')` in Node.js.",
				"Replace Python `random` with `secrets.token_urlsafe(32)`.",
			},
			CWE:   []string{"CWE-338"},
			OWASP: []string{"A02:2021-Cryptographic Failures"},
		},
		Verification: model.VerificationInfo{
			CandidateForRuntimeCheck: false,
			SafeCheckType:            "code-review",
			Steps: []string{
				"Verify generated tokens provide at least 128–256 bits of CSPRNG entropy.",
			},
		},
		Tags: []string{"rng", "crypto"},
	},

	// Category 10: Insecure Deserialization, Data Integrity & CSRF
	{
		RuleID:       "TAD-DESER-1001",
		Title:        "Unsafe Deserialization of Potentially Untrusted Data",
		Description:  "Use of `pickle.loads`, unsafe `yaml.load` (without SafeLoader), `node-serialize`, `ObjectInputStream.readObject`, or PHP `unserialize` can execute arbitrary code when fed untrusted input.",
		CategoryRank: 10,
		Severity:     model.SeverityCritical,
		Confidence:   "HIGH",
		Pattern:      regexp.MustCompile(`(?i)(pickle\.(loads|load)\s*\(|yaml\.load\s*\([^)]*\)|node-serialize|\.readObject\s*\(\s*\)|\bunserialize\s*\()`),
		NegativeFilter: regexp.MustCompile(`(?i)(SafeLoader|CSafeLoader|yaml\.safe_load)`),
		WindowLines:  1,
		Reachability: "authenticated",
		MatchedKey:   "unsafe-deserialization-call",
		Remediation: model.RemediationInfo{
			Summary: "Replace native object deserialization with safe data-only formats (JSON) or safe YAML loaders with strict schema validation.",
			Steps: []string{
				"Use `json.loads` / `JSON.parse` with explicit schema validation instead of `pickle` or `node-serialize`.",
				"Replace `yaml.load(...)` with `yaml.safe_load(...)`.",
				"Sign and verify serialized artifacts (HMAC/JWS) if transport integrity is required.",
			},
			CWE:   []string{"CWE-502"},
			OWASP: []string{"A08:2021-Software and Data Integrity Failures"},
		},
		Verification: model.VerificationInfo{
			CandidateForRuntimeCheck: false,
			SafeCheckType:            "unit-test",
			Steps: []string{
				"Verify unit tests reject non-JSON or malformed payloads without invoking object constructors.",
			},
		},
		Tags: []string{"deserialization", "integrity"},
	},
	{
		RuleID:         "TAD-DESER-1002",
		Title:          "CSRF Protection Explicitly Disabled or Bypassed",
		Description:    "CSRF protection is disabled (`@csrf_exempt`, `csrf: false`, `csrf().disable()`) or omitted on cookie-authenticated mutations.",
		CategoryRank:   10,
		Severity:       model.SeverityHigh,
		Confidence:     "HIGH",
		Pattern:        regexp.MustCompile(`(?i)(@csrf_exempt|csrf\s*:\s*false|csrf\(\)\.disable\(\)|WTF_CSRF_ENABLED\s*=\s*False)`),
		NegativeFilter: csrfHintRe,
		WindowLines:    2,
		Reachability:   "authenticated",
		MatchedKey:     "csrf-protection-disabled",
		Remediation: model.RemediationInfo{
			Summary: "Enable CSRF protection on all cookie-authenticated state-changing endpoints and validate `Origin`/`Sec-Fetch-Site` headers.",
			Steps: []string{
				"Remove `@csrf_exempt` / `csrf: false` / `csrf().disable()` on browser-facing cookie-auth routes.",
				"For pure token-authenticated APIs (Authorization: Bearer), ensure session cookies are not accepted on those routes.",
			},
			CWE:   []string{"CWE-352"},
			OWASP: []string{"A08:2021-Software and Data Integrity Failures"},
		},
		Verification: model.VerificationInfo{
			CandidateForRuntimeCheck: true,
			SafeCheckType:            "http-header-inspect",
			Steps: []string{
				"Run a staging test sending a cookie-authenticated POST without a CSRF token and confirm HTTP 403 rejection.",
			},
		},
		Tags: []string{"csrf", "integrity"},
	},
}

func (a *Analyzer) Run(ctx context.Context, sc engine.ScanContext) ([]model.Finding, error) {
	var findings []model.Finding

	for _, filePath := range sc.Files {
		select {
		case <-ctx.Done():
			return findings, ctx.Err()
		default:
		}

		ext := strings.ToLower(filepath.Ext(filePath))
		if !supportedSourceExts[ext] {
			continue
		}

		relPath := relativeSlash(sc.RootPath, filePath)
		if isIgnoredSampleOrTestPath(relPath) {
			continue
		}

		rawBytes, err := os.ReadFile(filePath)
		if err != nil {
			continue
		}
		content := string(rawBytes)
		lines := strings.Split(content, "\n")
		fileHasAuthGuard := authGuardHintRe.MatchString(content)

		for idx, line := range lines {
			trimmed := strings.TrimSpace(line)
			if trimmed == "" || isCommentLine(trimmed) {
				continue
			}

			for _, rule := range rules {
				if !rule.Pattern.MatchString(line) {
					continue
				}
				if rule.NegativeFilter != nil && windowMatches(lines, idx, rule.WindowLines, rule.NegativeFilter) {
					continue
				}

				lineNum := idx + 1
				reachState := rule.Reachability
				authDetected := fileHasAuthGuard
				if rule.RuleID == "TAD-BAC-103" {
					authDetected = false
				}

				findings = append(findings, model.Finding{
					RuleID:       rule.RuleID,
					Title:        rule.Title,
					Description:  rule.Description,
					CategoryRank: rule.CategoryRank,
					CategoryName: model.CategoryName(rule.CategoryRank),
					Severity:     rule.Severity,
					Confidence:   rule.Confidence,
					Status:       "open",
					Analyzer:     a.Name(),
					Location: model.LocationInfo{
						File:      relPath,
						StartLine: lineNum,
						EndLine:   lineNum,
					},
					Reachability: model.ReachabilityInfo{
						State:             reachState,
						AuthGuardDetected: authDetected,
						Entrypoint:        relPath,
						Notes:             reachabilityNote(authDetected, rule.CategoryRank),
					},
					Evidence: model.EvidenceInfo{
						Snippet:        strings.TrimSpace(line),
						Redacted:       false,
						MatchedPattern: rule.MatchedKey,
					},
					Remediation:  rule.Remediation,
					Verification: rule.Verification,
					Tags:         rule.Tags,
				})
			}
		}
	}

	return findings, nil
}

func windowMatches(lines []string, idx, radius int, re *regexp.Regexp) bool {
	start := idx - radius
	if start < 0 {
		start = 0
	}
	end := idx + radius
	if end >= len(lines) {
		end = len(lines) - 1
	}
	for i := start; i <= end; i++ {
		if re.MatchString(lines[i]) {
			return true
		}
	}
	return false
}

func isCommentLine(trimmed string) bool {
	return strings.HasPrefix(trimmed, "//") ||
		strings.HasPrefix(trimmed, "#") ||
		strings.HasPrefix(trimmed, "/*") ||
		strings.HasPrefix(trimmed, "*")
}

func isIgnoredSampleOrTestPath(relPath string) bool {
	lower := strings.ToLower(relPath)
	return strings.HasPrefix(lower, "docs/samples/") ||
		strings.Contains(lower, "/internal/sample/") ||
		strings.HasSuffix(lower, "_test.go")
}

func relativeSlash(root, full string) string {
	rel, err := filepath.Rel(root, full)
	if err != nil {
		return filepath.ToSlash(full)
	}
	return filepath.ToSlash(rel)
}

func reachabilityNote(authDetected bool, categoryRank int) string {
	if authDetected {
		return "Authentication middleware/guard pattern detected in this file; verify object-level and role-level authorization."
	}
	if categoryRank == 1 || categoryRank == 3 || categoryRank == 5 {
		return "No authentication guard pattern detected in this file; review entrypoint exposure."
	}
	return "Static pattern match; review call-graph reachability from external inputs."
}
