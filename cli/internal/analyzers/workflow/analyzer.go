package workflow

import (
	"context"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/itsZekiee/Turtle-Ant-Defender/cli/internal/engine"
	"github.com/itsZekiee/Turtle-Ant-Defender/cli/internal/model"
)

// Analyzer performs defensive code and workflow analysis covering Categories 6, 7, and 8:
// - Category 6: SSRF, Unsafe File Uploads & Audit Logging Gaps
// - Category 7: Business Logic & Workflow Bypasses
// - Category 8: Race Conditions (TOCTOU) & Fail-Open Exceptional Condition Handling
type Analyzer struct{}

func New() *Analyzer {
	return &Analyzer{}
}

func (a *Analyzer) Name() string {
	return "workflow-audit"
}

var supportedExts = map[string]bool{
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
}

type workflowRule struct {
	RuleID         string
	Title          string
	Description    string
	CategoryRank   int
	Severity       model.Severity
	Confidence     string
	Pattern        *regexp.Regexp
	RequiredNear   *regexp.Regexp // Optional pattern that MUST also appear within WindowLines to trigger
	NegativeFilter *regexp.Regexp // Optional defensive guard pattern that suppresses match if present nearby
	WindowLines    int
	Reachability   string
	MatchedKey     string
	Remediation    model.RemediationInfo
	Verification   model.VerificationInfo
	Tags           []string
}

var (
	authGuardHintRe    = regexp.MustCompile(`(?i)\b(requireAuth|authenticate|isAuthenticated|verifyToken|jwtMiddleware|authMiddleware|login_required|PreAuthorize|requireRole)\b`)
	ssrfGuardHintRe    = regexp.MustCompile(`(?i)\b(ValidateOutboundURL|isPrivateIP|isBlockedIP|allowedHosts|allowlist|ssrfFilter|safeFetch|ipaddr\.is_private)\b`)
	uploadGuardHintRe  = regexp.MustCompile(`(?i)\b(fileFilter|allowedExtensions|allowedMimeTypes|path\.basename|sanitizeFilename|filepath\.Base)\b`)
	auditLogHintRe     = regexp.MustCompile(`(?i)\b(auditLog|securityLog|logAuthFailure|logAccessDenied|logger\.(warn|error|info)|slog\.(Warn|Error)|logging\.(warning|error))\b`)
	positiveBoundRe    = regexp.MustCompile(`(?i)(quantity\s*<=?\s*0|qty\s*<=?\s*0|amount\s*<=?\s*0|Math\.max\s*\(|catalogPrice|db\.products|lookupPrice)`)
	atomicTxHintRe     = regexp.MustCompile(`(?i)(\$transaction|BEGIN\s+TRANSACTION|FOR\s+UPDATE|SELECT\s+[^\n]*FOR\s+UPDATE|sync\.Mutex|mutex\.Lock|atomic\.|CompareAndSwap|optimisticLock|WHERE[^\n]*(redeemed_count|balance|stock|quota)\s*[<>]=?)`)
	nonAtomicWriteRe   = regexp.MustCompile(`(?i)\b(update|save|decrement|increment|deduct|debit|redeem|setBalance|insert)\b`)
	failOpenAuthHintRe = regexp.MustCompile(`(?i)\b(auth|token|verify|permission|role|allow|access|guard|check|validate|isAuthorized)\b`)
)

var rules = []workflowRule{
	// Category 6: SSRF, Unsafe File Uploads & Audit Logging Gaps
	{
		RuleID:         "TAD-SSRF-601",
		Title:          "Unvalidated Server-Side Outbound Request (SSRF Risk)",
		Description:    "Server-side HTTP client fetches a dynamic or user-controlled URL without an evident outbound allowlist or private/metadata IP block check.",
		CategoryRank:   6,
		Severity:       model.SeverityHigh,
		Confidence:     "MEDIUM",
		Pattern:        regexp.MustCompile(`(?i)\b(fetch|axios\.(get|post|put|request)|got|http\.(Get|Post|NewRequest)|requests\.(get|post|request)|urllib\.request\.urlopen)\s*\([^)]*(req\.(body|query|params)|request\.(args|json|form)|callbackUrl|webhookUrl|targetUrl|redirectUrl|imageUrl|fetchUrl)`),
		NegativeFilter: ssrfGuardHintRe,
		WindowLines:    8,
		Reachability:   "authenticated",
		MatchedKey:     "unvalidated-server-side-fetch",
		Remediation: model.RemediationInfo{
			Summary: "Validate outbound URLs against an HTTPS allowlist, resolve DNS before connecting, block private/loopback/metadata IP ranges, and disable automatic redirects.",
			Steps: []string{
				"Allow only `https://` schemes and explicitly allowlisted destination hostnames.",
				"Resolve DNS and block loopback (`127.0.0.0/8`, `::1`), RFC1918 (`10/8`, `172.16/12`, `192.168/16`), and link-local/metadata (`169.254.169.254`) IPs.",
				"Disable redirects or re-validate every redirect target against the same egress policy.",
			},
			CWE:   []string{"CWE-918"},
			OWASP: []string{"A10:2021-Server-Side Request Forgery"},
		},
		Verification: model.VerificationInfo{
			CandidateForRuntimeCheck: true,
			SafeCheckType:            "ssrf-allowlist-check",
			Steps: []string{
				"Run unit/staging tests confirming loopback (`127.0.0.1`), RFC1918 (`10.0.0.1`), and metadata (`169.254.169.254`) destinations are rejected before dialing.",
			},
		},
		Tags: []string{"ssrf", "egress-filtering"},
	},
	{
		RuleID:         "TAD-UPLOAD-602",
		Title:          "Unsafe File Upload Handling Without Extension/Path Guard",
		Description:    "File upload handler uses client-provided filenames (`originalname`/`filename`) directly in filesystem paths or initializes upload middleware without `fileFilter`/size limits.",
		CategoryRank:   6,
		Severity:       model.SeverityHigh,
		Confidence:     "MEDIUM",
		Pattern:        regexp.MustCompile(`(?i)(multer\s*\(\s*\{\s*dest\s*:|path\.join\s*\([^)]*(originalname|file\.name|filename)|fs\.(writeFile|writeFileSync|createWriteStream)\s*\([^)]*(originalname|req\.file)|\.save\s*\([^)]*file\.filename)`),
		NegativeFilter: uploadGuardHintRe,
		WindowLines:    6,
		Reachability:   "authenticated",
		MatchedKey:     "unsafe-file-upload-path-or-filter",
		Remediation: model.RemediationInfo{
			Summary: "Generate random server-side filenames, enforce strict MIME/magic-byte and extension allowlists, cap file sizes, and store uploads outside webroot.",
			Steps: []string{
				"Never pass user-supplied filenames (`req.file.originalname`) directly into filesystem paths; generate UUID filenames instead.",
				"Enforce an explicit extension + magic-byte allowlist and maximum file size limit.",
				"Store uploaded files in object storage (e.g., private GCS/S3 bucket) served with `Content-Disposition: attachment`.",
			},
			CWE:   []string{"CWE-434", "CWE-22"},
			OWASP: []string{"A04:2021-Insecure Design"},
		},
		Verification: model.VerificationInfo{
			CandidateForRuntimeCheck: false,
			SafeCheckType:            "unit-test",
			Steps: []string{
				"Add unit tests confirming traversal filenames (`../evil.sh`) and disallowed MIME types are rejected with HTTP 400.",
			},
		},
		Tags: []string{"file-upload", "path-traversal"},
	},
	{
		RuleID:         "TAD-AUDIT-603",
		Title:          "Authorization or Authentication Failure Missing Audit Log",
		Description:    "An HTTP 401/403 security rejection path returns without recording a structured audit log event, reducing visibility into unauthorized access attempts.",
		CategoryRank:   6,
		Severity:       model.SeverityLow,
		Confidence:     "LOW",
		Pattern:        regexp.MustCompile(`(?i)(res\.status\s*\(\s*(401|403)\s*\)|http\.Error\s*\([^,]+,[^,]+,\s*http\.Status(Unauthorized|Forbidden)|abort\s*\(\s*(401|403)\s*\))`),
		NegativeFilter: auditLogHintRe,
		WindowLines:    4,
		Reachability:   "public",
		MatchedKey:     "auth-failure-without-audit-log",
		Remediation: model.RemediationInfo{
			Summary: "Emit structured security audit logs (actor ID/IP, route, timestamp, reason) whenever authentication or authorization checks fail.",
			Steps: []string{
				"Log 401/403 denials using a structured security logger without logging raw passwords, tokens, or PII.",
				"Route audit events to a tamper-evident SIEM or centralized log sink with alerting on spikes.",
			},
			CWE:   []string{"CWE-778"},
			OWASP: []string{"A09:2021-Security Logging and Monitoring Failures"},
		},
		Verification: model.VerificationInfo{
			CandidateForRuntimeCheck: false,
			SafeCheckType:            "unit-test",
			Steps: []string{
				"Verify integration tests assert an audit log entry is emitted when an unauthorized request is denied.",
			},
		},
		Tags: []string{"audit-logging", "observability"},
	},

	// Category 7: Business Logic & Workflow Bypasses
	{
		RuleID:         "TAD-BIZ-701",
		Title:          "Checkout / Financial Calculation Missing Positive Bound or Server Price Lookup",
		Description:    "Order total or credit arithmetic multiplies client-supplied quantity/price fields without verifying `quantity > 0` or loading authoritative prices server-side.",
		CategoryRank:   7,
		Severity:       model.SeverityHigh,
		Confidence:     "MEDIUM",
		Pattern:        regexp.MustCompile(`(?i)\b(total|subtotal|amount|charge)\b[^\n=]*=[^\n]*\b(unitPrice|price|item\.price|req\.body\.price|req\.body\.amount)\b[^\n]*\*|\b(item|req\.body)\.(quantity|qty)\s*\*\s*(item|req\.body)\.(unitPrice|price)`),
		NegativeFilter: positiveBoundRe,
		WindowLines:    6,
		Reachability:   "authenticated",
		MatchedKey:     "unvalidated-business-price-or-quantity",
		Remediation: model.RemediationInfo{
			Summary: "Compute all financial totals from authoritative server-side catalog prices and validate strict positive integer bounds on quantities.",
			Steps: []string{
				"Look up product prices by SKU/ID from the database on the server; ignore any client-supplied price or total.",
				"Validate `Number.isInteger(qty) && qty > 0 && qty <= MAX_ORDER_QTY` before calculating totals.",
			},
			CWE:   []string{"CWE-840", "CWE-20"},
			OWASP: []string{"A04:2021-Insecure Design"},
		},
		Verification: model.VerificationInfo{
			CandidateForRuntimeCheck: false,
			SafeCheckType:            "unit-test",
			Steps: []string{
				"Add unit tests verifying negative quantities (`-5`), zero quantities, and tampered unit prices are rejected.",
			},
		},
		Tags: []string{"business-logic", "pricing", "workflow"},
	},
	{
		RuleID:       "TAD-BIZ-702",
		Title:        "Workflow State Transition Trusts Client-Supplied Step or Payment Flag",
		Description:  "Server handler checks client-controlled flags (`req.body.paid`, `req.body.step`, `req.body.verified`, `req.body.approved`) to advance a multi-step workflow, enabling step-order skips.",
		CategoryRank: 7,
		Severity:     model.SeverityHigh,
		Confidence:   "HIGH",
		Pattern:      regexp.MustCompile(`(?i)\b(req\.body|req\.query|request\.json|payload)\.(paid|isPaid|paymentVerified|step|currentStep|workflowStep|approved|emailVerified|promoValid)\b`),
		Reachability: "authenticated",
		MatchedKey:   "client-trusted-workflow-state-flag",
		Remediation: model.RemediationInfo{
			Summary: "Persist workflow state transitions server-side and enforce an explicit state machine before executing terminal steps.",
			Steps: []string{
				"Read current order/checkout/verification state from the server database or signed payment-provider webhook.",
				"Reject out-of-order transitions with HTTP 409 Conflict.",
			},
			CWE:   []string{"CWE-841", "CWE-840"},
			OWASP: []string{"A04:2021-Insecure Design"},
		},
		Verification: model.VerificationInfo{
			CandidateForRuntimeCheck: true,
			SafeCheckType:            "authz-matrix-test",
			Steps: []string{
				"Run staging workflow test calling the finalization endpoint directly before completing prerequisite steps and assert HTTP 400/409 rejection.",
			},
		},
		Tags: []string{"workflow-bypass", "state-machine", "business-logic"},
	},

	// Category 8: Race Conditions & Exceptional Condition Handling
	{
		RuleID:         "TAD-RACE-801",
		Title:          "Non-Atomic Check-Then-Act on Balance, Quota, Inventory, or Single-Use Promo (TOCTOU)",
		Description:    "A read-check on mutable balance, quota, stock, or promo usage appears alongside a separate write without an evident database transaction, row lock (`FOR UPDATE`), or atomic conditional update.",
		CategoryRank:   8,
		Severity:       model.SeverityHigh,
		Confidence:     "MEDIUM",
		Pattern:        regexp.MustCompile(`(?i)\bif\s*\(?[^\n]*(balance\s*>=?|redeemedCount\s*<|uses\s*<|quota\s*[<>]=?|stock\s*>=?|credits\s*>=?)`),
		RequiredNear:   nonAtomicWriteRe,
		NegativeFilter: atomicTxHintRe,
		WindowLines:    6,
		Reachability:   "authenticated",
		MatchedKey:     "non-atomic-check-then-act-toctou",
		Remediation: model.RemediationInfo{
			Summary: "Perform balance/quota/promo checks and decrements atomically inside a database transaction or conditional SQL `UPDATE ... WHERE` statement.",
			Steps: []string{
				"Use an atomic conditional update (e.g., `UPDATE promos SET redeemed_count = redeemed_count + 1 WHERE code = $1 AND redeemed_count < max_uses`) and check affected rows == 1.",
				"Wrap multi-table updates in a serializable transaction or `SELECT ... FOR UPDATE` row lock with idempotency keys.",
			},
			CWE:   []string{"CWE-362", "CWE-367"},
			OWASP: []string{"A04:2021-Insecure Design"},
		},
		Verification: model.VerificationInfo{
			CandidateForRuntimeCheck: true,
			SafeCheckType:            "concurrency-harness",
			Steps: []string{
				"Run Turtle Ant's bounded concurrency helper (`verify.RunBoundedIdempotencyCheck`) against a local staging test fixture and confirm at most 1 single-use redemption succeeds.",
			},
		},
		Tags: []string{"toctou", "race-condition", "concurrency"},
	},
	{
		RuleID:       "TAD-EXCEP-802",
		Title:        "Fail-Open Exception Handling in Security or Transaction Path",
		Description:  "An error handler catches exceptions and returns `true`, calls `next()` without denying access, or silently swallows errors in a security-sensitive path.",
		CategoryRank: 8,
		Severity:     model.SeverityHigh,
		Confidence:   "MEDIUM",
		Pattern:      regexp.MustCompile(`(?i)(catch\s*(\([^)]*\))?\s*\{\s*(return\s+true\b|next\s*\(\s*\)\s*;?|\})|except\s+[^\n:]*:\s*return\s+True\b)`),
		RequiredNear: failOpenAuthHintRe,
		WindowLines:  5,
		Reachability: "authenticated",
		MatchedKey:   "fail-open-error-handler",
		Remediation: model.RemediationInfo{
			Summary: "Fail closed on all authentication, authorization, validation, and transaction errors, and roll back partial state changes.",
			Steps: []string{
				"Return `false` or HTTP 403/500 inside catch/except blocks protecting security or payment invariants.",
				"Ensure database transactions execute explicit rollback on any intermediate failure.",
			},
			CWE:   []string{"CWE-636", "CWE-755"},
			OWASP: []string{"A04:2021-Insecure Design"},
		},
		Verification: model.VerificationInfo{
			CandidateForRuntimeCheck: false,
			SafeCheckType:            "unit-test",
			Steps: []string{
				"Add fault-injection unit tests simulating a downstream exception and assert access is denied (fail-closed) and partial writes roll back.",
			},
		},
		Tags: []string{"fail-open", "exception-handling", "resilience"},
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
		if !supportedExts[ext] {
			continue
		}

		relPath := relativeSlash(sc.RootPath, filePath)
		lowerRel := strings.ToLower(relPath)
		if strings.HasPrefix(lowerRel, "docs/samples/") || strings.Contains(lowerRel, "/internal/sample/") || strings.HasSuffix(lowerRel, "_test.go") {
			continue
		}

		raw, err := os.ReadFile(filePath)
		if err != nil {
			continue
		}
		content := string(raw)
		lines := strings.Split(content, "\n")
		fileHasAuthGuard := authGuardHintRe.MatchString(content)

		for idx, line := range lines {
			trimmed := strings.TrimSpace(line)
			if trimmed == "" || isComment(trimmed) {
				continue
			}

			for _, rule := range rules {
				if !rule.Pattern.MatchString(line) {
					continue
				}
				if rule.RequiredNear != nil && !windowMatches(lines, idx, rule.WindowLines, rule.RequiredNear) {
					continue
				}
				if rule.NegativeFilter != nil && windowMatches(lines, idx, rule.WindowLines, rule.NegativeFilter) {
					continue
				}

				lineNum := idx + 1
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
						State:             rule.Reachability,
						AuthGuardDetected: fileHasAuthGuard,
						Entrypoint:        relPath,
						Notes:             "Workflow, egress, or concurrency pattern flagged by defensive static inspection.",
					},
					Evidence: model.EvidenceInfo{
						Snippet:        trimmed,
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

func isComment(trimmed string) bool {
	return strings.HasPrefix(trimmed, "//") ||
		strings.HasPrefix(trimmed, "#") ||
		strings.HasPrefix(trimmed, "/*") ||
		strings.HasPrefix(trimmed, "*")
}

func relativeSlash(root, full string) string {
	rel, err := filepath.Rel(root, full)
	if err != nil {
		return filepath.ToSlash(full)
	}
	return filepath.ToSlash(rel)
}
