package secrets

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/itsZekiee/Turtle-Ant-Defender/cli/internal/engine"
	"github.com/itsZekiee/Turtle-Ant-Defender/cli/internal/model"
)

// Analyzer scans source and configuration files for hardcoded secrets, tokens, private keys,
// and static cryptographic keys, automatically redacting secret material before report emission.
type Analyzer struct{}

func New() *Analyzer {
	return &Analyzer{}
}

func (a *Analyzer) Name() string {
	return "secrets-scanner"
}

type secretRule struct {
	RuleID       string
	Title        string
	Description  string
	CategoryRank int
	Severity     model.Severity
	Confidence   string
	Pattern      *regexp.Regexp
	MatchedKey   string
	CWE          []string
	OWASP        []string
	Tags         []string
}

var (
	placeholderRe = regexp.MustCompile(`(?i)(REDACTED|REPLACE_WITH_|YOUR_[A-Z_]+|CHANGEME|PLACEHOLDER|process\.env|os\.Getenv|os\.environ|\$\{[A-Z0-9_]+\}|<[^>]+>)`)
	rules         = []secretRule{
		{
			RuleID:       "TAD-SEC-201",
			Title:        "Hardcoded AWS Access Key ID Detected",
			Description:  "An AWS IAM Access Key ID pattern (`AKIA...`) was found in repository files.",
			CategoryRank: 2,
			Severity:     model.SeverityCritical,
			Confidence:   "HIGH",
			Pattern:      regexp.MustCompile(`\b(AKIA[0-9A-Z]{16})\b`),
			MatchedKey:   "aws-access-key-id",
			CWE:          []string{"CWE-798"},
			OWASP:        []string{"A05:2021-Security Misconfiguration"},
			Tags:         []string{"secrets", "aws", "credentials"},
		},
		{
			RuleID:       "TAD-SEC-202",
			Title:        "Hardcoded GitHub Access Token Detected",
			Description:  "A GitHub personal access or OAuth token prefix (`ghp_`, `gho_`, `github_pat_`) was found in repository files.",
			CategoryRank: 2,
			Severity:     model.SeverityCritical,
			Confidence:   "HIGH",
			Pattern:      regexp.MustCompile(`\b(ghp_[A-Za-z0-9]{20,}|gho_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b`),
			MatchedKey:   "github-access-token",
			CWE:          []string{"CWE-798"},
			OWASP:        []string{"A05:2021-Security Misconfiguration"},
			Tags:         []string{"secrets", "github", "tokens"},
		},
		{
			RuleID:       "TAD-SEC-203",
			Title:        "Private Key PEM Material Committed to Repository",
			Description:  "A PEM private key header was detected in source or configuration files.",
			CategoryRank: 2,
			Severity:     model.SeverityCritical,
			Confidence:   "HIGH",
			Pattern:      regexp.MustCompile(`-----BEGIN (RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----`),
			MatchedKey:   "private-key-pem",
			CWE:          []string{"CWE-321", "CWE-798"},
			OWASP:        []string{"A02:2021-Cryptographic Failures"},
			Tags:         []string{"secrets", "private-key"},
		},
		{
			RuleID:       "TAD-SEC-204",
			Title:        "Hardcoded Third-Party API Key or Credential Literal",
			Description:  "A live API token (Stripe/Slack/Bearer) or hardcoded password/API secret literal was detected.",
			CategoryRank: 2,
			Severity:     model.SeverityHigh,
			Confidence:   "MEDIUM",
			Pattern:      regexp.MustCompile(`(?i)(\bsk_live_[A-Za-z0-9]{16,}\b|\bxox[baprs]-[A-Za-z0-9-]{16,}\b|\b(api_?key|api_?secret|access_?token|db_?password|auth_?token)\s*[:=]\s*["'][A-Za-z0-9_\-./+=]{12,}["'])`),
			MatchedKey:   "hardcoded-api-key-or-password",
			CWE:          []string{"CWE-798"},
			OWASP:        []string{"A05:2021-Security Misconfiguration"},
			Tags:         []string{"secrets", "api-key"},
		},
		{
			RuleID:       "TAD-CRYPTO-904",
			Title:        "Hardcoded Cryptographic Signing or Encryption Key",
			Description:  "A static literal is assigned to a JWT, HMAC, or encryption key variable instead of being loaded from a secure secret manager.",
			CategoryRank: 9,
			Severity:     model.SeverityCritical,
			Confidence:   "HIGH",
			Pattern:      regexp.MustCompile(`(?i)\b(jwt_?secret|hmac_?secret|signing_?key|encryption_?key|aes_?key|master_?key)\s*[:=]\s*["'][^"'\s]{8,}["']`),
			MatchedKey:   "hardcoded-crypto-key",
			CWE:          []string{"CWE-321", "CWE-798"},
			OWASP:        []string{"A02:2021-Cryptographic Failures"},
			Tags:         []string{"crypto", "hardcoded-key", "secrets"},
		},
	}
)

var skippedFilenames = map[string]bool{
	"package-lock.json": true,
	"yarn.lock":         true,
	"pnpm-lock.yaml":    true,
	"go.sum":            true,
	".env.example":      true,
}

func (a *Analyzer) Run(ctx context.Context, sc engine.ScanContext) ([]model.Finding, error) {
	var findings []model.Finding

	for _, filePath := range sc.Files {
		select {
		case <-ctx.Done():
			return findings, ctx.Err()
		default:
		}

		base := filepath.Base(filePath)
		if skippedFilenames[base] {
			continue
		}

		relPath := relativeSlash(sc.RootPath, filePath)
		lowerRel := strings.ToLower(relPath)
		if strings.HasPrefix(lowerRel, "docs/samples/") || strings.HasSuffix(lowerRel, "_test.go") {
			continue
		}

		raw, err := os.ReadFile(filePath)
		if err != nil || bytes.IndexByte(raw, 0) >= 0 {
			// Skip unreadable or binary files.
			continue
		}

		lines := strings.Split(string(raw), "\n")
		for idx, line := range lines {
			trimmed := strings.TrimSpace(line)
			if trimmed == "" || placeholderRe.MatchString(trimmed) {
				continue
			}

			for _, rule := range rules {
				match := rule.Pattern.FindString(line)
				if match == "" {
					continue
				}

				lineNum := idx + 1
				redactedSnippet := RedactMatch(trimmed, match)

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
						State:             "internal_only",
						AuthGuardDetected: false,
						Entrypoint:        relPath,
						Notes:             "Secret committed to source or config; anyone with repo/artifact read access can obtain it.",
					},
					Evidence: model.EvidenceInfo{
						Snippet:        redactedSnippet,
						Redacted:       true,
						MatchedPattern: rule.MatchedKey,
						Context:        "Matched secret material was automatically redacted prior to report serialization.",
					},
					Remediation: model.RemediationInfo{
						Summary: "Revoke and rotate the exposed credential immediately, remove it from Git history, and inject it via a secret manager.",
						Steps: []string{
							"Revoke/rotate the exposed key or token at the issuing provider.",
							"Replace the literal with runtime secret injection (Vault, AWS/GCP Secret Manager, or CI encrypted secrets).",
							"Add pre-commit secret scanning (e.g. Gitleaks) and purge leaked history if pushed to a shared remote.",
						},
						CWE:   rule.CWE,
						OWASP: rule.OWASP,
					},
					Verification: model.VerificationInfo{
						CandidateForRuntimeCheck: false,
						SafeCheckType:            "code-review",
						Steps: []string{
							"Confirm the old credential is revoked and re-run `turtle-ant scan` to verify zero secret findings remain.",
						},
					},
					Tags: rule.Tags,
				})
			}
		}
	}

	return findings, nil
}

// RedactMatch masks matched secret values while keeping a minimal prefix for developer orientation.
func RedactMatch(line, matched string) string {
	if matched == "" {
		return line
	}
	replacement := "[REDACTED_SECRET]"
	if len(matched) > 8 && !strings.Contains(matched, "PRIVATE KEY") {
		replacement = matched[:4] + "...[REDACTED]"
	}
	return strings.ReplaceAll(line, matched, replacement)
}

func relativeSlash(root, full string) string {
	rel, err := filepath.Rel(root, full)
	if err != nil {
		return filepath.ToSlash(full)
	}
	return filepath.ToSlash(rel)
}
