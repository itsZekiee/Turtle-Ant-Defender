package configaudit

import (
	"context"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/itsZekiee/Turtle-Ant-Defender/cli/internal/engine"
	"github.com/itsZekiee/Turtle-Ant-Defender/cli/internal/model"
)

// Analyzer audits configuration, gateway, IaC, container, and runtime manifest files for
// Category 2 (Security Misconfigurations & Exposed Endpoints) and Category 9 (Transport Weaknesses).
type Analyzer struct{}

func New() *Analyzer {
	return &Analyzer{}
}

func (a *Analyzer) Name() string {
	return "config-audit"
}

var configExts = map[string]bool{
	".yaml":       true,
	".yml":        true,
	".json":       true,
	".toml":       true,
	".ini":        true,
	".conf":       true,
	".cfg":        true,
	".properties": true,
	".tf":         true,
	".hcl":        true,
	".env":        true,
	".xml":        true,
	".js":         true,
	".ts":         true,
	".py":         true,
	".php":        true,
}

type configRule struct {
	RuleID         string
	Title          string
	Description    string
	CategoryRank   int
	Severity       model.Severity
	Confidence     string
	Pattern        *regexp.Regexp
	FileFilter     func(relSlash, base string) bool
	MatchedKey     string
	Reachability   string
	Remediation    model.RemediationInfo
	Verification   model.VerificationInfo
	Tags           []string
}

var rules = []configRule{
	{
		RuleID:       "TAD-CFG-205",
		Title:        "Permissive Wildcard CORS Configuration",
		Description:  "Wildcard CORS (`*`) is configured, which can expose authenticated API responses when paired with credentials or overly broad browser origins.",
		CategoryRank: 2,
		Severity:     model.SeverityHigh,
		Confidence:   "HIGH",
		Pattern:      regexp.MustCompile(`(?i)(Access-Control-Allow-Origin["']?\s*[:=]\s*["']?\*|allow_origin\s*[:=]\s*["']\*["']|cors\s*\(\s*\{\s*origin\s*:\s*["']\*["']|CORS_ALLOW_ALL_ORIGINS\s*=\s*True)`),
		MatchedKey:   "permissive-wildcard-cors",
		Reachability: "public",
		Remediation: model.RemediationInfo{
			Summary: "Replace wildcard CORS origins with an explicit allowlist of trusted origins and never pair `*` with `credentials: true`.",
			Steps: []string{
				"Specify exact trusted origins (e.g. `https://app.example.com`) in CORS middleware or gateway config.",
				"Set `Vary: Origin` when dynamically matching against an allowlist.",
			},
			CWE:   []string{"CWE-942"},
			OWASP: []string{"A05:2021-Security Misconfiguration"},
		},
		Verification: model.VerificationInfo{
			CandidateForRuntimeCheck: true,
			SafeCheckType:            "http-header-inspect",
			Steps: []string{
				"Send a passive OPTIONS request with an untrusted `Origin` header to the authorized staging endpoint and confirm it is not allowed.",
			},
		},
		Tags: []string{"cors", "misconfiguration"},
	},
	{
		RuleID:       "TAD-CFG-206",
		Title:        "Exposed Debug Mode, Verbose Stack Trace, or Diagnostic Endpoint",
		Description:  "Production/application configuration enables debug mode, verbose stack traces, `phpinfo()`, or unrestricted Spring Actuator endpoints.",
		CategoryRank: 2,
		Severity:     model.SeverityHigh,
		Confidence:   "HIGH",
		Pattern:      regexp.MustCompile(`(?i)(^|\s)(DEBUG\s*[:=]\s*(true|True|1)|APP_DEBUG\s*[:=]\s*true|management\.endpoints\.web\.exposure\.include\s*[:=]\s*\*|\bphpinfo\s*\(|showStackTrace\s*[:=]\s*true|app\.debug\s*=\s*True)`),
		MatchedKey:   "debug-or-diagnostic-endpoint-exposed",
		Reachability: "public",
		Remediation: model.RemediationInfo{
			Summary: "Disable debug modes and verbose error traces outside local development, and restrict diagnostic/admin endpoints behind authentication.",
			Steps: []string{
				"Set `DEBUG=false` / `APP_DEBUG=false` in production and staging defaults.",
				"Remove `phpinfo()` files and restrict `/actuator` endpoints to `health` only on an internal management port.",
				"Return generic error payloads to clients while logging full stack traces server-side.",
			},
			CWE:   []string{"CWE-215", "CWE-489"},
			OWASP: []string{"A05:2021-Security Misconfiguration"},
		},
		Verification: model.VerificationInfo{
			CandidateForRuntimeCheck: true,
			SafeCheckType:            "http-header-inspect",
			Steps: []string{
				"Verify `/actuator`, `/phpinfo.php`, and error responses on the authorized staging target return 404/403 or sanitized JSON errors.",
			},
		},
		Tags: []string{"debug", "actuator", "misconfiguration"},
	},
	{
		RuleID:       "TAD-CFG-207",
		Title:        "Overly Permissive Storage Policy or Privileged Container Configuration",
		Description:  "Infrastructure or container configuration grants public bucket/IAM wildcard access or runs containers as root/privileged.",
		CategoryRank: 2,
		Severity:     model.SeverityHigh,
		Confidence:   "HIGH",
		Pattern:      regexp.MustCompile(`(?i)(acl\s*=\s*["']public-read(-write)?["']|"Principal"\s*:\s*"\*"|privileged\s*:\s*true|^\s*USER\s+root\b|allUsers)`),
		MatchedKey:   "permissive-cloud-or-container-policy",
		Reachability: "public",
		Remediation: model.RemediationInfo{
			Summary: "Enforce least-privilege IAM/bucket access (block public access by default) and run containers as a non-root, unprivileged user.",
			Steps: []string{
				"Enable Public Access Prevention / Block Public Access on cloud storage buckets.",
				"Replace `USER root` with a dedicated non-root UID and set `privileged: false` in Kubernetes/Compose manifests.",
			},
			CWE:   []string{"CWE-732", "CWE-250"},
			OWASP: []string{"A05:2021-Security Misconfiguration"},
		},
		Verification: model.VerificationInfo{
			CandidateForRuntimeCheck: false,
			SafeCheckType:            "code-review",
			Steps: []string{
				"Review IAM policies, Terraform plans, and container securityContext before deployment.",
			},
		},
		Tags: []string{"iac", "cloud-storage", "containers"},
	},
	{
		RuleID:       "TAD-CFG-905",
		Title:        "Deprecated TLS Protocol Version Enabled in Server Config",
		Description:  "TLS/SSL configuration permits deprecated protocols (`SSLv3`, `TLSv1`, or `TLSv1.1`), exposing connections to downgrade and cipher attacks.",
		CategoryRank: 9,
		Severity:     model.SeverityHigh,
		Confidence:   "HIGH",
		Pattern:      regexp.MustCompile(`(?i)(ssl_protocols[^\n]*(SSLv3|TLSv1(\.1)?\b)|MinVersion[^\n]*VersionTLS1[01]|min_tls_version\s*[:=]\s*["']?(1\.0|1\.1|TLSv1(\.1)?))`),
		MatchedKey:   "deprecated-tls-protocol",
		Reachability: "public",
		Remediation: model.RemediationInfo{
			Summary: "Enforce TLS 1.2 or TLS 1.3 minimum across all reverse proxies, load balancers, and application listeners, paired with HSTS.",
			Steps: []string{
				"Update `ssl_protocols` to `TLSv1.2 TLSv1.3;` (or set `MinVersion: tls.VersionTLS12` in Go).",
				"Emit `Strict-Transport-Security: max-age=31536000; includeSubDomains`.",
			},
			CWE:   []string{"CWE-327", "CWE-326"},
			OWASP: []string{"A02:2021-Cryptographic Failures"},
		},
		Verification: model.VerificationInfo{
			CandidateForRuntimeCheck: true,
			SafeCheckType:            "http-header-inspect",
			Steps: []string{
				"Inspect TLS handshake version and `Strict-Transport-Security` header on the authorized target.",
			},
		},
		Tags: []string{"tls", "transport", "crypto"},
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

		base := filepath.Base(filePath)
		ext := strings.ToLower(filepath.Ext(filePath))
		if !configExts[ext] && !strings.EqualFold(base, "Dockerfile") && !strings.HasPrefix(strings.ToLower(base), "dockerfile.") {
			continue
		}

		relPath := relativeSlash(sc.RootPath, filePath)
		lowerRel := strings.ToLower(relPath)
		if strings.HasPrefix(lowerRel, "docs/samples/") || strings.HasSuffix(lowerRel, "_test.go") || base == "package-lock.json" {
			continue
		}

		raw, err := os.ReadFile(filePath)
		if err != nil {
			continue
		}

		lines := strings.Split(string(raw), "\n")
		for idx, line := range lines {
			trimmed := strings.TrimSpace(line)
			if trimmed == "" || strings.HasPrefix(trimmed, "#") || strings.HasPrefix(trimmed, "//") {
				continue
			}

			for _, rule := range rules {
				if rule.FileFilter != nil && !rule.FileFilter(relPath, base) {
					continue
				}
				if !rule.Pattern.MatchString(line) {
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
						AuthGuardDetected: false,
						Entrypoint:        relPath,
						Notes:             "Configuration-level setting affecting runtime security posture.",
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

func relativeSlash(root, full string) string {
	rel, err := filepath.Rel(root, full)
	if err != nil {
		return filepath.ToSlash(full)
	}
	return filepath.ToSlash(rel)
}
