package supplychain

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"github.com/itsZekiee/Turtle-Ant-Defender/cli/internal/engine"
	"github.com/itsZekiee/Turtle-Ant-Defender/cli/internal/model"
)

// Analyzer inspects dependency manifests, lockfiles, and CI/CD workflows for Category #4
// (Software Supply Chain & Outdated Dependencies).
type Analyzer struct{}

func New() *Analyzer {
	return &Analyzer{}
}

func (a *Analyzer) Name() string {
	return "supply-chain"
}

type advisory struct {
	Ecosystem  string
	Package    string
	FixedIn    string
	CVE        string
	Severity   model.Severity
	Summary    string
}

// Built-in offline high-impact advisory catalog (supplemented by OSV-Scanner adapter when installed).
var offlineAdvisories = []advisory{
	{Ecosystem: "npm", Package: "lodash", FixedIn: "4.17.21", CVE: "CVE-2021-23337 / GHSA-35jh-r3h4-6jhm", Severity: model.SeverityHigh, Summary: "Command injection / prototype pollution in lodash < 4.17.21"},
	{Ecosystem: "npm", Package: "minimist", FixedIn: "1.2.6", CVE: "CVE-2021-44906", Severity: model.SeverityCritical, Summary: "Prototype pollution in minimist < 1.2.6"},
	{Ecosystem: "npm", Package: "axios", FixedIn: "1.6.0", CVE: "CVE-2023-45857", Severity: model.SeverityMedium, Summary: "XSRF-TOKEN exposure in axios < 1.6.0"},
	{Ecosystem: "npm", Package: "jsonwebtoken", FixedIn: "9.0.0", CVE: "CVE-2022-23529", Severity: model.SeverityHigh, Summary: "Insecure key handling in jsonwebtoken < 9.0.0"},
	{Ecosystem: "npm", Package: "express", FixedIn: "4.19.2", CVE: "CVE-2024-29041", Severity: model.SeverityMedium, Summary: "Open redirect vulnerability in express < 4.19.2"},
	{Ecosystem: "npm", Package: "serialize-javascript", FixedIn: "3.1.0", CVE: "CVE-2020-7660", Severity: model.SeverityHigh, Summary: "Code execution risk in serialize-javascript < 3.1.0"},
	{Ecosystem: "pypi", Package: "pyyaml", FixedIn: "5.4", CVE: "CVE-2020-14343", Severity: model.SeverityCritical, Summary: "Arbitrary code execution in PyYAML < 5.4"},
	{Ecosystem: "pypi", Package: "django", FixedIn: "4.2.11", CVE: "CVE-2024-27351", Severity: model.SeverityHigh, Summary: "Regular expression DoS / security fixes in Django < 4.2.11"},
	{Ecosystem: "pypi", Package: "urllib3", FixedIn: "1.26.18", CVE: "CVE-2023-45803", Severity: model.SeverityMedium, Summary: "Request body leak on redirect in urllib3 < 1.26.18"},
	{Ecosystem: "go", Package: "golang.org/x/crypto", FixedIn: "0.17.0", CVE: "CVE-2023-48795", Severity: model.SeverityMedium, Summary: "Terrapin SSH prefix truncation in golang.org/x/crypto < v0.17.0"},
	{Ecosystem: "go", Package: "golang.org/x/net", FixedIn: "0.23.0", CVE: "CVE-2023-45288", Severity: model.SeverityHigh, Summary: "HTTP/2 CONTINUATION flood vulnerability in golang.org/x/net < v0.23.0"},
}

var (
	ghUsesRe            = regexp.MustCompile(`^\s*-?\s*uses\s*:\s*([A-Za-z0-9_.-]+/[A-Za-z0-9_./-]+)@([^\s#]+)`)
	sha40Re             = regexp.MustCompile(`^[a-f0-9]{40}$`)
	writeAllPermRe      = regexp.MustCompile(`(?i)^\s*permissions\s*:\s*write-all\b`)
	prTargetRe          = regexp.MustCompile(`(?i)\bpull_request_target\b`)
	suspiciousScriptRe  = regexp.MustCompile(`(?i)(curl\s+[^\n]*\|\s*(ba)?sh|wget\s+[^\n]*\|\s*(ba)?sh|powershell\s+.*-enc|nc\s+-e|eval\s*\()`)
	reqLineRe           = regexp.MustCompile(`^\s*([A-Za-z0-9_.-]+)\s*(==|>=|<=|~=|!=|>|<)?\s*([0-9][A-Za-z0-9._-]*)?`)
	goModRequireRe      = regexp.MustCompile(`^\s*(?:require\s+)?([a-zA-Z0-9.-]+\.[a-zA-Z0-9./_-]+)\s+v([0-9]+\.[0-9]+\.[0-9]+)`)
	semverExtractRe     = regexp.MustCompile(`([0-9]+\.[0-9]+(?:\.[0-9]+)?)`)
)

func (a *Analyzer) Run(ctx context.Context, sc engine.ScanContext) ([]model.Finding, error) {
	var findings []model.Finding

	for _, filePath := range sc.Files {
		select {
		case <-ctx.Done():
			return findings, ctx.Err()
		default:
		}

		relPath := relativeSlash(sc.RootPath, filePath)
		base := filepath.Base(filePath)
		lowerBase := strings.ToLower(base)
		lowerRel := strings.ToLower(relPath)

		switch {
		case lowerBase == "package.json":
			findings = append(findings, a.inspectPackageJSON(filePath, relPath)...)
		case lowerBase == "package-lock.json":
			findings = append(findings, a.inspectPackageLock(filePath, relPath)...)
		case lowerBase == "requirements.txt":
			findings = append(findings, a.inspectRequirementsTxt(filePath, relPath)...)
		case lowerBase == "go.mod":
			findings = append(findings, a.inspectGoMod(filePath, relPath)...)
		case strings.Contains(lowerRel, ".github/workflows/") && (strings.HasSuffix(lowerBase, ".yml") || strings.HasSuffix(lowerBase, ".yaml")):
			findings = append(findings, a.inspectGitHubWorkflow(filePath, relPath)...)
		}
	}

	return findings, nil
}

func (a *Analyzer) inspectPackageJSON(filePath, relPath string) []model.Finding {
	raw, err := os.ReadFile(filePath)
	if err != nil {
		return nil
	}
	var pkg struct {
		Dependencies    map[string]string `json:"dependencies"`
		DevDependencies map[string]string `json:"devDependencies"`
		Scripts         map[string]string `json:"scripts"`
	}
	if err := json.Unmarshal(raw, &pkg); err != nil {
		return nil
	}

	var out []model.Finding
	checkDeps := func(deps map[string]string) {
		for name, ver := range deps {
			trimmed := strings.TrimSpace(ver)
			if trimmed == "*" || strings.EqualFold(trimmed, "latest") || strings.HasPrefix(trimmed, "http://") {
				out = append(out, model.Finding{
					RuleID:       "TAD-SCA-404",
					Title:        fmt.Sprintf("Unpinned or Insecure Dependency Specifier: %s (%s)", name, trimmed),
					Description:  "Wildcard (`*`), `latest`, or cleartext `http://` dependency specifiers can pull unexpected or tampered package versions during builds.",
					CategoryRank: 4,
					CategoryName: model.CategoryName(4),
					Severity:     model.SeverityHigh,
					Confidence:   "HIGH",
					Status:       "open",
					Analyzer:     a.Name(),
					Location: model.LocationInfo{
						File:    relPath,
						Package: name,
						Version: trimmed,
					},
					Reachability: model.ReachabilityInfo{
						State:             "internal_only",
						AuthGuardDetected: false,
						Entrypoint:        relPath,
					},
					Evidence: model.EvidenceInfo{
						Snippet:        fmt.Sprintf("%q: %q", name, trimmed),
						Redacted:       false,
						MatchedPattern: "unpinned-or-http-dependency",
					},
					Remediation: model.RemediationInfo{
						Summary: "Pin dependencies to explicit semver ranges backed by a committed lockfile and HTTPS registry.",
						Steps: []string{
							fmt.Sprintf("Replace `%q: %q` with a pinned semver version.", name, trimmed),
							"Commit `package-lock.json` and install in CI using `npm ci`.",
						},
						CWE:   []string{"CWE-829", "CWE-494"},
						OWASP: []string{"A06:2021-Vulnerable and Outdated Components"},
					},
					Verification: model.VerificationInfo{
						CandidateForRuntimeCheck: false,
						SafeCheckType:            "dependency-audit",
						Steps: []string{
							"Run `npm ci --dry-run` and `osv-scanner` to verify deterministic locked installs.",
						},
					},
					Tags: []string{"sca", "unpinned-dependency", "supply-chain"},
				})
				continue
			}

			if adv, ok := matchAdvisory("npm", name, trimmed); ok {
				out = append(out, a.makeAdvisoryFinding(relPath, name, trimmed, adv))
			}
		}
	}

	checkDeps(pkg.Dependencies)
	checkDeps(pkg.DevDependencies)

	for scriptName, cmd := range pkg.Scripts {
		lowerName := strings.ToLower(scriptName)
		if (lowerName == "preinstall" || lowerName == "install" || lowerName == "postinstall") && suspiciousScriptRe.MatchString(cmd) {
			out = append(out, model.Finding{
				RuleID:       "TAD-SCA-405",
				Title:        fmt.Sprintf("Suspicious Lifecycle Install Script (%s)", scriptName),
				Description:  "An npm install lifecycle hook downloads or pipes remote content into a shell, creating a high-impact supply-chain risk.",
				CategoryRank: 4,
				CategoryName: model.CategoryName(4),
				Severity:     model.SeverityCritical,
				Confidence:   "HIGH",
				Status:       "open",
				Analyzer:     a.Name(),
				Location: model.LocationInfo{
					File: relPath,
				},
				Reachability: model.ReachabilityInfo{
					State:             "internal_only",
					AuthGuardDetected: false,
					Entrypoint:        relPath,
				},
				Evidence: model.EvidenceInfo{
					Snippet:        fmt.Sprintf("%q: %q", scriptName, cmd),
					Redacted:       false,
					MatchedPattern: "risky-lifecycle-install-script",
				},
				Remediation: model.RemediationInfo{
					Summary: "Remove remote shell execution from npm lifecycle scripts and verify downloaded artifacts with cryptographic checksums.",
					Steps: []string{
						"Avoid piping remote URLs (`curl | sh`) inside `preinstall`/`postinstall` hooks.",
						"Use `--ignore-scripts` in untrusted CI environments where feasible.",
					},
					CWE:   []string{"CWE-829", "CWE-494"},
					OWASP: []string{"A08:2021-Software and Data Integrity Failures"},
				},
				Verification: model.VerificationInfo{
					CandidateForRuntimeCheck: false,
					SafeCheckType:            "code-review",
					Steps: []string{
						"Audit all lifecycle scripts in `package.json` and lockfile dependencies.",
					},
				},
				Tags: []string{"sca", "install-script", "supply-chain"},
			})
		}
	}

	return out
}

func (a *Analyzer) inspectPackageLock(filePath, relPath string) []model.Finding {
	raw, err := os.ReadFile(filePath)
	if err != nil {
		return nil
	}
	var lock struct {
		Packages map[string]struct {
			Version  string `json:"version"`
			Resolved string `json:"resolved"`
		} `json:"packages"`
		Dependencies map[string]struct {
			Version  string `json:"version"`
			Resolved string `json:"resolved"`
		} `json:"dependencies"`
	}
	if err := json.Unmarshal(raw, &lock); err != nil {
		return nil
	}

	var out []model.Finding
	inspectEntry := func(pkgName, version, resolved string) {
		if pkgName == "" || version == "" {
			return
		}
		if strings.HasPrefix(strings.ToLower(strings.TrimSpace(resolved)), "http://") {
			out = append(out, model.Finding{
				RuleID:       "TAD-SCA-406",
				Title:        fmt.Sprintf("Insecure Cleartext HTTP Tarball in Lockfile: %s@%s", pkgName, version),
				Description:  "A locked dependency resolves over plain `http://`, risking MITM tampering during package installation.",
				CategoryRank: 4,
				CategoryName: model.CategoryName(4),
				Severity:     model.SeverityHigh,
				Confidence:   "HIGH",
				Status:       "open",
				Analyzer:     a.Name(),
				Location: model.LocationInfo{
					File:    relPath,
					Package: pkgName,
					Version: version,
				},
				Reachability: model.ReachabilityInfo{
					State:             "internal_only",
					AuthGuardDetected: false,
					Entrypoint:        relPath,
				},
				Evidence: model.EvidenceInfo{
					Snippet:        fmt.Sprintf("%s@%s -> %s", pkgName, version, resolved),
					Redacted:       false,
					MatchedPattern: "insecure-lockfile-http-resolved",
				},
				Remediation: model.RemediationInfo{
					Summary: "Regenerate the lockfile against an HTTPS registry with integrity hashes verified.",
					Steps: []string{
						"Configure npm registry URLs with `https://` and regenerate `package-lock.json`.",
					},
					CWE:   []string{"CWE-319", "CWE-494"},
					OWASP: []string{"A06:2021-Vulnerable and Outdated Components"},
				},
				Verification: model.VerificationInfo{
					CandidateForRuntimeCheck: false,
					SafeCheckType:            "dependency-audit",
					Steps: []string{
						"Confirm all `resolved` URLs in `package-lock.json` use `https://`.",
					},
				},
				Tags: []string{"sca", "lockfile", "transport"},
			})
		}

		if adv, ok := matchAdvisory("npm", pkgName, version); ok {
			out = append(out, a.makeAdvisoryFinding(relPath, pkgName, version, adv))
		}
	}

	for key, entry := range lock.Packages {
		if key == "" {
			continue
		}
		idx := strings.LastIndex(key, "node_modules/")
		pkgName := key
		if idx >= 0 {
			pkgName = key[idx+len("node_modules/"):]
		}
		inspectEntry(pkgName, entry.Version, entry.Resolved)
	}
	for name, entry := range lock.Dependencies {
		inspectEntry(name, entry.Version, entry.Resolved)
	}

	return out
}

func (a *Analyzer) inspectRequirementsTxt(filePath, relPath string) []model.Finding {
	raw, err := os.ReadFile(filePath)
	if err != nil {
		return nil
	}
	var out []model.Finding
	lines := strings.Split(string(raw), "\n")
	for idx, line := range lines {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") || strings.HasPrefix(trimmed, "-") {
			continue
		}
		m := reqLineRe.FindStringSubmatch(trimmed)
		if len(m) < 4 {
			continue
		}
		pkg := strings.ToLower(m[1])
		op := m[2]
		ver := m[3]
		if op == "" || ver == "" {
			out = append(out, model.Finding{
				RuleID:       "TAD-SCA-404",
				Title:        fmt.Sprintf("Unpinned Python Dependency: %s", pkg),
				Description:  "Python dependency in `requirements.txt` does not pin an exact version (`==`), allowing unexpected upstream updates.",
				CategoryRank: 4,
				CategoryName: model.CategoryName(4),
				Severity:     model.SeverityLow,
				Confidence:   "HIGH",
				Status:       "open",
				Analyzer:     a.Name(),
				Location: model.LocationInfo{
					File:      relPath,
					StartLine: idx + 1,
					EndLine:   idx + 1,
					Package:   pkg,
				},
				Reachability: model.ReachabilityInfo{
					State:             "internal_only",
					AuthGuardDetected: false,
					Entrypoint:        relPath,
				},
				Evidence: model.EvidenceInfo{
					Snippet:        trimmed,
					Redacted:       false,
					MatchedPattern: "unpinned-python-requirement",
				},
				Remediation: model.RemediationInfo{
					Summary: "Pin exact dependency versions with hashes (e.g. `pip-compile --generate-hashes` or `uv.lock`).",
					Steps: []string{
						fmt.Sprintf("Pin `%s==<verified-version>` and commit lockfiles/hashes.", pkg),
					},
					CWE:   []string{"CWE-829"},
					OWASP: []string{"A06:2021-Vulnerable and Outdated Components"},
				},
				Verification: model.VerificationInfo{
					CandidateForRuntimeCheck: false,
					SafeCheckType:            "dependency-audit",
					Steps: []string{
						"Run `osv-scanner` or `pip-audit` against the pinned requirements file.",
					},
				},
				Tags: []string{"sca", "python", "unpinned-dependency"},
			})
			continue
		}
		if adv, ok := matchAdvisory("pypi", pkg, ver); ok {
			f := a.makeAdvisoryFinding(relPath, pkg, ver, adv)
			f.Location.StartLine = idx + 1
			f.Location.EndLine = idx + 1
			out = append(out, f)
		}
	}
	return out
}

func (a *Analyzer) inspectGoMod(filePath, relPath string) []model.Finding {
	raw, err := os.ReadFile(filePath)
	if err != nil {
		return nil
	}
	var out []model.Finding
	lines := strings.Split(string(raw), "\n")
	for idx, line := range lines {
		m := goModRequireRe.FindStringSubmatch(line)
		if len(m) < 3 {
			continue
		}
		mod := m[1]
		ver := m[2]
		if adv, ok := matchAdvisory("go", mod, ver); ok {
			f := a.makeAdvisoryFinding(relPath, mod, "v"+ver, adv)
			f.Location.StartLine = idx + 1
			f.Location.EndLine = idx + 1
			out = append(out, f)
		}
	}
	return out
}

func (a *Analyzer) inspectGitHubWorkflow(filePath, relPath string) []model.Finding {
	raw, err := os.ReadFile(filePath)
	if err != nil {
		return nil
	}
	content := string(raw)
	lines := strings.Split(content, "\n")
	var out []model.Finding

	hasPRTarget := prTargetRe.MatchString(content)

	for idx, line := range lines {
		lineNum := idx + 1
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}

		if m := ghUsesRe.FindStringSubmatch(line); len(m) == 3 {
			action := m[1]
			ref := strings.Trim(m[2], `"'`)
			if !strings.HasPrefix(action, "./") && !sha40Re.MatchString(ref) {
				out = append(out, model.Finding{
					RuleID:       "TAD-SCA-401",
					Title:        fmt.Sprintf("Unpinned GitHub Action Reference: %s@%s", action, ref),
					Description:  "GitHub Actions workflow references a mutable tag or branch instead of a full 40-character immutable commit SHA.",
					CategoryRank: 4,
					CategoryName: model.CategoryName(4),
					Severity:     model.SeverityMedium,
					Confidence:   "HIGH",
					Status:       "open",
					Analyzer:     a.Name(),
					Location: model.LocationInfo{
						File:      relPath,
						StartLine: lineNum,
						EndLine:   lineNum,
						Package:   action,
						Version:   ref,
					},
					Reachability: model.ReachabilityInfo{
						State:             "internal_only",
						AuthGuardDetected: false,
						Entrypoint:        relPath,
					},
					Evidence: model.EvidenceInfo{
						Snippet:        trimmed,
						Redacted:       false,
						MatchedPattern: "unpinned-github-action-ref",
					},
					Remediation: model.RemediationInfo{
						Summary: "Pin third-party GitHub Actions to a full 40-character commit SHA and manage updates via Dependabot/Renovate.",
						Steps: []string{
							fmt.Sprintf("Replace `%s@%s` with `%s@<40-char-commit-sha> # %s`.", action, ref, action, ref),
						},
						CWE:   []string{"CWE-829"},
						OWASP: []string{"A08:2021-Software and Data Integrity Failures"},
					},
					Verification: model.VerificationInfo{
						CandidateForRuntimeCheck: false,
						SafeCheckType:            "code-review",
						Steps: []string{
							"Verify all external `uses:` entries in `.github/workflows/` reference 40-char commit SHAs.",
						},
					},
					Tags: []string{"cicd", "github-actions", "supply-chain"},
				})
			}
		}

		if writeAllPermRe.MatchString(line) {
			out = append(out, model.Finding{
				RuleID:       "TAD-SCA-402",
				Title:        "Over-Privileged CI/CD Workflow (`permissions: write-all`)",
				Description:  "Granting `permissions: write-all` gives every workflow step broad write access to repository contents, packages, and tokens.",
				CategoryRank: 4,
				CategoryName: model.CategoryName(4),
				Severity:     model.SeverityHigh,
				Confidence:   "HIGH",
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
				},
				Evidence: model.EvidenceInfo{
					Snippet:        trimmed,
					Redacted:       false,
					MatchedPattern: "workflow-permissions-write-all",
				},
				Remediation: model.RemediationInfo{
					Summary: "Follow least privilege by defaulting top-level `permissions: contents: read` and granting scoped write permissions only to specific jobs.",
					Steps: []string{
						"Replace `permissions: write-all` with explicit minimal scopes (e.g. `permissions: { contents: read }`).",
					},
					CWE:   []string{"CWE-250", "CWE-732"},
					OWASP: []string{"A05:2021-Security Misconfiguration"},
				},
				Verification: model.VerificationInfo{
					CandidateForRuntimeCheck: false,
					SafeCheckType:            "code-review",
					Steps: []string{
						"Review GitHub Actions token scopes in workflow YAML and repository settings.",
					},
				},
				Tags: []string{"cicd", "least-privilege", "supply-chain"},
			})
		}

		if hasPRTarget && strings.Contains(line, "github.event.pull_request.head") {
			out = append(out, model.Finding{
				RuleID:       "TAD-SCA-402",
				Title:        "Risky `pull_request_target` Checkout of Untrusted PR Head",
				Description:  "Combining `pull_request_target` with checking out `github.event.pull_request.head` executes untrusted fork code with privileged base-repository secrets.",
				CategoryRank: 4,
				CategoryName: model.CategoryName(4),
				Severity:     model.SeverityCritical,
				Confidence:   "HIGH",
				Status:       "open",
				Analyzer:     a.Name(),
				Location: model.LocationInfo{
					File:      relPath,
					StartLine: lineNum,
					EndLine:   lineNum,
				},
				Reachability: model.ReachabilityInfo{
					State:             "public",
					AuthGuardDetected: false,
					Entrypoint:        relPath,
				},
				Evidence: model.EvidenceInfo{
					Snippet:        trimmed,
					Redacted:       false,
					MatchedPattern: "pull-request-target-untrusted-checkout",
				},
				Remediation: model.RemediationInfo{
					Summary: "Use the `pull_request` trigger for untrusted code execution or never check out/execute untrusted PR head code inside `pull_request_target`.",
					Steps: []string{
						"Switch trigger to `pull_request` with read-only permissions when building/testing PR code.",
					},
					CWE:   []string{"CWE-829"},
					OWASP: []string{"A08:2021-Software and Data Integrity Failures"},
				},
				Verification: model.VerificationInfo{
					CandidateForRuntimeCheck: false,
					SafeCheckType:            "code-review",
					Steps: []string{
						"Confirm `pull_request_target` workflows do not check out or run scripts from PR forks.",
					},
				},
				Tags: []string{"cicd", "pwn-request", "supply-chain"},
			})
		}
	}

	return out
}

func (a *Analyzer) makeAdvisoryFinding(relPath, pkg, version string, adv advisory) model.Finding {
	return model.Finding{
		RuleID:       "TAD-SCA-403",
		Title:        fmt.Sprintf("Known Vulnerable Dependency: %s@%s (%s)", pkg, version, adv.CVE),
		Description:  adv.Summary,
		CategoryRank: 4,
		CategoryName: model.CategoryName(4),
		Severity:     adv.Severity,
		Confidence:   "HIGH",
		Status:       "open",
		Analyzer:     a.Name(),
		Location: model.LocationInfo{
			File:    relPath,
			Package: pkg,
			Version: version,
		},
		Reachability: model.ReachabilityInfo{
			State:             "internal_only",
			AuthGuardDetected: false,
			Entrypoint:        relPath,
			Notes:             fmt.Sprintf("Matched offline advisory %s (fixed in >= %s).", adv.CVE, adv.FixedIn),
		},
		Evidence: model.EvidenceInfo{
			Snippet:        fmt.Sprintf("%s@%s (fixed in >= %s; %s)", pkg, version, adv.FixedIn, adv.CVE),
			Redacted:       false,
			MatchedPattern: "known-vulnerable-dependency-" + strings.ToLower(pkg),
		},
		Remediation: model.RemediationInfo{
			Summary: fmt.Sprintf("Upgrade `%s` to version `%s` or newer and regenerate lockfiles.", pkg, adv.FixedIn),
			Steps: []string{
				fmt.Sprintf("Bump `%s` to `>= %s`.", pkg, adv.FixedIn),
				"Run unit tests and re-scan with `turtle-ant scan` / `osv-scanner`.",
			},
			CWE:   []string{"CWE-1104"},
			OWASP: []string{"A06:2021-Vulnerable and Outdated Components"},
		},
		Verification: model.VerificationInfo{
			CandidateForRuntimeCheck: false,
			SafeCheckType:            "dependency-audit",
			Steps: []string{
				"Re-run dependency audit after updating the lockfile to verify the advisory is cleared.",
			},
		},
		Tags: []string{"sca", "cve", "supply-chain"},
	}
}

func matchAdvisory(ecosystem, pkg, rawVersion string) (advisory, bool) {
	m := semverExtractRe.FindStringSubmatch(rawVersion)
	if len(m) < 2 {
		return advisory{}, false
	}
	foundVer := m[1]
	lowerPkg := strings.ToLower(strings.TrimSpace(pkg))
	for _, adv := range offlineAdvisories {
		if adv.Ecosystem == ecosystem && strings.ToLower(adv.Package) == lowerPkg {
			if compareSemver(foundVer, adv.FixedIn) < 0 {
				return adv, true
			}
		}
	}
	return advisory{}, false
}

// compareSemver compares dotted numeric version strings (e.g. "4.17.19" vs "4.17.21").
// Returns -1 if a < b, 0 if equal, 1 if a > b.
func compareSemver(a, b string) int {
	pa := strings.Split(a, ".")
	pb := strings.Split(b, ".")
	maxLen := len(pa)
	if len(pb) > maxLen {
		maxLen = len(pb)
	}
	for i := 0; i < maxLen; i++ {
		var va, vb int
		if i < len(pa) {
			va, _ = strconv.Atoi(pa[i])
		}
		if i < len(pb) {
			vb, _ = strconv.Atoi(pb[i])
		}
		if va < vb {
			return -1
		}
		if va > vb {
			return 1
		}
	}
	return 0
}

func relativeSlash(root, full string) string {
	rel, err := filepath.Rel(root, full)
	if err != nil {
		return filepath.ToSlash(full)
	}
	return filepath.ToSlash(rel)
}
