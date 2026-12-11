package external

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/itsZekiee/Turtle-Ant-Defender/cli/internal/analyzers/secrets"
	"github.com/itsZekiee/Turtle-Ant-Defender/cli/internal/engine"
	"github.com/itsZekiee/Turtle-Ant-Defender/cli/internal/model"
)

// SemgrepAdapter invokes a local `semgrep` binary (when installed) with defensive YAML rules.
type SemgrepAdapter struct {
	RulesPath string
}

func NewSemgrep(rulesPath string) *SemgrepAdapter {
	return &SemgrepAdapter{RulesPath: rulesPath}
}

func (s *SemgrepAdapter) Name() string { return "semgrep" }

func (s *SemgrepAdapter) Run(ctx context.Context, sc engine.ScanContext) ([]model.Finding, error) {
	bin, err := exec.LookPath("semgrep")
	if err != nil {
		// Optional external engine not installed; skip gracefully.
		return nil, nil
	}
	configArg := s.RulesPath
	if strings.TrimSpace(configArg) == "" {
		configArg = "rules/semgrep"
	}
	if _, statErr := os.Stat(configArg); statErr != nil {
		return nil, nil
	}

	cmd := exec.CommandContext(ctx, bin, "--config", configArg, "--json", "--quiet", sc.RootPath)
	var stdout bytes.Buffer
	cmd.Stdout = &stdout
	_ = cmd.Run() // Semgrep exits non-zero when findings exist or warnings occur; parse JSON output if present.

	if stdout.Len() == 0 {
		return nil, nil
	}
	return ParseSemgrepJSON(stdout.Bytes(), sc.RootPath)
}

func ParseSemgrepJSON(data []byte, rootPath string) ([]model.Finding, error) {
	var parsed struct {
		Results []struct {
			CheckID string `json:"check_id"`
			Path    string `json:"path"`
			Start   struct {
				Line int `json:"line"`
			} `json:"start"`
			End struct {
				Line int `json:"line"`
			} `json:"end"`
			Extra struct {
				Message  string `json:"message"`
				Severity string `json:"severity"`
				Lines    string `json:"lines"`
				Metadata struct {
					CategoryRank int      `json:"category_rank"`
					CWE          []string `json:"cwe"`
					OWASP        []string `json:"owasp"`
				} `json:"metadata"`
			} `json:"extra"`
		} `json:"results"`
	}
	if err := json.Unmarshal(data, &parsed); err != nil {
		return nil, fmt.Errorf("parse semgrep json: %w", err)
	}

	findings := make([]model.Finding, 0, len(parsed.Results))
	for _, r := range parsed.Results {
		rank := r.Extra.Metadata.CategoryRank
		if rank < 1 || rank > 10 {
			rank = 3 // Default static code rule category if metadata omits category_rank.
		}
		sev := mapSemgrepSeverity(r.Extra.Severity)
		rel := relSlash(rootPath, r.Path)
		findings = append(findings, model.Finding{
			RuleID:       r.CheckID,
			Title:        r.Extra.Message,
			Description:  r.Extra.Message,
			CategoryRank: rank,
			CategoryName: model.CategoryName(rank),
			Severity:     sev,
			Confidence:   "HIGH",
			Status:       "open",
			Analyzer:     "semgrep",
			Location: model.LocationInfo{
				File:      rel,
				StartLine: maxInt(r.Start.Line, 1),
				EndLine:   maxInt(r.End.Line, 1),
			},
			Reachability: model.ReachabilityInfo{
				State:             "unknown",
				AuthGuardDetected: false,
				Entrypoint:        rel,
			},
			Evidence: model.EvidenceInfo{
				Snippet:        strings.TrimSpace(r.Extra.Lines),
				Redacted:       false,
				MatchedPattern: r.CheckID,
			},
			Remediation: model.RemediationInfo{
				Summary: r.Extra.Message,
				Steps:   []string{"Review the flagged code path and apply defensive input validation, escaping, or guardrails."},
				CWE:     r.Extra.Metadata.CWE,
				OWASP:   r.Extra.Metadata.OWASP,
			},
			Verification: model.VerificationInfo{
				CandidateForRuntimeCheck: false,
				SafeCheckType:            "code-review",
				Steps:                    []string{"Verify the fix with targeted unit tests and re-run Semgrep."},
			},
			Tags: []string{"semgrep"},
		})
	}
	return findings, nil
}

// GitleaksAdapter invokes a local `gitleaks` binary (when installed) and redacts any matched secrets.
type GitleaksAdapter struct {
	ConfigPath string
}

func NewGitleaks(configPath string) *GitleaksAdapter {
	return &GitleaksAdapter{ConfigPath: configPath}
}

func (g *GitleaksAdapter) Name() string { return "gitleaks" }

func (g *GitleaksAdapter) Run(ctx context.Context, sc engine.ScanContext) ([]model.Finding, error) {
	bin, err := exec.LookPath("gitleaks")
	if err != nil {
		return nil, nil
	}
	tmpFile, err := os.CreateTemp("", "turtle-ant-gitleaks-*.json")
	if err != nil {
		return nil, err
	}
	tmpPath := tmpFile.Name()
	_ = tmpFile.Close()
	defer os.Remove(tmpPath)

	args := []string{"detect", "--no-git", "--source", sc.RootPath, "--report-format", "json", "--report-path", tmpPath, "--exit-code", "0"}
	if strings.TrimSpace(g.ConfigPath) != "" {
		if _, statErr := os.Stat(g.ConfigPath); statErr == nil {
			args = append(args, "--config", g.ConfigPath)
		}
	}

	cmd := exec.CommandContext(ctx, bin, args...)
	_ = cmd.Run()

	data, err := os.ReadFile(tmpPath)
	if err != nil || len(bytes.TrimSpace(data)) == 0 {
		return nil, nil
	}
	return ParseGitleaksJSON(data, sc.RootPath)
}

func ParseGitleaksJSON(data []byte, rootPath string) ([]model.Finding, error) {
	var leaks []struct {
		Description string `json:"Description"`
		File        string `json:"File"`
		StartLine   int    `json:"StartLine"`
		EndLine     int    `json:"EndLine"`
		Match       string `json:"Match"`
		Secret      string `json:"Secret"`
		RuleID      string `json:"RuleID"`
	}
	if err := json.Unmarshal(data, &leaks); err != nil {
		return nil, fmt.Errorf("parse gitleaks json: %w", err)
	}

	findings := make([]model.Finding, 0, len(leaks))
	for _, l := range leaks {
		rel := relSlash(rootPath, l.File)
		redacted := secrets.RedactMatch(strings.TrimSpace(l.Match), l.Secret)
		findings = append(findings, model.Finding{
			RuleID:       "gitleaks:" + l.RuleID,
			Title:        "Secret Detected by Gitleaks: " + l.Description,
			Description:  l.Description,
			CategoryRank: 2,
			CategoryName: model.CategoryName(2),
			Severity:     model.SeverityCritical,
			Confidence:   "HIGH",
			Status:       "open",
			Analyzer:     "gitleaks",
			Location: model.LocationInfo{
				File:      rel,
				StartLine: maxInt(l.StartLine, 1),
				EndLine:   maxInt(l.EndLine, 1),
			},
			Reachability: model.ReachabilityInfo{
				State:             "internal_only",
				AuthGuardDetected: false,
				Entrypoint:        rel,
			},
			Evidence: model.EvidenceInfo{
				Snippet:        redacted,
				Redacted:       true,
				MatchedPattern: l.RuleID,
				Context:        "Secret value automatically redacted.",
			},
			Remediation: model.RemediationInfo{
				Summary: "Rotate the exposed credential and replace it with secret manager injection.",
				Steps:   []string{"Revoke exposed secret immediately.", "Move credential out of repository and into encrypted runtime secrets."},
				CWE:     []string{"CWE-798"},
				OWASP:   []string{"A05:2021-Security Misconfiguration"},
			},
			Verification: model.VerificationInfo{
				CandidateForRuntimeCheck: false,
				SafeCheckType:            "code-review",
				Steps:                    []string{"Re-run Gitleaks after secret removal to verify clean scan."},
			},
			Tags: []string{"gitleaks", "secrets"},
		})
	}
	return findings, nil
}

// OSVAdapter invokes a local `osv-scanner` binary (when installed) for lockfile CVE detection.
type OSVAdapter struct{}

func NewOSV() *OSVAdapter { return &OSVAdapter{} }

func (o *OSVAdapter) Name() string { return "osv-scanner" }

func (o *OSVAdapter) Run(ctx context.Context, sc engine.ScanContext) ([]model.Finding, error) {
	bin, err := exec.LookPath("osv-scanner")
	if err != nil {
		return nil, nil
	}
	cmd := exec.CommandContext(ctx, bin, "scan", "--format", "json", "-r", sc.RootPath)
	var stdout bytes.Buffer
	cmd.Stdout = &stdout
	_ = cmd.Run()

	if stdout.Len() == 0 {
		return nil, nil
	}
	return ParseOSVJSON(stdout.Bytes(), sc.RootPath)
}

func ParseOSVJSON(data []byte, rootPath string) ([]model.Finding, error) {
	var parsed struct {
		Results []struct {
			Source struct {
				Path string `json:"path"`
			} `json:"source"`
			Packages []struct {
				Package struct {
					Name      string `json:"name"`
					Version   string `json:"version"`
					Ecosystem string `json:"ecosystem"`
				} `json:"package"`
				Vulnerabilities []struct {
					ID      string `json:"id"`
					Summary string `json:"summary"`
				} `json:"vulnerabilities"`
			} `json:"packages"`
		} `json:"results"`
	}
	if err := json.Unmarshal(data, &parsed); err != nil {
		return nil, fmt.Errorf("parse osv-scanner json: %w", err)
	}

	var findings []model.Finding
	for _, res := range parsed.Results {
		rel := relSlash(rootPath, res.Source.Path)
		for _, pkg := range res.Packages {
			for _, vuln := range pkg.Vulnerabilities {
				summary := vuln.Summary
				if summary == "" {
					summary = fmt.Sprintf("Known vulnerability %s affecting %s@%s", vuln.ID, pkg.Package.Name, pkg.Package.Version)
				}
				findings = append(findings, model.Finding{
					RuleID:       "osv:" + vuln.ID,
					Title:        fmt.Sprintf("OSV Vulnerability %s in %s@%s", vuln.ID, pkg.Package.Name, pkg.Package.Version),
					Description:  summary,
					CategoryRank: 4,
					CategoryName: model.CategoryName(4),
					Severity:     model.SeverityHigh,
					Confidence:   "HIGH",
					Status:       "open",
					Analyzer:     "osv-scanner",
					Location: model.LocationInfo{
						File:    rel,
						Package: pkg.Package.Name,
						Version: pkg.Package.Version,
					},
					Reachability: model.ReachabilityInfo{
						State:             "internal_only",
						AuthGuardDetected: false,
						Entrypoint:        rel,
					},
					Evidence: model.EvidenceInfo{
						Snippet:        fmt.Sprintf("%s (%s) %s -> %s", pkg.Package.Name, pkg.Package.Ecosystem, pkg.Package.Version, vuln.ID),
						Redacted:       false,
						MatchedPattern: vuln.ID,
					},
					Remediation: model.RemediationInfo{
						Summary: fmt.Sprintf("Upgrade %s to a patched release that resolves %s.", pkg.Package.Name, vuln.ID),
						Steps:   []string{"Check OSV advisory for fixed version, bump dependency, and regenerate lockfile."},
						CWE:     []string{"CWE-1104"},
						OWASP:   []string{"A06:2021-Vulnerable and Outdated Components"},
					},
					Verification: model.VerificationInfo{
						CandidateForRuntimeCheck: false,
						SafeCheckType:            "dependency-audit",
						Steps:                    []string{"Re-run `osv-scanner` after updating dependencies."},
					},
					Tags: []string{"osv", "sca", "cve"},
				})
			}
		}
	}
	return findings, nil
}

func mapSemgrepSeverity(raw string) model.Severity {
	switch strings.ToUpper(strings.TrimSpace(raw)) {
	case "ERROR", "CRITICAL":
		return model.SeverityCritical
	case "WARNING", "HIGH":
		return model.SeverityHigh
	case "INFO", "LOW":
		return model.SeverityLow
	default:
		return model.SeverityMedium
	}
}

func relSlash(rootPath, p string) string {
	if p == "" {
		return ""
	}
	if rootPath != "" {
		if rel, err := filepath.Rel(rootPath, p); err == nil && !strings.HasPrefix(rel, "..") {
			return filepath.ToSlash(rel)
		}
	}
	return filepath.ToSlash(p)
}

func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}
