package report

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/itsZekiee/Turtle-Ant-Defender/cli/internal/model"
)

// WriteJSON serializes a Report to a formatted JSON file conforming to schemas/finding.schema.json.
func WriteJSON(r model.Report, outputPath string) error {
	if err := ensureParentDir(outputPath); err != nil {
		return err
	}
	data, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal report json: %w", err)
	}
	data = append(data, '\n')
	if err := os.WriteFile(outputPath, data, 0o600); err != nil {
		return fmt.Errorf("write report json %q: %w", outputPath, err)
	}
	return nil
}

// WriteVerificationCandidates exports safe, non-destructive verification candidates for open findings.
func WriteVerificationCandidates(r model.Report, outputPath string) error {
	if err := ensureParentDir(outputPath); err != nil {
		return err
	}
	vc := BuildVerificationCandidates(r)
	data, err := json.MarshalIndent(vc, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal verification candidates: %w", err)
	}
	data = append(data, '\n')
	if err := os.WriteFile(outputPath, data, 0o600); err != nil {
		return fmt.Errorf("write verification candidates %q: %w", outputPath, err)
	}
	return nil
}

func BuildVerificationCandidates(r model.Report) model.VerificationCandidatesReport {
	candidates := make([]model.VerificationCandidate, 0)
	for _, f := range r.Findings {
		if f.Status == "baselined" || f.Status == "suppressed" || f.Status == "resolved" {
			continue
		}
		if !f.Verification.CandidateForRuntimeCheck {
			continue
		}
		targetHint := f.Location.Endpoint
		if targetHint == "" {
			targetHint = f.Location.File
		}
		candidates = append(candidates, model.VerificationCandidate{
			FindingID:               f.ID,
			Fingerprint:             f.Fingerprint,
			CategoryRank:            f.CategoryRank,
			Severity:                f.Severity,
			SafeCheckType:           f.Verification.SafeCheckType,
			TargetHint:              targetHint,
			NonDestructiveRationale: "Defensive verification check only; inspects headers, auth guards, or staging test fixtures without destructive or offensive payloads.",
			Steps:                   f.Verification.Steps,
		})
	}
	return model.VerificationCandidatesReport{
		SchemaVersion: model.SchemaVersion,
		ScanID:        r.ScanID,
		GeneratedAt:   r.GeneratedAt,
		DefensiveOnly: true,
		Candidates:    candidates,
	}
}

// WriteMarkdown renders a concise, developer-actionable Markdown diagnostic report.
func WriteMarkdown(r model.Report, outputPath string) error {
	if err := ensureParentDir(outputPath); err != nil {
		return err
	}
	md := RenderMarkdown(r)
	if err := os.WriteFile(outputPath, []byte(md), 0o600); err != nil {
		return fmt.Errorf("write markdown report %q: %w", outputPath, err)
	}
	return nil
}

func RenderMarkdown(r model.Report) string {
	var b strings.Builder

	fmt.Fprintf(&b, "# Turtle Ant - Defender Diagnostic Report\n\n")
	fmt.Fprintf(&b, "- **Scan ID:** `%s`\n", r.ScanID)
	fmt.Fprintf(&b, "- **Generated At:** `%s`\n", r.GeneratedAt)
	fmt.Fprintf(&b, "- **Target:** `%s` (`%s`)\n", r.Target.Name, r.Target.RootPath)
	fmt.Fprintf(&b, "- **Mode:** `%s` (Defensive-Only: `%t`)\n\n", r.Tool.Mode, r.Scope.DefensiveOnly)

	fmt.Fprintf(&b, "## Executive Summary\n\n")
	fmt.Fprintf(&b, "| Metric | Count |\n|---|---:|\n")
	fmt.Fprintf(&b, "| Total Findings | %d |\n", r.Summary.TotalFindings)
	fmt.Fprintf(&b, "| Open Findings | %d |\n", r.Summary.OpenFindings)
	fmt.Fprintf(&b, "| Suppressed / Baselined | %d |\n", r.Summary.SuppressedFindings)
	fmt.Fprintf(&b, "| Safe Verification Candidates | %d |\n\n", r.Summary.VerificationCandidatesCount)

	fmt.Fprintf(&b, "### By Severity\n\n")
	fmt.Fprintf(&b, "| Severity | Count |\n|---|---:|\n")
	for _, sev := range []string{"CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"} {
		fmt.Fprintf(&b, "| %s | %d |\n", sev, r.Summary.BySeverity[sev])
	}
	fmt.Fprintf(&b, "\n### By Priority Category Rank (1-10)\n\n")
	fmt.Fprintf(&b, "| Rank | Category | Findings |\n|---:|---|---:|\n")
	for rank := 1; rank <= 10; rank++ {
		count := r.Summary.ByCategoryRank[fmt.Sprintf("%d", rank)]
		fmt.Fprintf(&b, "| #%d | %s | %d |\n", rank, model.CategoryName(rank), count)
	}

	fmt.Fprintf(&b, "\n## Detailed Findings\n\n")
	if len(r.Findings) == 0 {
		fmt.Fprintf(&b, "_No findings detected._\n")
		return b.String()
	}

	for _, f := range r.Findings {
		fmt.Fprintf(&b, "### [%s] #%d %s (`%s`)\n\n", f.Severity, f.CategoryRank, f.Title, f.ID)
		fmt.Fprintf(&b, "- **Category:** #%d — %s\n", f.CategoryRank, f.CategoryName)
		fmt.Fprintf(&b, "- **Rule / Analyzer:** `%s` via `%s` (Confidence: `%s`, Status: `%s`)\n", f.RuleID, f.Analyzer, f.Confidence, f.Status)
		if f.Location.File != "" {
			fmt.Fprintf(&b, "- **Location:** `%s:%d`", f.Location.File, f.Location.StartLine)
			if f.Location.Endpoint != "" {
				fmt.Fprintf(&b, " (`%s %s`)", f.Location.Method, f.Location.Endpoint)
			}
			fmt.Fprintf(&b, "\n")
		} else if f.Location.Endpoint != "" {
			fmt.Fprintf(&b, "- **Endpoint:** `%s %s`\n", f.Location.Method, f.Location.Endpoint)
		}
		fmt.Fprintf(&b, "- **Reachability:** `%s` (Auth Guard Detected: `%t`)\n", f.Reachability.State, f.Reachability.AuthGuardDetected)
		fmt.Fprintf(&b, "- **Fingerprint:** `%s`\n\n", f.Fingerprint)

		fmt.Fprintf(&b, "%s\n\n", f.Description)
		fmt.Fprintf(&b, "**Evidence** (redacted=%t):\n```text\n%s\n```\n\n", f.Evidence.Redacted, f.Evidence.Snippet)

		fmt.Fprintf(&b, "**Remediation:** %s\n", f.Remediation.Summary)
		for _, step := range f.Remediation.Steps {
			fmt.Fprintf(&b, "- %s\n", step)
		}
		if len(f.Verification.Steps) > 0 {
			fmt.Fprintf(&b, "\n**Safe Verification (`%s`):**\n", f.Verification.SafeCheckType)
			for _, step := range f.Verification.Steps {
				fmt.Fprintf(&b, "- %s\n", step)
			}
		}
		fmt.Fprintf(&b, "\n---\n\n")
	}

	return b.String()
}

func ensureParentDir(path string) error {
	dir := filepath.Dir(path)
	if dir == "" || dir == "." {
		return nil
	}
	return os.MkdirAll(dir, 0o755)
}
