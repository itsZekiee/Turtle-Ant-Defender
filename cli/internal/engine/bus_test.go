package engine

import (
	"testing"

	"github.com/itsZekiee/Turtle-Ant-Defender/cli/internal/model"
	"github.com/itsZekiee/Turtle-Ant-Defender/cli/internal/scope"
)

func TestDeduplicateAndNormalize_RemovesDuplicatesAndAppliesBaseline(t *testing.T) {
	f1 := model.Finding{
		RuleID:       "TAD-INJ-003",
		Title:        "SQL Injection",
		Description:  "Test finding",
		CategoryRank: 3,
		Severity:     model.SeverityHigh,
		Confidence:   "HIGH",
		Analyzer:     "static-ast",
		Location:     model.LocationInfo{File: "src/repo.ts", StartLine: 10},
		Evidence:     model.EvidenceInfo{Snippet: "db.query(sql)", MatchedPattern: "raw-sql"},
	}
	f1Dup := f1
	f1Dup.Severity = model.SeverityCritical // Higher severity should win on duplicate fingerprint.

	fp := model.ComputeFingerprint(f1)
	baseline := map[string]scope.BaselineEntry{
		fp: {Fingerprint: fp, Reason: "Accepted in staging fixture", ApprovedBy: "sec-team"},
	}

	got := DeduplicateAndNormalize([]model.Finding{f1, f1Dup}, baseline)
	if len(got) != 1 {
		t.Fatalf("expected 1 deduplicated finding, got %d", len(got))
	}
	if got[0].Severity != model.SeverityCritical {
		t.Fatalf("expected CRITICAL severity to take precedence, got %s", got[0].Severity)
	}
	if got[0].Status != "baselined" {
		t.Fatalf("expected finding status to be baselined, got %s", got[0].Status)
	}
	if got[0].CategoryName != model.CategoryName(3) {
		t.Fatalf("expected canonical category name, got %q", got[0].CategoryName)
	}
}

func TestShouldFailCI_IgnoresBaselinedFindings(t *testing.T) {
	r := BuildReport(model.Report{
		Findings: []model.Finding{
			{
				ID:           "TAD-01-aaaa1111",
				Fingerprint:  "aaaa1111bbbb2222cccc3333dddd4444",
				CategoryRank: 1,
				Severity:     model.SeverityCritical,
				Status:       "baselined",
			},
			{
				ID:           "TAD-09-eeee5555",
				Fingerprint:  "eeee5555ffff66667777888899990000",
				CategoryRank: 9,
				Severity:     model.SeverityMedium,
				Status:       "open",
			},
		},
	})

	if ShouldFailCI(r, model.SeverityHigh) {
		t.Fatal("expected CI gate NOT to fail when only open finding is MEDIUM and threshold is HIGH")
	}
	if !ShouldFailCI(r, model.SeverityMedium) {
		t.Fatal("expected CI gate to fail when open finding is MEDIUM and threshold is MEDIUM")
	}
}
