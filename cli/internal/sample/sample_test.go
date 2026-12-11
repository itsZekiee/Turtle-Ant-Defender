package sample

import (
	"testing"

	"github.com/itsZekiee/Turtle-Ant-Defender/cli/internal/report"
)

func TestGenerateReport_CoversAllTenCategories(t *testing.T) {
	r := GenerateReport()
	if !r.Scope.DefensiveOnly {
		t.Fatal("sample report must set defensive_only=true")
	}
	if r.Summary.TotalFindings != 10 {
		t.Fatalf("expected 10 sample findings, got %d", r.Summary.TotalFindings)
	}
	seenCats := make(map[int]bool, 10)
	for _, f := range r.Findings {
		if f.Fingerprint == "" || f.ID == "" {
			t.Fatalf("finding missing id/fingerprint: %+v", f)
		}
		seenCats[f.CategoryRank] = true
		if f.CategoryRank == 2 && !f.Evidence.Redacted {
			t.Fatal("category 2 secret evidence must be marked redacted=true")
		}
	}
	for rank := 1; rank <= 10; rank++ {
		if !seenCats[rank] {
			t.Fatalf("missing sample finding for category rank %d", rank)
		}
	}

	vc := report.BuildVerificationCandidates(r)
	if !vc.DefensiveOnly || len(vc.Candidates) == 0 {
		t.Fatalf("expected defensive verification candidates, got %+v", vc)
	}
}
