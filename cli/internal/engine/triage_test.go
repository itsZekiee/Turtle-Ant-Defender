package engine

import (
	"strings"
	"testing"

	"github.com/itsZekiee/Turtle-Ant-Defender/cli/internal/model"
)

func TestCorrelateStaticAndRuntime_BoostsConfidenceAndReachability(t *testing.T) {
	input := []model.Finding{
		{
			RuleID:       "TAD-CFG-205",
			CategoryRank: 2,
			Severity:     model.SeverityHigh,
			Confidence:   "MEDIUM",
			Analyzer:     "config-audit",
			Location:     model.LocationInfo{File: "config/gateway.yaml", StartLine: 10},
			Reachability: model.ReachabilityInfo{State: "internal_only"},
		},
		{
			RuleID:       "TAD-RT-203",
			CategoryRank: 2,
			Severity:     model.SeverityHigh,
			Confidence:   "HIGH",
			Analyzer:     "runtime-http",
			Location:     model.LocationInfo{Endpoint: "/", Method: "OPTIONS"},
			Reachability: model.ReachabilityInfo{State: "public"},
		},
	}

	got := CorrelateStaticAndRuntime(input)
	if got[0].Confidence != "HIGH" {
		t.Fatalf("expected correlated static finding confidence=HIGH, got %s", got[0].Confidence)
	}
	if got[0].Reachability.State != "public" {
		t.Fatalf("expected correlated static finding reachability=public, got %s", got[0].Reachability.State)
	}
	if !strings.Contains(got[0].Reachability.Notes, "runtime-http") {
		t.Fatalf("expected runtime correlation note, got %q", got[0].Reachability.Notes)
	}
}

func TestDeduplicateAndNormalize_PrioritizesPublicUnauthenticatedFindings(t *testing.T) {
	findings := []model.Finding{
		{
			RuleID:       "R-INTERNAL",
			CategoryRank: 2,
			Severity:     model.SeverityHigh,
			Confidence:   "HIGH",
			Location:     model.LocationInfo{File: "a.ts", StartLine: 1},
			Reachability: model.ReachabilityInfo{State: "internal_only", AuthGuardDetected: true},
		},
		{
			RuleID:       "R-PUBLIC-NOAUTH",
			CategoryRank: 5,
			Severity:     model.SeverityHigh,
			Confidence:   "HIGH",
			Location:     model.LocationInfo{File: "z.ts", StartLine: 99},
			Reachability: model.ReachabilityInfo{State: "public", AuthGuardDetected: false},
		},
	}

	sorted := DeduplicateAndNormalize(findings, nil)
	if len(sorted) != 2 {
		t.Fatalf("expected 2 findings, got %d", len(sorted))
	}
	if sorted[0].RuleID != "R-PUBLIC-NOAUTH" {
		t.Fatalf("expected public unguarded finding first, got %s", sorted[0].RuleID)
	}
}
