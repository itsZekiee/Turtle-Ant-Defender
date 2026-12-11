package analyzers_test

import (
	"context"
	"path/filepath"
	"testing"

	"github.com/itsZekiee/Turtle-Ant-Defender/cli/internal/analyzers/configaudit"
	"github.com/itsZekiee/Turtle-Ant-Defender/cli/internal/analyzers/secrets"
	"github.com/itsZekiee/Turtle-Ant-Defender/cli/internal/analyzers/static"
	"github.com/itsZekiee/Turtle-Ant-Defender/cli/internal/analyzers/supplychain"
	"github.com/itsZekiee/Turtle-Ant-Defender/cli/internal/engine"
	"github.com/itsZekiee/Turtle-Ant-Defender/cli/internal/model"
)

func TestPhase2Orchestrator_VulnerableAppFixtureCoversAllPhase2Categories(t *testing.T) {
	fixtureRoot := filepath.Join("..", "..", "testdata", "fixtures", "vulnerable-app")

	orch := engine.NewOrchestrator(
		static.New(),
		secrets.New(),
		configaudit.New(),
		supplychain.New(),
	)

	report, err := orch.Run(context.Background(), engine.RunOptions{
		TargetName: "vulnerable-app-fixture",
		RootPath:   fixtureRoot,
		Mode:       "defensive-static",
		ScanID:     "test-phase2-fixture",
	})
	if err != nil {
		t.Fatalf("orchestrator run failed: %v", err)
	}

	if !report.Scope.DefensiveOnly {
		t.Fatal("report must enforce defensive_only=true")
	}
	if report.Summary.TotalFindings == 0 {
		t.Fatal("expected findings from vulnerable-app fixture")
	}

	// Phase 2 covers Categories 1, 2, 3, 4, 5, 9, and 10.
	expectedCategories := []int{1, 2, 3, 4, 5, 9, 10}
	for _, rank := range expectedCategories {
		count := 0
		for _, f := range report.Findings {
			if f.CategoryRank == rank {
				count++
			}
		}
		if count == 0 {
			t.Errorf("expected at least 1 finding in Category #%d (%s)", rank, model.CategoryName(rank))
		}
	}

	// Verify secret findings are always redacted.
	for _, f := range report.Findings {
		if f.Analyzer == "secrets-scanner" && !f.Evidence.Redacted {
			t.Errorf("secret finding %s must be redacted", f.ID)
		}
	}

	if !engine.ShouldFailCI(report, model.SeverityCritical) {
		t.Error("expected vulnerable fixture to trigger CRITICAL CI gate")
	}
}
