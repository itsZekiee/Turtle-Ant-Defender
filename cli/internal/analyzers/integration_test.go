package analyzers_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"

	"github.com/itsZekiee/Turtle-Ant-Defender/cli/internal/analyzers/configaudit"
	"github.com/itsZekiee/Turtle-Ant-Defender/cli/internal/analyzers/runtimehttp"
	"github.com/itsZekiee/Turtle-Ant-Defender/cli/internal/analyzers/secrets"
	"github.com/itsZekiee/Turtle-Ant-Defender/cli/internal/analyzers/static"
	"github.com/itsZekiee/Turtle-Ant-Defender/cli/internal/analyzers/supplychain"
	"github.com/itsZekiee/Turtle-Ant-Defender/cli/internal/analyzers/workflow"
	"github.com/itsZekiee/Turtle-Ant-Defender/cli/internal/engine"
	"github.com/itsZekiee/Turtle-Ant-Defender/cli/internal/model"
	"github.com/itsZekiee/Turtle-Ant-Defender/cli/internal/report"
)

func TestPhase3HybridOrchestrator_CoversAllTenCategoriesAndVerificationCandidates(t *testing.T) {
	fixtureRoot := filepath.Join("..", "..", "testdata", "fixtures", "vulnerable-app")

	// Safe loopback httptest server exercising Phase 3 runtime-http probes.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if origin := r.Header.Get("Origin"); origin != "" {
			w.Header().Set("Access-Control-Allow-Origin", origin)
			w.Header().Set("Access-Control-Allow-Credentials", "true")
		}
		http.SetCookie(w, &http.Cookie{
			Name:     "sid",
			Value:    "synthetic-cookie-token",
			HttpOnly: false,
			Secure:   false,
		})
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()

	orch := engine.NewOrchestrator(
		static.New(),
		secrets.New(),
		configaudit.New(),
		supplychain.New(),
		workflow.New(),
		runtimehttp.New(runtimehttp.Options{ProbeRateLimit: true, Client: srv.Client()}),
	)

	rep, err := orch.Run(context.Background(), engine.RunOptions{
		TargetName: "vulnerable-app-hybrid-fixture",
		RootPath:   fixtureRoot,
		BaseURL:    srv.URL,
		Mode:       "defensive-hybrid",
		ScanID:     "test-phase3-all-10",
	})
	if err != nil {
		t.Fatalf("orchestrator run failed: %v", err)
	}

	if !rep.Scope.DefensiveOnly {
		t.Fatal("report must enforce defensive_only=true")
	}
	if rep.Summary.TotalFindings == 0 {
		t.Fatal("expected findings from vulnerable-app fixture")
	}

	// Phase 3 achieves full coverage across ALL 10 priority-ranked categories (1 through 10).
	for rank := 1; rank <= 10; rank++ {
		count := 0
		for _, f := range rep.Findings {
			if f.CategoryRank == rank {
				count++
			}
		}
		if count == 0 {
			t.Errorf("expected at least 1 finding in Category #%d (%s)", rank, model.CategoryName(rank))
		}
	}

	// Verify secret findings are always redacted.
	for _, f := range rep.Findings {
		if f.Analyzer == "secrets-scanner" && !f.Evidence.Redacted {
			t.Errorf("secret finding %s must be redacted", f.ID)
		}
	}

	// Verify enriched verification_candidates.json output.
	vc := report.BuildVerificationCandidates(rep)
	if !vc.DefensiveOnly || len(vc.Candidates) == 0 {
		t.Fatalf("expected defensive verification candidates, got %+v", vc)
	}

	if !engine.ShouldFailCI(rep, model.SeverityCritical) {
		t.Error("expected vulnerable fixture to trigger CRITICAL CI gate")
	}
}
