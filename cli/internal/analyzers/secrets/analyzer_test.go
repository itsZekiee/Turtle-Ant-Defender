package secrets

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/itsZekiee/Turtle-Ant-Defender/cli/internal/engine"
)

func TestSecretsAnalyzer_DetectsAndRedactsSecrets(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "secrets.env")

	// Assemble synthetic test patterns dynamically so test code never embeds raw provider literals.
	fakeAWS := "AKIA" + "0123456789ABCDEF"
	fakeGH := "ghp_" + "1234567890abcdefghij1234567890"
	fakePEM := "-----BEGIN RSA " + "PRIVATE KEY-----"
	fakeJWT := "supersecretjwtsigningvalue99"
	placeholder := "api_key = \"REPLACE_WITH_REAL_KEY\""

	content := strings.Join([]string{
		"AWS_KEY=" + fakeAWS,
		"GH_TOKEN=" + fakeGH,
		fakePEM,
		"jwt_secret = \"" + fakeJWT + "\"",
		placeholder,
	}, "\n")

	if err := os.WriteFile(cfgPath, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}

	findings, err := New().Run(context.Background(), engine.ScanContext{
		RootPath: dir,
		Files:    []string{cfgPath},
	})
	if err != nil {
		t.Fatalf("secrets analyzer failed: %v", err)
	}

	seenRules := make(map[string]bool)
	for _, f := range findings {
		seenRules[f.RuleID] = true
		if !f.Evidence.Redacted {
			t.Errorf("finding %s must have Evidence.Redacted=true", f.RuleID)
		}
		for _, rawSecret := range []string{fakeAWS, fakeGH, fakeJWT} {
			if strings.Contains(f.Evidence.Snippet, rawSecret) {
				t.Errorf("raw secret leaked in snippet for %s: %s", f.RuleID, f.Evidence.Snippet)
			}
		}
	}

	for _, expected := range []string{"TAD-SEC-201", "TAD-SEC-202", "TAD-SEC-203", "TAD-CRYPTO-904"} {
		if !seenRules[expected] {
			t.Errorf("expected rule %s to trigger, seen: %v", expected, seenRules)
		}
	}
}
