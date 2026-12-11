package configaudit

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/itsZekiee/Turtle-Ant-Defender/cli/internal/engine"
)

func TestConfigAuditAnalyzer_DetectsMisconfigurationsAndWeakTLS(t *testing.T) {
	dir := t.TempDir()
	yamlPath := filepath.Join(dir, "gateway.yaml")
	yamlContent := `
DEBUG: true
cors:
  allow_origin: "*"
storage:
  acl = "public-read-write"
`
	if err := os.WriteFile(yamlPath, []byte(yamlContent), 0o600); err != nil {
		t.Fatal(err)
	}

	nginxPath := filepath.Join(dir, "nginx.conf")
	nginxContent := "ssl_protocols TLSv1 TLSv1.1 TLSv1.2;\n"
	if err := os.WriteFile(nginxPath, []byte(nginxContent), 0o600); err != nil {
		t.Fatal(err)
	}

	dockerPath := filepath.Join(dir, "Dockerfile")
	dockerContent := "FROM node:20\nUSER root\n"
	if err := os.WriteFile(dockerPath, []byte(dockerContent), 0o600); err != nil {
		t.Fatal(err)
	}

	findings, err := New().Run(context.Background(), engine.ScanContext{
		RootPath: dir,
		Files:    []string{yamlPath, nginxPath, dockerPath},
	})
	if err != nil {
		t.Fatalf("configaudit failed: %v", err)
	}

	seen := make(map[string]bool)
	for _, f := range findings {
		seen[f.RuleID] = true
	}

	for _, expected := range []string{"TAD-CFG-205", "TAD-CFG-206", "TAD-CFG-207", "TAD-CFG-905"} {
		if !seen[expected] {
			t.Errorf("expected rule %s to trigger, seen: %v", expected, seen)
		}
	}
}
