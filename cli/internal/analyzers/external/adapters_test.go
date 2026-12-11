package external

import (
	"strings"
	"testing"
)

func TestParseSemgrepJSON(t *testing.T) {
	payload := `{
  "results": [
    {
      "check_id": "tad-cat3-js-innerhtml-sink",
      "path": "/repo/src/ui.ts",
      "start": {"line": 12},
      "end": {"line": 12},
      "extra": {
        "message": "Potential DOM XSS sink",
        "severity": "WARNING",
        "lines": "el.innerHTML = val;",
        "metadata": {
          "category_rank": 3,
          "cwe": ["CWE-79"]
        }
      }
    }
  ]
}`
	got, err := ParseSemgrepJSON([]byte(payload), "/repo")
	if err != nil {
		t.Fatalf("ParseSemgrepJSON failed: %v", err)
	}
	if len(got) != 1 || got[0].CategoryRank != 3 || got[0].Analyzer != "semgrep" {
		t.Fatalf("unexpected semgrep finding: %+v", got)
	}
}

func TestParseGitleaksJSON_RedactsSecret(t *testing.T) {
	fakeVal := "demo-secret-value-1234567890"
	payload := `[{
  "Description": "Generic API Key",
  "File": "/repo/config.yaml",
  "StartLine": 4,
  "EndLine": 4,
  "Match": "api_key: ` + fakeVal + `",
  "Secret": "` + fakeVal + `",
  "RuleID": "generic-api-key"
}]`
	got, err := ParseGitleaksJSON([]byte(payload), "/repo")
	if err != nil {
		t.Fatalf("ParseGitleaksJSON failed: %v", err)
	}
	if len(got) != 1 || !got[0].Evidence.Redacted || strings.Contains(got[0].Evidence.Snippet, fakeVal) {
		t.Fatalf("expected redacted gitleaks finding, got: %+v", got)
	}
}

func TestParseOSVJSON(t *testing.T) {
	payload := `{
  "results": [{
    "source": {"path": "/repo/package-lock.json"},
    "packages": [{
      "package": {"name": "lodash", "version": "4.17.19", "ecosystem": "npm"},
      "vulnerabilities": [{"id": "GHSA-35jh-r3h4-6jhm", "summary": "Command Injection in lodash"}]
    }]
  }]
}`
	got, err := ParseOSVJSON([]byte(payload), "/repo")
	if err != nil {
		t.Fatalf("ParseOSVJSON failed: %v", err)
	}
	if len(got) != 1 || got[0].CategoryRank != 4 || got[0].Location.Package != "lodash" {
		t.Fatalf("unexpected osv finding: %+v", got)
	}
}
