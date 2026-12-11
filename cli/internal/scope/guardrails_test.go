package scope

import (
	"os"
	"path/filepath"
	"testing"
)

func TestValidateAuthorizedURL_AllowsLoopback(t *testing.T) {
	u, err := ValidateAuthorizedURL("http://127.0.0.1:3000/api", nil)
	if err != nil {
		t.Fatalf("expected loopback URL to be allowed, got err: %v", err)
	}
	if u == nil || u.Hostname() != "127.0.0.1" {
		t.Fatalf("unexpected parsed URL: %+v", u)
	}
}

func TestValidateAuthorizedURL_BlocksUnauthorizedExternalHost(t *testing.T) {
	_, err := ValidateAuthorizedURL("https://example.com/api", nil)
	if err == nil {
		t.Fatal("expected unauthorized external host to be blocked by scope guardrail")
	}
}

func TestValidateAuthorizedURL_AllowsExplicitlyAuthorizedHost(t *testing.T) {
	u, err := ValidateAuthorizedURL("https://staging.internal.example/api", []string{"staging.internal.example"})
	if err != nil {
		t.Fatalf("expected explicitly authorized host to pass, got err: %v", err)
	}
	if u.Hostname() != "staging.internal.example" {
		t.Fatalf("unexpected hostname: %s", u.Hostname())
	}
}

func TestDiscoverFiles_SkipsExcludedDirs(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "node_modules", "pkg"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(dir, "src"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "node_modules", "pkg", "index.js"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	appFile := filepath.Join(dir, "src", "app.ts")
	if err := os.WriteFile(appFile, []byte("export const ok = true;"), 0o600); err != nil {
		t.Fatal(err)
	}

	files, err := DiscoverFiles(Config{RootPath: dir})
	if err != nil {
		t.Fatalf("discover failed: %v", err)
	}
	if len(files) != 1 || files[0] != appFile {
		t.Fatalf("expected only %s, got %v", appFile, files)
	}
}
