package scope

import (
	"strings"
	"testing"
)

func TestIsGitRepoURL(t *testing.T) {
	positives := []string{
		"https://github.com/itsZekiee/Turtle-Ant-Defender",
		"https://github.com/itsZekiee/Turtle-Ant-Defender.git",
		`"https://gitlab.com/org/project"`,
		"http://git.internal.local/team/app.git",
		"git@github.com:itsZekiee/Turtle-Ant-Defender.git",
		"ssh://git@github.com/itsZekiee/Turtle-Ant-Defender.git",
	}
	for _, u := range positives {
		if !IsGitRepoURL(u) {
			t.Errorf("IsGitRepoURL(%q) = false, want true", u)
		}
	}

	negatives := []string{
		".",
		`C:\Users\hp\IdeaProjects\app`,
		"/home/dev/project",
		"testdata/fixtures/vulnerable-app",
		"",
	}
	for _, p := range negatives {
		if IsGitRepoURL(p) {
			t.Errorf("IsGitRepoURL(%q) = true, want false", p)
		}
	}
}

func TestValidateGitRepoURL_SanitizesAndNormalizes(t *testing.T) {
	cloneURL, sanitized, name, err := ValidateGitRepoURL("https://user:supersecret@github.com/itsZekiee/Turtle-Ant-Defender/tree/main")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if name != "Turtle-Ant-Defender" {
		t.Errorf("repoName = %q, want %q", name, "Turtle-Ant-Defender")
	}
	if strings.Contains(sanitized, "supersecret") {
		t.Errorf("sanitized URL leaked credential: %q", sanitized)
	}
	if strings.Contains(cloneURL, "/tree/main") {
		t.Errorf("expected /tree/main suffix stripped from cloneURL, got %q", cloneURL)
	}

	_, sanitizedSSH, sshName, err := ValidateGitRepoURL("git@github.com:itsZekiee/Turtle-Ant-Defender.git")
	if err != nil {
		t.Fatalf("unexpected SSH error: %v", err)
	}
	if sshName != "Turtle-Ant-Defender" || sanitizedSSH != "git@github.com:itsZekiee/Turtle-Ant-Defender.git" {
		t.Errorf("unexpected SSH parse: name=%q sanitized=%q", sshName, sanitizedSSH)
	}
}

func TestValidateGitRepoURL_BlocksUnsafeInputs(t *testing.T) {
	blocked := []string{
		"",
		"--upload-pack=calc.exe",
		"file:///C:/Windows/System32",
		"ext::sh -c echo",
		"ftp://example.com/repo.git",
		"https://github.com/",
	}
	for _, raw := range blocked {
		if _, _, _, err := ValidateGitRepoURL(raw); err == nil {
			t.Errorf("expected ValidateGitRepoURL(%q) to fail, got nil", raw)
		}
	}
}
