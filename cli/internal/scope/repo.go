package scope

import (
	"bytes"
	"context"
	"fmt"
	"net/url"
	"os"
	"os/exec"
	"path"
	"runtime"
	"strings"
)

// ClonedRepo holds metadata and a cleanup function for a temporarily cloned Git repository.
type ClonedRepo struct {
	LocalPath    string
	SanitizedURL string
	RepoName     string
	Branch       string
	Commit       string
	Cleanup      func()
}

// IsGitRepoURL reports whether raw looks like a remote Git repository link
// (https://..., http://..., or SCP-style git@host:org/repo).
func IsGitRepoURL(raw string) bool {
	s := strings.TrimSpace(strings.Trim(raw, `"'`))
	if s == "" {
		return false
	}
	lower := strings.ToLower(s)
	if strings.HasPrefix(lower, "https://") || strings.HasPrefix(lower, "http://") || strings.HasPrefix(lower, "ssh://") {
		return true
	}
	if strings.HasPrefix(lower, "git@") && strings.Contains(s, ":") {
		return true
	}
	return false
}

// ValidateGitRepoURL enforces defensive safety guardrails on repository URLs before invoking git:
// - Blocks leading '-' option injection
// - Blocks dangerous protocols (file://, ext::, fd::, etc.)
// - Returns a credential-redacted display URL and inferred repository name.
func ValidateGitRepoURL(raw string) (cloneURL string, sanitizedURL string, repoName string, err error) {
	s := strings.TrimSpace(strings.Trim(raw, `"'`))
	if s == "" {
		return "", "", "", fmt.Errorf("repository URL cannot be empty")
	}
	if strings.HasPrefix(s, "-") {
		return "", "", "", fmt.Errorf("invalid repository URL %q: leading dash is disallowed", s)
	}
	lower := strings.ToLower(s)
	if strings.Contains(lower, "ext::") || strings.HasPrefix(lower, "file://") {
		return "", "", "", fmt.Errorf("blocked unsafe repository protocol in %q (only https, http, or ssh git remotes are allowed)", s)
	}

	// Support SCP-style SSH URLs: git@github.com:owner/repo.git
	if strings.HasPrefix(lower, "git@") && !strings.Contains(s, "://") {
		parts := strings.SplitN(s, ":", 2)
		if len(parts) != 2 || strings.TrimSpace(parts[1]) == "" {
			return "", "", "", fmt.Errorf("invalid SSH git repository URL %q", s)
		}
		host := strings.TrimPrefix(parts[0], "git@")
		if host == "" || strings.ContainsAny(host, " \t\r\n") {
			return "", "", "", fmt.Errorf("invalid SSH git host in %q", s)
		}
		name := extractRepoName(parts[1])
		return s, s, name, nil
	}

	parsed, err := url.Parse(s)
	if err != nil {
		return "", "", "", fmt.Errorf("parse repository URL %q: %w", s, err)
	}
	switch strings.ToLower(parsed.Scheme) {
	case "https", "http", "ssh":
	default:
		return "", "", "", fmt.Errorf("unsupported repository scheme %q (use https://, http://, or ssh://)", parsed.Scheme)
	}
	if strings.TrimSpace(parsed.Host) == "" {
		return "", "", "", fmt.Errorf("repository URL %q is missing a hostname", s)
	}
	if strings.Trim(parsed.Path, "/") == "" {
		return "", "", "", fmt.Errorf("repository URL %q is missing a repository path", s)
	}

	// Normalize common GitHub/GitLab browser links like /owner/repo/tree/main -> /owner/repo
	cleanPath := parsed.Path
	if idx := strings.Index(cleanPath, "/tree/"); idx > 0 {
		cleanPath = cleanPath[:idx]
		parsed.Path = cleanPath
		parsed.RawQuery = ""
		parsed.Fragment = ""
		s = parsed.String()
	} else if idx := strings.Index(cleanPath, "/blob/"); idx > 0 {
		cleanPath = cleanPath[:idx]
		parsed.Path = cleanPath
		parsed.RawQuery = ""
		parsed.Fragment = ""
		s = parsed.String()
	}

	// Redact any embedded credentials before returning sanitizedURL for logs/reports.
	redacted := *parsed
	if redacted.User != nil {
		redacted.User = url.User("[REDACTED]")
	}
	redacted.RawQuery = ""
	redacted.Fragment = ""

	name := extractRepoName(parsed.Path)
	return s, redacted.String(), name, nil
}

func extractRepoName(repoPath string) string {
	cleaned := strings.TrimRight(strings.TrimSpace(repoPath), "/")
	base := path.Base(cleaned)
	base = strings.TrimSuffix(base, ".git")
	if base == "" || base == "." || base == "/" {
		return "remote-repository"
	}
	return base
}

// CloneGitRepo performs a hardened shallow clone of an authorized Git repository into a
// temporary directory with hooks disabled, symlinks disabled, and file protocol blocked.
func CloneGitRepo(ctx context.Context, rawURL, branch string) (*ClonedRepo, error) {
	cloneURL, sanitizedURL, repoName, err := ValidateGitRepoURL(rawURL)
	if err != nil {
		return nil, err
	}

	gitBin, err := exec.LookPath("git")
	if err != nil {
		return nil, fmt.Errorf("git executable not found in PATH (install Git to scan repository URLs): %w", err)
	}

	tmpDir, err := os.MkdirTemp("", "turtle-ant-repo-*")
	if err != nil {
		return nil, fmt.Errorf("create temporary clone directory: %w", err)
	}
	cleanup := func() {
		_ = os.RemoveAll(tmpDir)
	}

	nullDevice := "/dev/null"
	if runtime.GOOS == "windows" {
		nullDevice = "NUL"
	}

	args := []string{
		"-c", "core.hooksPath=" + nullDevice,
		"-c", "core.symlinks=false",
		"-c", "protocol.file.allow=never",
		"clone",
		"--depth", "1",
		"--single-branch",
		"--no-tags",
	}
	if b := strings.TrimSpace(branch); b != "" {
		if strings.HasPrefix(b, "-") {
			cleanup()
			return nil, fmt.Errorf("invalid branch/ref %q", b)
		}
		args = append(args, "--branch", b)
	}
	args = append(args, "--", cloneURL, tmpDir)

	cmd := exec.CommandContext(ctx, gitBin, args...)
	cmd.Env = append(os.Environ(), "GIT_TERMINAL_PROMPT=0")
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		cleanup()
		msg := strings.TrimSpace(stderr.String())
		if msg == "" {
			msg = err.Error()
		}
		// Never echo raw cloneURL in case it contained an embedded token.
		msg = strings.ReplaceAll(msg, cloneURL, sanitizedURL)
		return nil, fmt.Errorf("failed to clone repository %s: %s", sanitizedURL, msg)
	}

	commit := runGitMetadata(ctx, gitBin, tmpDir, "rev-parse", "--short=12", "HEAD")
	resolvedBranch := runGitMetadata(ctx, gitBin, tmpDir, "rev-parse", "--abbrev-ref", "HEAD")
	if resolvedBranch == "" && branch != "" {
		resolvedBranch = strings.TrimSpace(branch)
	}

	return &ClonedRepo{
		LocalPath:    tmpDir,
		SanitizedURL: sanitizedURL,
		RepoName:     repoName,
		Branch:       resolvedBranch,
		Commit:       commit,
		Cleanup:      cleanup,
	}, nil
}

func runGitMetadata(ctx context.Context, gitBin, dir string, args ...string) string {
	full := append([]string{"-C", dir}, args...)
	cmd := exec.CommandContext(ctx, gitBin, full...)
	out, err := cmd.Output()
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(out))
}
