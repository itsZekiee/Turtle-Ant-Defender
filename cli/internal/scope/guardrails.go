package scope

import (
	"encoding/json"
	"fmt"
	"io/fs"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strings"
)

// DefaultExcludedDirs prevents scanning dependency caches, build artifacts, and VCS internals.
var DefaultExcludedDirs = map[string]bool{
	".git":         true,
	"node_modules": true,
	"vendor":       true,
	"dist":         true,
	"build":        true,
	".next":        true,
	".venv":        true,
	"__pycache__":  true,
	"target":       true,
}

// BaselineFile defines fingerprints that have been explicitly accepted or baselined by developers.
type BaselineFile struct {
	SchemaVersion string          `json:"schema_version"`
	Entries       []BaselineEntry `json:"entries"`
}

type BaselineEntry struct {
	Fingerprint string `json:"fingerprint"`
	RuleID      string `json:"rule_id,omitempty"`
	Reason      string `json:"reason"`
	ApprovedBy  string `json:"approved_by,omitempty"`
	ExpiresAt   string `json:"expires_at,omitempty"`
}

// Config encapsulates defensive-only scope guardrails for a scan run.
type Config struct {
	RootPath        string
	BaseURL         string
	AuthorizedHosts []string
	ExcludedPaths   []string
	BaselinePath    string
	MaxFileSizeKB   int64
}

// ValidateTargetPath verifies the scan root exists and resolves cleanly.
func ValidateTargetPath(root string) (string, error) {
	if strings.TrimSpace(root) == "" {
		return "", fmt.Errorf("target path cannot be empty")
	}
	abs, err := filepath.Abs(root)
	if err != nil {
		return "", fmt.Errorf("resolve target path: %w", err)
	}
	info, err := os.Stat(abs)
	if err != nil {
		return "", fmt.Errorf("stat target path %q: %w", abs, err)
	}
	if !info.IsDir() {
		return "", fmt.Errorf("target path %q must be a directory", abs)
	}
	return abs, nil
}

// ValidateAuthorizedURL enforces defensive scope guardrails for any runtime diagnostic URL.
// Only loopback/localhost URLs or hosts explicitly listed in authorizedHosts are permitted.
func ValidateAuthorizedURL(rawURL string, authorizedHosts []string) (*url.URL, error) {
	if strings.TrimSpace(rawURL) == "" {
		return nil, nil
	}
	parsed, err := url.Parse(rawURL)
	if err != nil {
		return nil, fmt.Errorf("invalid target URL %q: %w", rawURL, err)
	}
	if parsed.Scheme != "http" && parsed.Scheme != "https" {
		return nil, fmt.Errorf("unsupported URL scheme %q (only http/https allowed)", parsed.Scheme)
	}
	host := strings.ToLower(parsed.Hostname())
	if host == "" {
		return nil, fmt.Errorf("target URL %q missing hostname", rawURL)
	}

	if isLoopbackHost(host) {
		return parsed, nil
	}

	for _, allowed := range authorizedHosts {
		if strings.EqualFold(strings.TrimSpace(allowed), host) {
			return parsed, nil
		}
	}

	return nil, fmt.Errorf(
		"scope guardrail blocked %q: non-local host %q is not in --allow-host list (defensive-only mode requires explicit target authorization)",
		rawURL,
		host,
	)
}

func isLoopbackHost(host string) bool {
	if host == "localhost" || host == "127.0.0.1" || host == "::1" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// DiscoverFiles walks the authorized root directory while respecting exclusions and size limits.
func DiscoverFiles(cfg Config) ([]string, error) {
	absRoot, err := ValidateTargetPath(cfg.RootPath)
	if err != nil {
		return nil, err
	}

	maxBytes := cfg.MaxFileSizeKB * 1024
	if maxBytes <= 0 {
		maxBytes = 2 * 1024 * 1024 // 2 MB default per source/config file
	}

	var files []string
	err = filepath.WalkDir(absRoot, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		rel, err := filepath.Rel(absRoot, path)
		if err != nil {
			return err
		}
		if rel == "." {
			return nil
		}
		relSlash := filepath.ToSlash(rel)

		if d.IsDir() {
			if DefaultExcludedDirs[d.Name()] || matchesExcluded(relSlash, cfg.ExcludedPaths) {
				return filepath.SkipDir
			}
			return nil
		}

		if matchesExcluded(relSlash, cfg.ExcludedPaths) {
			return nil
		}

		info, err := d.Info()
		if err != nil {
			return nil
		}
		if info.Size() > maxBytes {
			return nil
		}

		files = append(files, path)
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("discover files under %q: %w", absRoot, err)
	}
	return files, nil
}

func matchesExcluded(relPath string, patterns []string) bool {
	for _, pat := range patterns {
		p := strings.TrimSpace(filepath.ToSlash(pat))
		if p == "" {
			continue
		}
		if relPath == p || strings.HasPrefix(relPath, strings.TrimSuffix(p, "/")+"/") {
			return true
		}
		if matched, err := filepath.Match(p, relPath); err == nil && matched {
			return true
		}
	}
	return false
}

// LoadBaseline loads an optional JSON baseline/allowlist file mapping fingerprints to suppression metadata.
func LoadBaseline(path string) (map[string]BaselineEntry, error) {
	result := make(map[string]BaselineEntry)
	if strings.TrimSpace(path) == "" {
		return result, nil
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read baseline file %q: %w", path, err)
	}
	var bf BaselineFile
	if err := json.Unmarshal(data, &bf); err != nil {
		return nil, fmt.Errorf("parse baseline file %q: %w", path, err)
	}
	for _, entry := range bf.Entries {
		fp := strings.TrimSpace(entry.Fingerprint)
		if fp != "" {
			result[fp] = entry
		}
	}
	return result, nil
}
