package runtimehttp

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/itsZekiee/Turtle-Ant-Defender/cli/internal/engine"
)

func TestRuntimeHTTPAnalyzer_DetectsInsecureHeadersCORSCookiesAndExposedGit(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/.git/HEAD" {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("ref: refs/heads/main\n"))
			return
		}
		if origin := r.Header.Get("Origin"); origin != "" {
			w.Header().Set("Access-Control-Allow-Origin", origin)
			w.Header().Set("Access-Control-Allow-Credentials", "true")
		}
		w.Header().Set("X-Powered-By", "Express")
		http.SetCookie(w, &http.Cookie{
			Name:     "sid",
			Value:    "secret-session-value-should-be-redacted",
			HttpOnly: false,
			Secure:   false,
		})
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()

	a := New(Options{ProbeRateLimit: true, Client: srv.Client()})
	findings, err := a.Run(context.Background(), engine.ScanContext{
		BaseURL: srv.URL,
	})
	if err != nil {
		t.Fatalf("runtimehttp failed: %v", err)
	}

	seen := make(map[string]bool)
	for _, f := range findings {
		seen[f.RuleID] = true
		if strings.Contains(f.Evidence.Snippet, "secret-session-value-should-be-redacted") {
			t.Fatalf("cookie value leaked in evidence snippet: %s", f.Evidence.Snippet)
		}
	}

	for _, expected := range []string{
		"TAD-RT-201", "TAD-RT-202", "TAD-RT-203", "TAD-RT-204",
		"TAD-RT-501", "TAD-RT-502", "TAD-RT-503", "TAD-RT-1001",
	} {
		if !seen[expected] {
			t.Errorf("expected rule %s to trigger, seen: %v", expected, seen)
		}
	}
}

func TestRuntimeHTTPAnalyzer_HardenedServerProducesZeroFindings(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("RateLimit-Limit", "60")
		http.SetCookie(w, &http.Cookie{
			Name:     "sid",
			Value:    "opaque",
			HttpOnly: true,
			Secure:   true,
			SameSite: http.SameSiteLaxMode,
		})
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()

	a := New(Options{ProbeRateLimit: true, Client: srv.Client()})
	findings, err := a.Run(context.Background(), engine.ScanContext{
		BaseURL: srv.URL,
	})
	if err != nil {
		t.Fatalf("runtimehttp failed: %v", err)
	}
	if len(findings) != 0 {
		t.Fatalf("expected 0 findings on hardened server, got %d: %+v", len(findings), findings)
	}
}

func TestRuntimeHTTPAnalyzer_BlocksUnauthorizedExternalHost(t *testing.T) {
	a := New()
	_, err := a.Run(context.Background(), engine.ScanContext{
		BaseURL: "https://example.com",
	})
	if err == nil {
		t.Fatal("expected scope guardrail error for unauthorized external host")
	}
}

func TestValidateOutboundURL_BlocksSSRFTargets(t *testing.T) {
	blocked := []string{
		"http://127.0.0.1:8080/admin",
		"http://localhost/internal",
		"http://10.0.0.5/secret",
		"http://192.168.1.10/",
		"http://169.254.169.254/latest/meta-data/",
		"http://metadata.google.internal/computeMetadata/v1/",
		"http://[::1]/",
		"file:///etc/passwd",
		"gopher://127.0.0.1:6379/_INFO",
		"https://user:pass@api.example.com/hook",
	}
	for _, raw := range blocked {
		if err := ValidateOutboundURL(raw, nil); err == nil {
			t.Errorf("expected SSRF validator to block %q", raw)
		}
	}

	if err := ValidateOutboundURL("https://hooks.trusted.example/notify", []string{"hooks.trusted.example"}); err != nil {
		t.Fatalf("expected allowlisted public HTTPS URL to pass, got: %v", err)
	}
	if err := ValidateOutboundURL("https://unlisted.example/notify", []string{"hooks.trusted.example"}); err == nil {
		t.Fatal("expected unlisted hostname to be rejected when allowlist is provided")
	}
}
