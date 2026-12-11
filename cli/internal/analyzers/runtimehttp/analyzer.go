package runtimehttp

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/itsZekiee/Turtle-Ant-Defender/cli/internal/engine"
	"github.com/itsZekiee/Turtle-Ant-Defender/cli/internal/model"
	"github.com/itsZekiee/Turtle-Ant-Defender/cli/internal/scope"
)

const (
	defaultTimeout      = 5 * time.Second
	maxBodyInspectBytes = 4096
	untrustedProbeOrigin = "https://untrusted.turtle-ant.invalid"
	rateLimitProbeCap   = 3
)

// Options controls safe, non-destructive runtime HTTP diagnostic probes.
type Options struct {
	ProbeRateLimit bool
	Client         *http.Client // Optional custom HTTP client for tests
}

// Analyzer performs defensive-only HTTP header, CORS, cookie, exposed-diagnostic-path,
// and optional low-volume rate-limit header probes against an explicitly authorized target URL.
type Analyzer struct {
	opts Options
}

func New(opts ...Options) *Analyzer {
	var cfg Options
	if len(opts) > 0 {
		cfg = opts[0]
	}
	return &Analyzer{opts: cfg}
}

func (a *Analyzer) Name() string {
	return "runtime-http"
}

func (a *Analyzer) httpClient() *http.Client {
	if a.opts.Client != nil {
		return a.opts.Client
	}
	return &http.Client{
		Timeout: defaultTimeout,
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			// Do not auto-follow redirects during passive header/cookie inspection.
			return http.ErrUseLastResponse
		},
	}
}

func (a *Analyzer) Run(ctx context.Context, sc engine.ScanContext) ([]model.Finding, error) {
	if strings.TrimSpace(sc.BaseURL) == "" {
		return nil, nil
	}

	parsedBase, err := scope.ValidateAuthorizedURL(sc.BaseURL, sc.AuthorizedHosts)
	if err != nil {
		return nil, err
	}

	client := a.httpClient()
	var findings []model.Finding

	// 1. Passive GET inspection: security headers, HSTS, server disclosure, cookies, rate-limit headers.
	baseResp, err := a.doSafeRequest(ctx, client, http.MethodGet, parsedBase.String(), nil)
	if err != nil {
		return nil, fmt.Errorf("runtime probe GET %s failed: %w", parsedBase.String(), err)
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(baseResp.Body, maxBodyInspectBytes))
	_ = baseResp.Body.Close()

	findings = append(findings, a.inspectSecurityHeaders(parsedBase, baseResp)...)
	findings = append(findings, a.inspectCookies(parsedBase, baseResp)...)

	// 2. Passive CORS OPTIONS probe with synthetic untrusted origin.
	corsResp, corsErr := a.doSafeRequest(ctx, client, http.MethodOptions, parsedBase.String(), map[string]string{
		"Origin":                        untrustedProbeOrigin,
		"Access-Control-Request-Method": "GET",
	})
	if corsErr == nil {
		_, _ = io.Copy(io.Discard, io.LimitReader(corsResp.Body, maxBodyInspectBytes))
		_ = corsResp.Body.Close()
		findings = append(findings, a.inspectCORS(parsedBase, corsResp)...)
	}

	// 3. Passive exposed debug / diagnostic endpoint presence check (signature-verified to avoid SPA false positives).
	findings = append(findings, a.inspectExposedDebugPaths(ctx, client, parsedBase)...)

	// 4. Optional low-volume (capped at 3 requests) rate-limit header presence check.
	if a.opts.ProbeRateLimit {
		findings = append(findings, a.inspectRateLimitHeaders(ctx, client, parsedBase, baseResp)...)
	}

	return findings, nil
}

func (a *Analyzer) doSafeRequest(ctx context.Context, client *http.Client, method, targetURL string, headers map[string]string) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, method, targetURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", fmt.Sprintf("Turtle-Ant-Defender/%s (defensive-diagnostic)", model.ToolVersion))
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	return client.Do(req)
}

func (a *Analyzer) inspectSecurityHeaders(u *url.URL, resp *http.Response) []model.Finding {
	var out []model.Finding
	endpoint := u.Path
	if endpoint == "" {
		endpoint = "/"
	}

	// Missing HSTS on HTTPS endpoints (Cat #9).
	if strings.EqualFold(u.Scheme, "https") && strings.TrimSpace(resp.Header.Get("Strict-Transport-Security")) == "" {
		out = append(out, model.Finding{
			RuleID:       "TAD-RT-901",
			Title:        "Missing Strict-Transport-Security (HSTS) Header on HTTPS Endpoint",
			Description:  "The HTTPS response omits `Strict-Transport-Security`, allowing downgrade attempts on initial browser navigation.",
			CategoryRank: 9,
			CategoryName: model.CategoryName(9),
			Severity:     model.SeverityMedium,
			Confidence:   "HIGH",
			Status:       "open",
			Analyzer:     a.Name(),
			Location: model.LocationInfo{
				Endpoint: endpoint,
				Method:   http.MethodGet,
			},
			Reachability: model.ReachabilityInfo{
				State:             "public",
				AuthGuardDetected: false,
				Entrypoint:        u.String(),
				Notes:             "Verified passively via runtime HTTP header inspection.",
			},
			Evidence: model.EvidenceInfo{
				Snippet:        fmt.Sprintf("HTTP %d %s (Strict-Transport-Security header absent)", resp.StatusCode, u.String()),
				Redacted:       false,
				MatchedPattern: "missing-hsts-header",
			},
			Remediation: model.RemediationInfo{
				Summary: "Emit `Strict-Transport-Security: max-age=31536000; includeSubDomains` on all HTTPS responses.",
				Steps: []string{
					"Enable HSTS in your reverse proxy, CDN, or security header middleware (e.g., Helmet).",
				},
				CWE:   []string{"CWE-319", "CWE-523"},
				OWASP: []string{"A02:2021-Cryptographic Failures"},
			},
			Verification: model.VerificationInfo{
				CandidateForRuntimeCheck: true,
				SafeCheckType:            "http-header-inspect",
				Steps: []string{
					"Re-run `turtle-ant scan --url " + u.String() + "` and confirm HSTS header is present.",
				},
			},
			Tags: []string{"runtime", "hsts", "tls", "headers"},
		})
	}

	// Missing core browser hardening headers (Cat #2).
	var missing []string
	if strings.TrimSpace(resp.Header.Get("Content-Security-Policy")) == "" {
		missing = append(missing, "Content-Security-Policy")
	}
	if !strings.EqualFold(strings.TrimSpace(resp.Header.Get("X-Content-Type-Options")), "nosniff") {
		missing = append(missing, "X-Content-Type-Options: nosniff")
	}
	if strings.TrimSpace(resp.Header.Get("X-Frame-Options")) == "" &&
		!strings.Contains(strings.ToLower(resp.Header.Get("Content-Security-Policy")), "frame-ancestors") {
		missing = append(missing, "X-Frame-Options / CSP frame-ancestors")
	}
	if len(missing) > 0 {
		out = append(out, model.Finding{
			RuleID:       "TAD-RT-201",
			Title:        "Missing Baseline HTTP Security Headers",
			Description:  fmt.Sprintf("Response is missing defensive browser hardening header(s): %s.", strings.Join(missing, ", ")),
			CategoryRank: 2,
			CategoryName: model.CategoryName(2),
			Severity:     model.SeverityMedium,
			Confidence:   "HIGH",
			Status:       "open",
			Analyzer:     a.Name(),
			Location: model.LocationInfo{
				Endpoint: endpoint,
				Method:   http.MethodGet,
			},
			Reachability: model.ReachabilityInfo{
				State:             "public",
				AuthGuardDetected: false,
				Entrypoint:        u.String(),
			},
			Evidence: model.EvidenceInfo{
				Snippet:        fmt.Sprintf("GET %s -> HTTP %d; missing: %s", endpoint, resp.StatusCode, strings.Join(missing, ", ")),
				Redacted:       false,
				MatchedPattern: "missing-security-headers",
			},
			Remediation: model.RemediationInfo{
				Summary: "Configure baseline security headers (`Content-Security-Policy`, `X-Content-Type-Options: nosniff`, and `frame-ancestors` / `X-Frame-Options`).",
				Steps: []string{
					"Attach standard security header middleware across all HTTP responses.",
					"Enforce a restrictive `Content-Security-Policy` with `frame-ancestors 'none'` (or trusted origins).",
				},
				CWE:   []string{"CWE-693", "CWE-1021"},
				OWASP: []string{"A05:2021-Security Misconfiguration"},
			},
			Verification: model.VerificationInfo{
				CandidateForRuntimeCheck: true,
				SafeCheckType:            "http-header-inspect",
				Steps: []string{
					"Re-run passive header inspection to verify all baseline security headers are returned.",
				},
			},
			Tags: []string{"runtime", "headers", "misconfiguration"},
		})
	}

	// Verbose technology disclosure headers (Cat #2).
	poweredBy := strings.TrimSpace(resp.Header.Get("X-Powered-By"))
	if poweredBy != "" {
		out = append(out, model.Finding{
			RuleID:       "TAD-RT-202",
			Title:        "Verbose Technology Banner Disclosed via X-Powered-By Header",
			Description:  "The server exposes runtime/framework details via `X-Powered-By`, aiding passive fingerprinting.",
			CategoryRank: 2,
			CategoryName: model.CategoryName(2),
			Severity:     model.SeverityLow,
			Confidence:   "HIGH",
			Status:       "open",
			Analyzer:     a.Name(),
			Location: model.LocationInfo{
				Endpoint: endpoint,
				Method:   http.MethodGet,
			},
			Reachability: model.ReachabilityInfo{
				State:             "public",
				AuthGuardDetected: false,
				Entrypoint:        u.String(),
			},
			Evidence: model.EvidenceInfo{
				Snippet:        "X-Powered-By: " + poweredBy,
				Redacted:       false,
				MatchedPattern: "x-powered-by-banner",
			},
			Remediation: model.RemediationInfo{
				Summary: "Disable `X-Powered-By` and minimize verbose server banners in production.",
				Steps: []string{
					"Set `app.disable('x-powered-by')` (Express) or strip `X-Powered-By` at the reverse proxy.",
				},
				CWE:   []string{"CWE-200"},
				OWASP: []string{"A05:2021-Security Misconfiguration"},
			},
			Verification: model.VerificationInfo{
				CandidateForRuntimeCheck: true,
				SafeCheckType:            "http-header-inspect",
				Steps: []string{
					"Confirm `X-Powered-By` is absent in HTTP response headers.",
				},
			},
			Tags: []string{"runtime", "fingerprinting", "headers"},
		})
	}

	return out
}

func (a *Analyzer) inspectCORS(u *url.URL, resp *http.Response) []model.Finding {
	acao := strings.TrimSpace(resp.Header.Get("Access-Control-Allow-Origin"))
	acac := strings.EqualFold(strings.TrimSpace(resp.Header.Get("Access-Control-Allow-Credentials")), "true")
	endpoint := u.Path
	if endpoint == "" {
		endpoint = "/"
	}

	var reason string
	sev := model.SeverityMedium
	if strings.EqualFold(acao, untrustedProbeOrigin) {
		reason = fmt.Sprintf("reflected untrusted Origin %q (credentials=%t)", acao, acac)
		if acac {
			sev = model.SeverityCritical
		} else {
			sev = model.SeverityHigh
		}
	} else if acao == "*" && acac {
		reason = "wildcard Access-Control-Allow-Origin: * paired with Access-Control-Allow-Credentials: true"
		sev = model.SeverityHigh
	} else if acao == "*" {
		reason = "permissive wildcard Access-Control-Allow-Origin: *"
		sev = model.SeverityMedium
	} else {
		return nil
	}

	return []model.Finding{
		{
			RuleID:       "TAD-RT-203",
			Title:        "Permissive or Reflecting Runtime CORS Policy Detected",
			Description:  "Passive CORS OPTIONS diagnostic detected " + reason + ".",
			CategoryRank: 2,
			CategoryName: model.CategoryName(2),
			Severity:     sev,
			Confidence:   "HIGH",
			Status:       "open",
			Analyzer:     a.Name(),
			Location: model.LocationInfo{
				Endpoint: endpoint,
				Method:   http.MethodOptions,
			},
			Reachability: model.ReachabilityInfo{
				State:             "public",
				AuthGuardDetected: false,
				Entrypoint:        u.String(),
				Notes:             "Confirmed live via passive OPTIONS request with synthetic untrusted Origin header.",
			},
			Evidence: model.EvidenceInfo{
				Snippet:        fmt.Sprintf("Access-Control-Allow-Origin: %s\nAccess-Control-Allow-Credentials: %t", acao, acac),
				Redacted:       false,
				MatchedPattern: "runtime-permissive-cors",
			},
			Remediation: model.RemediationInfo{
				Summary: "Restrict `Access-Control-Allow-Origin` to an explicit trusted origin allowlist and never echo arbitrary `Origin` headers.",
				Steps: []string{
					"Compare incoming `Origin` against a static allowlist before echoing it.",
					"Include `Vary: Origin` and avoid wildcard CORS on authenticated APIs.",
				},
				CWE:   []string{"CWE-942"},
				OWASP: []string{"A05:2021-Security Misconfiguration"},
			},
			Verification: model.VerificationInfo{
				CandidateForRuntimeCheck: true,
				SafeCheckType:            "http-header-inspect",
				Steps: []string{
					"Re-run passive OPTIONS check and verify untrusted Origin receives no `Access-Control-Allow-Origin` header.",
				},
			},
			Tags: []string{"runtime", "cors", "misconfiguration"},
		},
	}
}

func (a *Analyzer) inspectCookies(u *url.URL, resp *http.Response) []model.Finding {
	cookies := resp.Cookies()
	if len(cookies) == 0 {
		return nil
	}
	endpoint := u.Path
	if endpoint == "" {
		endpoint = "/"
	}

	var out []model.Finding
	for _, c := range cookies {
		if !c.HttpOnly {
			out = append(out, model.Finding{
				RuleID:       "TAD-RT-501",
				Title:        fmt.Sprintf("Runtime Cookie %q Missing HttpOnly Flag", c.Name),
				Description:  "A `Set-Cookie` header observed at runtime omits `HttpOnly`, making the cookie readable by client-side JavaScript.",
				CategoryRank: 5,
				CategoryName: model.CategoryName(5),
				Severity:     model.SeverityHigh,
				Confidence:   "HIGH",
				Status:       "open",
				Analyzer:     a.Name(),
				Location: model.LocationInfo{
					Endpoint: endpoint,
					Method:   http.MethodGet,
				},
				Reachability: model.ReachabilityInfo{
					State:             "public",
					AuthGuardDetected: false,
					Entrypoint:        u.String(),
				},
				Evidence: model.EvidenceInfo{
					Snippet:        fmt.Sprintf("Set-Cookie: %s=[REDACTED]; HttpOnly=false; Secure=%t", c.Name, c.Secure),
					Redacted:       true,
					MatchedPattern: "runtime-cookie-missing-httponly-" + strings.ToLower(c.Name),
				},
				Remediation: model.RemediationInfo{
					Summary: "Mark session and authentication cookies `HttpOnly` so client-side scripts cannot read them.",
					Steps:   []string{"Set `HttpOnly: true` when issuing cookie `" + c.Name + "`."},
					CWE:     []string{"CWE-1004"},
					OWASP:   []string{"A07:2021-Identification and Authentication Failures"},
				},
				Verification: model.VerificationInfo{
					CandidateForRuntimeCheck: true,
					SafeCheckType:            "cookie-flag-inspect",
					Steps:                    []string{"Inspect `Set-Cookie` response header for `HttpOnly`."},
				},
				Tags: []string{"runtime", "cookies", "session"},
			})
		}

		if !c.Secure && (strings.EqualFold(u.Scheme, "https") || looksLikeSessionCookie(c.Name)) {
			out = append(out, model.Finding{
				RuleID:       "TAD-RT-502",
				Title:        fmt.Sprintf("Runtime Cookie %q Missing Secure Flag", c.Name),
				Description:  "A session or HTTPS cookie omits the `Secure` attribute, permitting transmission over unencrypted HTTP.",
				CategoryRank: 5,
				CategoryName: model.CategoryName(5),
				Severity:     model.SeverityHigh,
				Confidence:   "HIGH",
				Status:       "open",
				Analyzer:     a.Name(),
				Location: model.LocationInfo{
					Endpoint: endpoint,
					Method:   http.MethodGet,
				},
				Reachability: model.ReachabilityInfo{
					State:             "public",
					AuthGuardDetected: false,
					Entrypoint:        u.String(),
				},
				Evidence: model.EvidenceInfo{
					Snippet:        fmt.Sprintf("Set-Cookie: %s=[REDACTED]; Secure=false; HttpOnly=%t", c.Name, c.HttpOnly),
					Redacted:       true,
					MatchedPattern: "runtime-cookie-missing-secure-" + strings.ToLower(c.Name),
				},
				Remediation: model.RemediationInfo{
					Summary: "Set the `Secure` flag on all session/auth cookies and serve exclusively over HTTPS.",
					Steps:   []string{"Set `Secure: true` on cookie `" + c.Name + "`."},
					CWE:     []string{"CWE-614"},
					OWASP:   []string{"A07:2021-Identification and Authentication Failures"},
				},
				Verification: model.VerificationInfo{
					CandidateForRuntimeCheck: true,
					SafeCheckType:            "cookie-flag-inspect",
					Steps:                    []string{"Inspect `Set-Cookie` response header for `Secure`."},
				},
				Tags: []string{"runtime", "cookies", "transport"},
			})
		}

		if c.SameSite == http.SameSiteDefaultMode || (c.SameSite == http.SameSiteNoneMode && !c.Secure) {
			out = append(out, model.Finding{
				RuleID:       "TAD-RT-1001",
				Title:        fmt.Sprintf("Runtime Cookie %q Missing Safe SameSite Attribute (CSRF Hardening)", c.Name),
				Description:  "Cookie omits `SameSite=Lax/Strict` (or sets `SameSite=None` without `Secure`), weakening browser-level CSRF defenses.",
				CategoryRank: 10,
				CategoryName: model.CategoryName(10),
				Severity:     model.SeverityMedium,
				Confidence:   "HIGH",
				Status:       "open",
				Analyzer:     a.Name(),
				Location: model.LocationInfo{
					Endpoint: endpoint,
					Method:   http.MethodGet,
				},
				Reachability: model.ReachabilityInfo{
					State:             "public",
					AuthGuardDetected: false,
					Entrypoint:        u.String(),
				},
				Evidence: model.EvidenceInfo{
					Snippet:        fmt.Sprintf("Set-Cookie: %s=[REDACTED]; SameSite=%v; Secure=%t", c.Name, c.SameSite, c.Secure),
					Redacted:       true,
					MatchedPattern: "runtime-cookie-missing-samesite-" + strings.ToLower(c.Name),
				},
				Remediation: model.RemediationInfo{
					Summary: "Set `SameSite=Lax` or `SameSite=Strict` alongside anti-CSRF tokens on cookie-authenticated endpoints.",
					Steps:   []string{"Configure `SameSite=Lax` (or `Strict`) on cookie `" + c.Name + "`."},
					CWE:     []string{"CWE-352", "CWE-1275"},
					OWASP:   []string{"A08:2021-Software and Data Integrity Failures"},
				},
				Verification: model.VerificationInfo{
					CandidateForRuntimeCheck: true,
					SafeCheckType:            "cookie-flag-inspect",
					Steps:                    []string{"Inspect `Set-Cookie` header for `SameSite=Lax` or `SameSite=Strict`."},
				},
				Tags: []string{"runtime", "cookies", "csrf"},
			})
		}
	}

	return out
}

func (a *Analyzer) inspectExposedDebugPaths(ctx context.Context, client *http.Client, base *url.URL) []model.Finding {
	type probeSpec struct {
		Path      string
		Signature string
		Label     string
	}
	probes := []probeSpec{
		{Path: "/.git/HEAD", Signature: "ref: refs/", Label: "Exposed Git Repository Metadata (/.git/HEAD)"},
		{Path: "/actuator/env", Signature: "propertySources", Label: "Exposed Spring Boot Actuator Environment (/actuator/env)"},
		{Path: "/phpinfo.php", Signature: "phpinfo()", Label: "Exposed PHP Diagnostic Info Page (/phpinfo.php)"},
		{Path: "/debug/pprof/", Signature: "goroutine", Label: "Exposed Go pprof Profiler (/debug/pprof/)"},
	}

	var out []model.Finding
	for _, p := range probes {
		target := strings.TrimRight(base.String(), "/") + p.Path
		resp, err := a.doSafeRequest(ctx, client, http.MethodGet, target, nil)
		if err != nil {
			continue
		}
		bodyBytes, _ := io.ReadAll(io.LimitReader(resp.Body, maxBodyInspectBytes))
		_ = resp.Body.Close()

		if resp.StatusCode == http.StatusOK && strings.Contains(strings.ToLower(string(bodyBytes)), strings.ToLower(p.Signature)) {
			out = append(out, model.Finding{
				RuleID:       "TAD-RT-204",
				Title:        p.Label,
				Description:  fmt.Sprintf("Non-destructive runtime check confirmed diagnostic/sensitive path %q returned HTTP 200 with matching signature.", p.Path),
				CategoryRank: 2,
				CategoryName: model.CategoryName(2),
				Severity:     model.SeverityCritical,
				Confidence:   "HIGH",
				Status:       "open",
				Analyzer:     a.Name(),
				Location: model.LocationInfo{
					Endpoint: p.Path,
					Method:   http.MethodGet,
				},
				Reachability: model.ReachabilityInfo{
					State:             "public",
					AuthGuardDetected: false,
					Entrypoint:        target,
					Notes:             "Confirmed live with signature match; response body omitted to avoid capturing sensitive config values.",
				},
				Evidence: model.EvidenceInfo{
					Snippet:        fmt.Sprintf("GET %s -> HTTP 200 (matched diagnostic signature %q)", p.Path, p.Signature),
					Redacted:       true,
					MatchedPattern: "exposed-debug-path-" + strings.Trim(p.Path, "/"),
				},
				Remediation: model.RemediationInfo{
					Summary: "Block public web access to VCS metadata, debug profilers, and management endpoints at the server/reverse-proxy layer.",
					Steps: []string{
						fmt.Sprintf("Return HTTP 404/403 for `%s` on public listeners.", p.Path),
						"Bind management/profiler listeners exclusively to loopback or private admin networks.",
					},
					CWE:   []string{"CWE-215", "CWE-538"},
					OWASP: []string{"A05:2021-Security Misconfiguration"},
				},
				Verification: model.VerificationInfo{
					CandidateForRuntimeCheck: true,
					SafeCheckType:            "http-header-inspect",
					Steps: []string{
						fmt.Sprintf("Re-run passive check on `%s` and confirm HTTP 404/403.", p.Path),
					},
				},
				Tags: []string{"runtime", "exposed-endpoint", "misconfiguration"},
			})
		}
	}
	return out
}

func (a *Analyzer) inspectRateLimitHeaders(ctx context.Context, client *http.Client, base *url.URL, initialResp *http.Response) []model.Finding {
	hasRL := hasRateLimitHeader(initialResp.Header)
	if !hasRL {
		// Safe capped check: at most 2 additional harmless GET requests (total 3).
		for i := 1; i < rateLimitProbeCap; i++ {
			resp, err := a.doSafeRequest(ctx, client, http.MethodGet, base.String(), nil)
			if err != nil {
				break
			}
			_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 512))
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusTooManyRequests || hasRateLimitHeader(resp.Header) {
				hasRL = true
				break
			}
		}
	}
	if hasRL {
		return nil
	}

	endpoint := base.Path
	if endpoint == "" {
		endpoint = "/"
	}
	return []model.Finding{
		{
			RuleID:       "TAD-RT-503",
			Title:        "No Rate-Limit Headers Advertised by Authorized Target",
			Description:  "Passive inspection of 3 capped GET requests observed no `RateLimit-*`, `X-RateLimit-*`, or `Retry-After` headers. Ensure rate limiting is enforced on authentication and write endpoints.",
			CategoryRank: 5,
			CategoryName: model.CategoryName(5),
			Severity:     model.SeverityLow,
			Confidence:   "LOW",
			Status:       "open",
			Analyzer:     a.Name(),
			Location: model.LocationInfo{
				Endpoint: endpoint,
				Method:   http.MethodGet,
			},
			Reachability: model.ReachabilityInfo{
				State:             "public",
				AuthGuardDetected: false,
				Entrypoint:        base.String(),
			},
			Evidence: model.EvidenceInfo{
				Snippet:        fmt.Sprintf("Observed %d capped GET requests to %s without RateLimit-* headers", rateLimitProbeCap, endpoint),
				Redacted:       false,
				MatchedPattern: "no-rate-limit-headers-observed",
			},
			Remediation: model.RemediationInfo{
				Summary: "Enforce IP and account-based rate limiting on login, password reset, token, and high-cost API endpoints.",
				Steps: []string{
					"Configure gateway or middleware rate limits emitting standard `RateLimit-Limit` and `Retry-After` headers.",
				},
				CWE:   []string{"CWE-307", "CWE-770"},
				OWASP: []string{"A07:2021-Identification and Authentication Failures"},
			},
			Verification: model.VerificationInfo{
				CandidateForRuntimeCheck: true,
				SafeCheckType:            "http-header-inspect",
				Steps: []string{
					"Verify rate-limit headers are returned on staging auth endpoints.",
				},
			},
			Tags: []string{"runtime", "rate-limit", "auth"},
		},
	}
}

func hasRateLimitHeader(h http.Header) bool {
	for _, key := range []string{"RateLimit-Limit", "X-RateLimit-Limit", "X-Rate-Limit-Limit", "Retry-After"} {
		if strings.TrimSpace(h.Get(key)) != "" {
			return true
		}
	}
	return false
}

func looksLikeSessionCookie(name string) bool {
	n := strings.ToLower(name)
	for _, kw := range []string{"sid", "sess", "session", "auth", "token", "jwt", "csrf"} {
		if strings.Contains(n, kw) {
			return true
		}
	}
	return false
}
