package verify

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net/http"
	"sync"
	"time"

	"github.com/itsZekiee/Turtle-Ant-Defender/cli/internal/model"
	"github.com/itsZekiee/Turtle-Ant-Defender/cli/internal/scope"
)

const (
	MaxSafeConcurrency = 10
	DefaultCheckTimeout = 8 * time.Second
)

// ConcurrencyCheckConfig defines a bounded, defensive idempotency / single-use concurrency test
// against an authorized local or staging fixture endpoint.
type ConcurrencyCheckConfig struct {
	TargetURL            string
	AuthorizedHosts      []string
	Method               string
	Headers              map[string]string
	Body                 []byte
	Workers              int // Clamped safely to [2, MaxSafeConcurrency]
	ExpectedMaxSuccesses int // Default 1 (e.g., single-use coupon or idempotent debit)
	Client               *http.Client
}

// ConcurrencyResult summarizes status codes observed during the bounded parallel check.
type ConcurrencyResult struct {
	WorkersDispatched int
	Success2xxCount   int
	RejectedCount     int
	ErrorCount        int
	StatusCounts      map[int]int
	RaceSuspected     bool
	Finding           *model.Finding
}

// RunBoundedIdempotencyCheck dispatches a bounded barrier-synchronized burst (2..10 requests)
// to verify single-use or idempotent endpoints do not double-apply under race conditions (Category #8).
func RunBoundedIdempotencyCheck(ctx context.Context, cfg ConcurrencyCheckConfig) (ConcurrencyResult, error) {
	parsedURL, err := scope.ValidateAuthorizedURL(cfg.TargetURL, cfg.AuthorizedHosts)
	if err != nil {
		return ConcurrencyResult{}, err
	}
	if parsedURL == nil {
		return ConcurrencyResult{}, fmt.Errorf("target URL is required for concurrency check")
	}

	workers := cfg.Workers
	if workers < 2 {
		workers = 2
	}
	if workers > MaxSafeConcurrency {
		workers = MaxSafeConcurrency
	}
	expectedMax := cfg.ExpectedMaxSuccesses
	if expectedMax <= 0 {
		expectedMax = 1
	}
	method := cfg.Method
	if method == "" {
		method = http.MethodPost
	}

	client := cfg.Client
	if client == nil {
		client = &http.Client{Timeout: DefaultCheckTimeout}
	}

	startBarrier := make(chan struct{})
	var wg sync.WaitGroup
	var mu sync.Mutex

	res := ConcurrencyResult{
		WorkersDispatched: workers,
		StatusCounts:      make(map[int]int),
	}

	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-startBarrier

			req, reqErr := http.NewRequestWithContext(ctx, method, parsedURL.String(), bytes.NewReader(cfg.Body))
			if reqErr != nil {
				mu.Lock()
				res.ErrorCount++
				mu.Unlock()
				return
			}
			req.Header.Set("User-Agent", fmt.Sprintf("Turtle-Ant-Defender/%s (defensive-concurrency-harness)", model.ToolVersion))
			for k, v := range cfg.Headers {
				req.Header.Set(k, v)
			}

			resp, doErr := client.Do(req)
			if doErr != nil {
				mu.Lock()
				res.ErrorCount++
				mu.Unlock()
				return
			}
			_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 2048))
			_ = resp.Body.Close()

			mu.Lock()
			res.StatusCounts[resp.StatusCode]++
			if resp.StatusCode >= 200 && resp.StatusCode < 300 {
				res.Success2xxCount++
			} else {
				res.RejectedCount++
			}
			mu.Unlock()
		}()
	}

	// Release all workers simultaneously to exercise check-then-act synchronization safely.
	close(startBarrier)
	wg.Wait()

	if res.Success2xxCount > expectedMax {
		res.RaceSuspected = true
		f := model.Finding{
			RuleID:       "TAD-RT-801",
			Title:        "Concurrent Requests Exceeded Single-Use / Idempotency Bound (TOCTOU Race)",
			Description:  fmt.Sprintf("Bounded concurrency check dispatched %d synchronized %s requests to %s and observed %d HTTP 2xx successes (expected <= %d).", workers, method, parsedURL.Path, res.Success2xxCount, expectedMax),
			CategoryRank: 8,
			CategoryName: model.CategoryName(8),
			Severity:     model.SeverityHigh,
			Confidence:   "HIGH",
			Status:       "open",
			Analyzer:     "runtime-http",
			Location: model.LocationInfo{
				Endpoint: parsedURL.Path,
				Method:   method,
			},
			Reachability: model.ReachabilityInfo{
				State:             "authenticated",
				AuthGuardDetected: true,
				Entrypoint:        parsedURL.String(),
				Notes:             "Verified via bounded defensive concurrency test harness.",
			},
			Evidence: model.EvidenceInfo{
				Snippet:        fmt.Sprintf("%s %s -> %d/%d requests returned 2xx (expected <= %d)", method, parsedURL.Path, res.Success2xxCount, workers, expectedMax),
				Redacted:       false,
				MatchedPattern: "runtime-toctou-concurrency-exceeded",
			},
			Remediation: model.RemediationInfo{
				Summary: "Enforce atomic conditional database updates, row locks (`SELECT ... FOR UPDATE`), or unique idempotency keys.",
				Steps: []string{
					"Use an atomic conditional update or serializable transaction to prevent double-apply races.",
					"Require and persist client idempotency keys with a unique index.",
				},
				CWE:   []string{"CWE-362", "CWE-367"},
				OWASP: []string{"A04:2021-Insecure Design"},
			},
			Verification: model.VerificationInfo{
				CandidateForRuntimeCheck: true,
				SafeCheckType:            "concurrency-harness",
				Steps: []string{
					"Re-run `RunBoundedIdempotencyCheck` against the staging fixture and confirm <= 1 request succeeds.",
				},
			},
			Tags: []string{"runtime", "toctou", "race-condition"},
		}
		res.Finding = &f
	}

	return res, nil
}

// WorkflowStepCheckConfig verifies that a terminal workflow endpoint rejects out-of-order execution (Category #7).
type WorkflowStepCheckConfig struct {
	TargetURL       string
	AuthorizedHosts []string
	Method          string
	Headers         map[string]string
	Body            []byte
	Client          *http.Client
}

// RunWorkflowStepOrderCheck invokes an authorized terminal workflow step directly without prerequisite steps.
// If the server returns 2xx instead of 400/401/403/409, it emits a Category #7 finding.
func RunWorkflowStepOrderCheck(ctx context.Context, cfg WorkflowStepCheckConfig) (int, *model.Finding, error) {
	parsedURL, err := scope.ValidateAuthorizedURL(cfg.TargetURL, cfg.AuthorizedHosts)
	if err != nil {
		return 0, nil, err
	}
	if parsedURL == nil {
		return 0, nil, fmt.Errorf("target URL is required for workflow step check")
	}

	method := cfg.Method
	if method == "" {
		method = http.MethodPost
	}
	client := cfg.Client
	if client == nil {
		client = &http.Client{Timeout: DefaultCheckTimeout}
	}

	req, err := http.NewRequestWithContext(ctx, method, parsedURL.String(), bytes.NewReader(cfg.Body))
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("User-Agent", fmt.Sprintf("Turtle-Ant-Defender/%s (defensive-workflow-check)", model.ToolVersion))
	for k, v := range cfg.Headers {
		req.Header.Set(k, v)
	}

	resp, err := client.Do(req)
	if err != nil {
		return 0, nil, err
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 2048))
	_ = resp.Body.Close()

	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		f := model.Finding{
			RuleID:       "TAD-RT-701",
			Title:        "Out-of-Order Workflow Step Accepted Without Prerequisite State",
			Description:  fmt.Sprintf("Direct %s call to %s returned HTTP %d without completing prerequisite workflow steps.", method, parsedURL.Path, resp.StatusCode),
			CategoryRank: 7,
			CategoryName: model.CategoryName(7),
			Severity:     model.SeverityHigh,
			Confidence:   "HIGH",
			Status:       "open",
			Analyzer:     "runtime-http",
			Location: model.LocationInfo{
				Endpoint: parsedURL.Path,
				Method:   method,
			},
			Reachability: model.ReachabilityInfo{
				State:             "authenticated",
				AuthGuardDetected: true,
				Entrypoint:        parsedURL.String(),
			},
			Evidence: model.EvidenceInfo{
				Snippet:        fmt.Sprintf("%s %s (skipped prerequisite step) -> HTTP %d", method, parsedURL.Path, resp.StatusCode),
				Redacted:       false,
				MatchedPattern: "runtime-workflow-step-skip-accepted",
			},
			Remediation: model.RemediationInfo{
				Summary: "Enforce server-side workflow state transitions and reject out-of-order calls with HTTP 409 Conflict.",
				Steps: []string{
					"Validate server-persisted state machine prerequisites before executing terminal steps.",
				},
				CWE:   []string{"CWE-841"},
				OWASP: []string{"A04:2021-Insecure Design"},
			},
			Verification: model.VerificationInfo{
				CandidateForRuntimeCheck: true,
				SafeCheckType:            "authz-matrix-test",
				Steps: []string{
					"Re-run `RunWorkflowStepOrderCheck` and assert HTTP 400/403/409 rejection.",
				},
			},
			Tags: []string{"runtime", "workflow-bypass", "business-logic"},
		}
		return resp.StatusCode, &f, nil
	}

	return resp.StatusCode, nil, nil
}
