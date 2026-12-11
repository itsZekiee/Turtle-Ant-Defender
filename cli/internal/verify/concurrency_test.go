package verify

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestRunBoundedIdempotencyCheck_DetectsRaceCondition(t *testing.T) {
	// Intentionally racy test fixture (check-then-sleep-then-write) simulating TOCTOU.
	var redeemed int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if atomic.LoadInt32(&redeemed) == 0 {
			time.Sleep(25 * time.Millisecond)
			atomic.AddInt32(&redeemed, 1)
			w.WriteHeader(http.StatusOK)
			return
		}
		w.WriteHeader(http.StatusConflict)
	}))
	defer srv.Close()

	res, err := RunBoundedIdempotencyCheck(context.Background(), ConcurrencyCheckConfig{
		TargetURL:            srv.URL + "/api/promos/redeem",
		Workers:              6,
		ExpectedMaxSuccesses: 1,
		Client:               srv.Client(),
	})
	if err != nil {
		t.Fatalf("RunBoundedIdempotencyCheck failed: %v", err)
	}
	if !res.RaceSuspected || res.Finding == nil {
		t.Fatalf("expected race condition to be flagged, got res=%+v", res)
	}
	if res.Finding.CategoryRank != 8 || res.Finding.RuleID != "TAD-RT-801" {
		t.Fatalf("unexpected finding metadata: %+v", res.Finding)
	}
}

func TestRunBoundedIdempotencyCheck_AtomicHandlerPassesCleanly(t *testing.T) {
	var mu sync.Mutex
	used := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		if used {
			w.WriteHeader(http.StatusConflict)
			return
		}
		used = true
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	res, err := RunBoundedIdempotencyCheck(context.Background(), ConcurrencyCheckConfig{
		TargetURL:            srv.URL + "/api/promos/redeem",
		Workers:              6,
		ExpectedMaxSuccesses: 1,
		Client:               srv.Client(),
	})
	if err != nil {
		t.Fatalf("RunBoundedIdempotencyCheck failed: %v", err)
	}
	if res.RaceSuspected || res.Finding != nil || res.Success2xxCount != 1 {
		t.Fatalf("expected exactly 1 success and no race finding, got res=%+v", res)
	}
}

func TestRunWorkflowStepOrderCheck(t *testing.T) {
	vulnerableSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer vulnerableSrv.Close()

	status, finding, err := RunWorkflowStepOrderCheck(context.Background(), WorkflowStepCheckConfig{
		TargetURL: vulnerableSrv.URL + "/api/checkout/complete",
		Client:    vulnerableSrv.Client(),
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if status != http.StatusOK || finding == nil || finding.CategoryRank != 7 {
		t.Fatalf("expected Cat #7 finding on out-of-order 200 OK, got status=%d finding=%+v", status, finding)
	}

	safeSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusConflict)
	}))
	defer safeSrv.Close()

	status, finding, err = RunWorkflowStepOrderCheck(context.Background(), WorkflowStepCheckConfig{
		TargetURL: safeSrv.URL + "/api/checkout/complete",
		Client:    safeSrv.Client(),
	})
	if err != nil || status != http.StatusConflict || finding != nil {
		t.Fatalf("expected clean 409 rejection, got status=%d finding=%+v err=%v", status, finding, err)
	}
}
