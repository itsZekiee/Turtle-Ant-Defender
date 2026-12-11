package engine

import (
	"context"
	"fmt"
	"sort"
	"strconv"
	"time"

	"github.com/itsZekiee/Turtle-Ant-Defender/cli/internal/model"
	"github.com/itsZekiee/Turtle-Ant-Defender/cli/internal/scope"
)

// ScanContext is passed to every defensive analyzer registered with the orchestrator.
type ScanContext struct {
	RootPath        string
	BaseURL         string
	AuthorizedHosts []string
	Files           []string
}

// Analyzer is the pluggable interface implemented by Phase 2 & 3 static, secret, config, SCA, and runtime checks.
type Analyzer interface {
	Name() string
	Run(ctx context.Context, sc ScanContext) ([]model.Finding, error)
}

// Orchestrator schedules defensive analyzers, normalizes findings on the unified bus,
// deduplicates deterministically, applies baselines, and computes report summaries.
type Orchestrator struct {
	analyzers []Analyzer
}

func NewOrchestrator(analyzers ...Analyzer) *Orchestrator {
	return &Orchestrator{analyzers: analyzers}
}

func (o *Orchestrator) Register(a Analyzer) {
	o.analyzers = append(o.analyzers, a)
}

type RunOptions struct {
	TargetName        string
	RootPath          string
	RepoURL           string
	GitBranch         string
	GitCommit         string
	BaseURL           string
	AuthorizedHosts   []string
	ExcludedPaths     []string
	BaselinePath      string
	Mode              string
	ScanID            string
	OnFilesDiscovered func(count int)
}

func (o *Orchestrator) Run(ctx context.Context, opts RunOptions) (model.Report, error) {
	absRoot, err := scope.ValidateTargetPath(opts.RootPath)
	if err != nil {
		return model.Report{}, err
	}
	if _, err := scope.ValidateAuthorizedURL(opts.BaseURL, opts.AuthorizedHosts); err != nil {
		return model.Report{}, err
	}

	files, err := scope.DiscoverFiles(scope.Config{
		RootPath:      absRoot,
		ExcludedPaths: opts.ExcludedPaths,
	})
	if err != nil {
		return model.Report{}, err
	}
	if opts.OnFilesDiscovered != nil {
		opts.OnFilesDiscovered(len(files))
	}

	baseline, err := scope.LoadBaseline(opts.BaselinePath)
	if err != nil {
		return model.Report{}, err
	}

	sc := ScanContext{
		RootPath:        absRoot,
		BaseURL:         opts.BaseURL,
		AuthorizedHosts: opts.AuthorizedHosts,
		Files:           files,
	}

	var rawFindings []model.Finding
	enabledNames := make([]string, 0, len(o.analyzers))
	for _, analyzer := range o.analyzers {
		enabledNames = append(enabledNames, analyzer.Name())
		found, runErr := analyzer.Run(ctx, sc)
		if runErr != nil {
			return model.Report{}, fmt.Errorf("analyzer %q failed: %w", analyzer.Name(), runErr)
		}
		rawFindings = append(rawFindings, found...)
	}

	correlated := CorrelateStaticAndRuntime(rawFindings)
	deduped := DeduplicateAndNormalize(correlated, baseline)

	scanID := opts.ScanID
	if scanID == "" {
		scanID = fmt.Sprintf("scan-%d", time.Now().UTC().Unix())
	}
	mode := opts.Mode
	if mode == "" {
		mode = "defensive-static"
	}
	targetName := opts.TargetName
	if targetName == "" {
		targetName = absRoot
	}

	authorized := []string{absRoot}
	if opts.RepoURL != "" {
		authorized = []string{opts.RepoURL}
	}
	if opts.BaseURL != "" {
		authorized = append(authorized, opts.BaseURL)
	}

	reportRoot := absRoot
	if opts.RepoURL != "" {
		reportRoot = opts.RepoURL
	}

	return BuildReport(model.Report{
		SchemaVersion: model.SchemaVersion,
		Tool: model.ToolInfo{
			Name:    model.ToolName,
			Version: model.ToolVersion,
			Mode:    mode,
		},
		ScanID:      scanID,
		GeneratedAt: time.Now().UTC().Format(time.RFC3339),
		Target: model.TargetInfo{
			Name:      targetName,
			RootPath:  reportRoot,
			BaseURL:   opts.BaseURL,
			GitCommit: opts.GitCommit,
			GitBranch: opts.GitBranch,
		},
		Scope: model.ScopeInfo{
			DefensiveOnly:     true,
			AuthorizedTargets: authorized,
			ExcludedPaths:     opts.ExcludedPaths,
			AnalyzersEnabled:  enabledNames,
			BaselinePath:      opts.BaselinePath,
		},
		Findings: deduped,
	}), nil
}

// DeduplicateAndNormalize enforces canonical category names, deterministic fingerprints,
// baseline suppressions, and stable ordering (Severity desc -> CategoryRank asc -> File asc -> Line asc).
func DeduplicateAndNormalize(findings []model.Finding, baseline map[string]scope.BaselineEntry) []model.Finding {
	seen := make(map[string]model.Finding, len(findings))
	for _, f := range findings {
		if f.CategoryName == "" {
			f.CategoryName = model.CategoryName(f.CategoryRank)
		}
		if f.Status == "" {
			f.Status = "open"
		}
		if f.Fingerprint == "" {
			f.Fingerprint = model.ComputeFingerprint(f)
		}
		if f.ID == "" {
			f.ID = fmt.Sprintf("TAD-%02d-%s", f.CategoryRank, f.Fingerprint[:8])
		}
		if entry, ok := baseline[f.Fingerprint]; ok {
			f.Status = "baselined"
			f.Suppression = &model.SuppressionInfo{
				Reason:     entry.Reason,
				ApprovedBy: entry.ApprovedBy,
				ExpiresAt:  entry.ExpiresAt,
			}
		}

		if existing, exists := seen[f.Fingerprint]; exists {
			// Prefer higher severity, then higher confidence, then richer reachability context.
			fi, ei := model.SeverityOrder(f.Severity), model.SeverityOrder(existing.Severity)
			if fi > ei || (fi == ei && confidenceRank(f.Confidence) > confidenceRank(existing.Confidence)) ||
				(fi == ei && confidenceRank(f.Confidence) == confidenceRank(existing.Confidence) && ReachabilityRank(f.Reachability.State) > ReachabilityRank(existing.Reachability.State)) {
				seen[f.Fingerprint] = f
			}
			continue
		}
		seen[f.Fingerprint] = f
	}

	out := make([]model.Finding, 0, len(seen))
	for _, f := range seen {
		out = append(out, f)
	}

	sort.Slice(out, func(i, j int) bool {
		si := model.SeverityOrder(out[i].Severity)
		sj := model.SeverityOrder(out[j].Severity)
		if si != sj {
			return si > sj
		}
		ri := ReachabilityRank(out[i].Reachability.State)
		rj := ReachabilityRank(out[j].Reachability.State)
		if ri != rj {
			return ri > rj
		}
		if out[i].Reachability.AuthGuardDetected != out[j].Reachability.AuthGuardDetected {
			return !out[i].Reachability.AuthGuardDetected
		}
		if out[i].CategoryRank != out[j].CategoryRank {
			return out[i].CategoryRank < out[j].CategoryRank
		}
		if out[i].Location.File != out[j].Location.File {
			return out[i].Location.File < out[j].Location.File
		}
		if out[i].Location.StartLine != out[j].Location.StartLine {
			return out[i].Location.StartLine < out[j].Location.StartLine
		}
		return out[i].Fingerprint < out[j].Fingerprint
	})

	return out
}

// BuildReport recalculates summary counters from the normalized findings slice.
func BuildReport(r model.Report) model.Report {
	bySev := map[string]int{
		string(model.SeverityCritical): 0,
		string(model.SeverityHigh):     0,
		string(model.SeverityMedium):   0,
		string(model.SeverityLow):      0,
		string(model.SeverityInfo):     0,
	}
	byCat := make(map[string]int, 10)
	for rank := 1; rank <= 10; rank++ {
		byCat[strconv.Itoa(rank)] = 0
	}

	openCount := 0
	suppressedCount := 0
	candidateCount := 0

	for _, f := range r.Findings {
		bySev[string(f.Severity)]++
		byCat[strconv.Itoa(f.CategoryRank)]++
		if f.Status == "baselined" || f.Status == "suppressed" || f.Status == "resolved" {
			suppressedCount++
		} else {
			openCount++
			if f.Verification.CandidateForRuntimeCheck {
				candidateCount++
			}
		}
	}

	r.Summary = model.SummaryInfo{
		TotalFindings:               len(r.Findings),
		OpenFindings:                openCount,
		SuppressedFindings:          suppressedCount,
		VerificationCandidatesCount: candidateCount,
		BySeverity:                  bySev,
		ByCategoryRank:              byCat,
	}
	return r
}

// ShouldFailCI returns true if any open finding meets or exceeds the configured severity threshold.
func ShouldFailCI(r model.Report, failOn model.Severity) bool {
	threshold := model.SeverityOrder(failOn)
	if threshold == 0 {
		return false
	}
	for _, f := range r.Findings {
		if f.Status == "baselined" || f.Status == "suppressed" || f.Status == "resolved" {
			continue
		}
		if model.SeverityOrder(f.Severity) >= threshold {
			return true
		}
	}
	return false
}
