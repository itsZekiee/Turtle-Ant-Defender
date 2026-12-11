package model

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strings"
)

const (
	SchemaVersion = "1.0.0"
	ToolName      = "Turtle Ant - Defender"
	ToolVersion   = "0.1.0-phase1"
)

type Severity string

const (
	SeverityCritical Severity = "CRITICAL"
	SeverityHigh     Severity = "HIGH"
	SeverityMedium   Severity = "MEDIUM"
	SeverityLow      Severity = "LOW"
	SeverityInfo     Severity = "INFO"
)

// SeverityOrder maps severities to numeric thresholds for sorting and CI --fail-on checks.
func SeverityOrder(s Severity) int {
	switch s {
	case SeverityCritical:
		return 5
	case SeverityHigh:
		return 4
	case SeverityMedium:
		return 3
	case SeverityLow:
		return 2
	case SeverityInfo:
		return 1
	default:
		return 0
	}
}

func ParseSeverity(s string) (Severity, error) {
	switch strings.ToUpper(strings.TrimSpace(s)) {
	case "CRITICAL":
		return SeverityCritical, nil
	case "HIGH":
		return SeverityHigh, nil
	case "MEDIUM":
		return SeverityMedium, nil
	case "LOW":
		return SeverityLow, nil
	case "INFO":
		return SeverityInfo, nil
	default:
		return "", fmt.Errorf("unknown severity %q (expected CRITICAL, HIGH, MEDIUM, LOW, or INFO)", s)
	}
}

// CategoryCatalog defines the 10 priority-ranked defensive categories.
var CategoryCatalog = map[int]string{
	1:  "Broken Access Control & Authorization Bypasses",
	2:  "Security Misconfigurations & Leaked Secrets / Endpoints",
	3:  "Injection Flaws (XSS, SQL/NoSQL & Command Injection)",
	4:  "Software Supply Chain & Outdated Dependencies",
	5:  "Authentication, Session & Token Weaknesses",
	6:  "SSRF, Unsafe File Uploads & Audit Logging Gaps",
	7:  "Business Logic & Workflow Bypasses",
	8:  "Race Conditions & Exceptional Condition Handling",
	9:  "Cryptographic & Transport Weaknesses",
	10: "Insecure Deserialization, Data Integrity & CSRF",
}

func CategoryName(rank int) string {
	if name, ok := CategoryCatalog[rank]; ok {
		return name
	}
	return "Unknown Category"
}

type Report struct {
	SchemaVersion string      `json:"schema_version"`
	Tool          ToolInfo    `json:"tool"`
	ScanID        string      `json:"scan_id"`
	GeneratedAt   string      `json:"generated_at"`
	Target        TargetInfo  `json:"target"`
	Scope         ScopeInfo   `json:"scope"`
	Summary       SummaryInfo `json:"summary"`
	Findings      []Finding   `json:"findings"`
}

type ToolInfo struct {
	Name    string `json:"name"`
	Version string `json:"version"`
	Mode    string `json:"mode"`
}

type TargetInfo struct {
	Name      string `json:"name"`
	RootPath  string `json:"root_path"`
	BaseURL   string `json:"base_url,omitempty"`
	GitCommit string `json:"git_commit,omitempty"`
	GitBranch string `json:"git_branch,omitempty"`
}

type ScopeInfo struct {
	DefensiveOnly     bool     `json:"defensive_only"`
	AuthorizedTargets []string `json:"authorized_targets"`
	ExcludedPaths     []string `json:"excluded_paths,omitempty"`
	AnalyzersEnabled  []string `json:"analyzers_enabled"`
	BaselinePath      string   `json:"baseline_path,omitempty"`
}

type SummaryInfo struct {
	TotalFindings               int            `json:"total_findings"`
	OpenFindings                int            `json:"open_findings"`
	SuppressedFindings          int            `json:"suppressed_findings"`
	VerificationCandidatesCount int            `json:"verification_candidates_count"`
	BySeverity                  map[string]int `json:"by_severity"`
	ByCategoryRank              map[string]int `json:"by_category_rank"`
}

type Finding struct {
	ID           string           `json:"id"`
	Fingerprint  string           `json:"fingerprint"`
	RuleID       string           `json:"rule_id"`
	Title        string           `json:"title"`
	Description  string           `json:"description"`
	CategoryRank int              `json:"category_rank"`
	CategoryName string           `json:"category_name"`
	Severity     Severity         `json:"severity"`
	Confidence   string           `json:"confidence"`
	Status       string           `json:"status"`
	Analyzer     string           `json:"analyzer"`
	Location     LocationInfo     `json:"location"`
	Reachability ReachabilityInfo `json:"reachability"`
	Evidence     EvidenceInfo     `json:"evidence"`
	Remediation  RemediationInfo  `json:"remediation"`
	Verification VerificationInfo `json:"verification"`
	Suppression  *SuppressionInfo `json:"suppression,omitempty"`
	Tags         []string         `json:"tags,omitempty"`
}

type LocationInfo struct {
	File      string `json:"file,omitempty"`
	StartLine int    `json:"start_line,omitempty"`
	EndLine   int    `json:"end_line,omitempty"`
	Endpoint  string `json:"endpoint,omitempty"`
	Method    string `json:"method,omitempty"`
	Package   string `json:"package,omitempty"`
	Version   string `json:"version,omitempty"`
}

type ReachabilityInfo struct {
	State             string `json:"state"`
	AuthGuardDetected bool   `json:"auth_guard_detected"`
	Entrypoint        string `json:"entrypoint,omitempty"`
	Notes             string `json:"notes,omitempty"`
}

type EvidenceInfo struct {
	Snippet        string `json:"snippet"`
	Redacted       bool   `json:"redacted"`
	MatchedPattern string `json:"matched_pattern,omitempty"`
	Context        string `json:"context,omitempty"`
}

type RemediationInfo struct {
	Summary    string   `json:"summary"`
	Steps      []string `json:"steps"`
	CWE        []string `json:"cwe,omitempty"`
	OWASP      []string `json:"owasp,omitempty"`
	References []string `json:"references,omitempty"`
}

type VerificationInfo struct {
	CandidateForRuntimeCheck bool     `json:"candidate_for_runtime_check"`
	SafeCheckType            string   `json:"safe_check_type"`
	Steps                    []string `json:"steps"`
}

type SuppressionInfo struct {
	Reason     string `json:"reason,omitempty"`
	ApprovedBy string `json:"approved_by,omitempty"`
	ExpiresAt  string `json:"expires_at,omitempty"`
}

type VerificationCandidatesReport struct {
	SchemaVersion string                  `json:"schema_version"`
	ScanID        string                  `json:"scan_id"`
	GeneratedAt   string                  `json:"generated_at"`
	DefensiveOnly bool                    `json:"defensive_only"`
	Candidates    []VerificationCandidate `json:"candidates"`
}

type VerificationCandidate struct {
	FindingID               string   `json:"finding_id"`
	Fingerprint             string   `json:"fingerprint"`
	CategoryRank            int      `json:"category_rank"`
	Severity                Severity `json:"severity"`
	SafeCheckType           string   `json:"safe_check_type"`
	TargetHint              string   `json:"target_hint"`
	NonDestructiveRationale string   `json:"non_destructive_rationale"`
	Steps                   []string `json:"steps"`
}

// ComputeFingerprint generates a stable, deterministic SHA-256 fingerprint for deduplication and baselines.
func ComputeFingerprint(f Finding) string {
	raw := strings.Join([]string{
		strings.TrimSpace(f.RuleID),
		fmt.Sprintf("%d", f.CategoryRank),
		strings.TrimSpace(f.Location.File),
		fmt.Sprintf("%d", f.Location.StartLine),
		strings.TrimSpace(f.Location.Endpoint),
		strings.TrimSpace(f.Location.Method),
		strings.TrimSpace(f.Location.Package),
		strings.TrimSpace(f.Location.Version),
		strings.TrimSpace(f.Evidence.MatchedPattern),
	}, "|")
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:16])
}
