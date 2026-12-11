package engine

import (
	"strings"

	"github.com/itsZekiee/Turtle-Ant-Defender/cli/internal/model"
)

// ReachabilityRank assigns triage priority to exposure states (higher = more urgent).
func ReachabilityRank(state string) int {
	switch strings.ToLower(strings.TrimSpace(state)) {
	case "public":
		return 4
	case "authenticated":
		return 3
	case "internal_only":
		return 2
	default:
		return 1
	}
}

func confidenceRank(c string) int {
	switch strings.ToUpper(strings.TrimSpace(c)) {
	case "HIGH":
		return 3
	case "MEDIUM":
		return 2
	case "LOW":
		return 1
	default:
		return 0
	}
}

// CorrelateStaticAndRuntime enriches static/config findings when safe runtime probes
// independently observe the same vulnerability class on the authorized target.
func CorrelateStaticAndRuntime(findings []model.Finding) []model.Finding {
	runtimeSignals := map[string]bool{}
	for _, f := range findings {
		if f.Analyzer != "runtime-http" {
			continue
		}
		switch f.RuleID {
		case "TAD-RT-203":
			runtimeSignals["cors"] = true
		case "TAD-RT-204":
			runtimeSignals["debug-endpoint"] = true
		case "TAD-RT-501", "TAD-RT-502":
			runtimeSignals["cookies"] = true
		case "TAD-RT-503":
			runtimeSignals["rate-limit"] = true
		case "TAD-RT-901":
			runtimeSignals["hsts"] = true
		case "TAD-RT-1001":
			runtimeSignals["csrf-cookie"] = true
		}
	}

	if len(runtimeSignals) == 0 {
		return findings
	}

	out := make([]model.Finding, len(findings))
	copy(out, findings)

	for i := range out {
		f := &out[i]
		if f.Analyzer == "runtime-http" {
			continue
		}

		matchedSignal := ""
		switch {
		case f.RuleID == "TAD-CFG-205" && runtimeSignals["cors"]:
			matchedSignal = "CORS misconfiguration confirmed live by runtime-http probe"
		case f.RuleID == "TAD-CFG-206" && runtimeSignals["debug-endpoint"]:
			matchedSignal = "Exposed diagnostic endpoint confirmed live by runtime-http probe"
		case f.RuleID == "TAD-AUTH-501" && runtimeSignals["cookies"]:
			matchedSignal = "Insecure Set-Cookie attributes confirmed live by runtime-http probe"
		case f.RuleID == "TAD-AUTH-503" && runtimeSignals["rate-limit"]:
			matchedSignal = "Absence of rate-limit headers corroborated by runtime-http probe"
		case f.RuleID == "TAD-CFG-905" && runtimeSignals["hsts"]:
			matchedSignal = "Transport hardening gap (missing HSTS) corroborated by runtime-http probe"
		case f.RuleID == "TAD-DESER-1002" && runtimeSignals["csrf-cookie"]:
			matchedSignal = "Missing SameSite cookie hardening corroborated by runtime-http probe"
		}

		if matchedSignal != "" {
			f.Confidence = "HIGH"
			if ReachabilityRank(f.Reachability.State) < ReachabilityRank("public") {
				f.Reachability.State = "public"
			}
			if f.Reachability.Notes == "" {
				f.Reachability.Notes = matchedSignal
			} else if !strings.Contains(f.Reachability.Notes, matchedSignal) {
				f.Reachability.Notes = f.Reachability.Notes + " | " + matchedSignal
			}
			if !hasTag(f.Tags, "runtime-confirmed") {
				f.Tags = append(f.Tags, "runtime-confirmed")
			}
		}
	}

	return out
}

func hasTag(tags []string, want string) bool {
	for _, t := range tags {
		if strings.EqualFold(t, want) {
			return true
		}
	}
	return false
}
