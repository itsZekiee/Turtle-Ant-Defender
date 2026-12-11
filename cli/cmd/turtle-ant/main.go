package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/itsZekiee/Turtle-Ant-Defender/cli/internal/analyzers/configaudit"
	"github.com/itsZekiee/Turtle-Ant-Defender/cli/internal/analyzers/external"
	"github.com/itsZekiee/Turtle-Ant-Defender/cli/internal/analyzers/secrets"
	"github.com/itsZekiee/Turtle-Ant-Defender/cli/internal/analyzers/static"
	"github.com/itsZekiee/Turtle-Ant-Defender/cli/internal/analyzers/supplychain"
	"github.com/itsZekiee/Turtle-Ant-Defender/cli/internal/engine"
	"github.com/itsZekiee/Turtle-Ant-Defender/cli/internal/model"
	"github.com/itsZekiee/Turtle-Ant-Defender/cli/internal/report"
	"github.com/itsZekiee/Turtle-Ant-Defender/cli/internal/sample"
)

func main() {
	if len(os.Args) < 2 {
		printUsage()
		os.Exit(2)
	}

	cmd := os.Args[1]
	args := os.Args[2:]

	switch cmd {
	case "sample":
		os.Exit(runSample(args))
	case "scan":
		os.Exit(runScan(args))
	case "serve":
		os.Exit(runServe(args))
	case "version", "-v", "--version":
		fmt.Printf("%s %s (defensive-only)\n", model.ToolName, model.ToolVersion)
	case "help", "-h", "--help":
		printUsage()
	default:
		fmt.Fprintf(os.Stderr, "Unknown command: %s\n\n", cmd)
		printUsage()
		os.Exit(2)
	}
}

func printUsage() {
	fmt.Printf(`%s (%s) — Defensive-Only Cybersecurity Diagnostic Agent

Usage:
  turtle-ant <command> [flags]

Commands:
  sample   Generate a schema-compliant sample report covering all 10 categories
  scan     Run defensive static/config/runtime checks against an authorized target
  serve    Serve a generated JSON report locally (127.0.0.1) for the Web UI
  version  Print tool version and defensive scope status

Run "turtle-ant <command> -h" for command-specific flags.
`, model.ToolName, model.ToolVersion)
}

func runSample(args []string) int {
	fs := flag.NewFlagSet("sample", flag.ContinueOnError)
	outJSON := fs.String("out-json", "docs/samples/sample-report.json", "Output path for JSON report")
	outMD := fs.String("out-md", "docs/samples/sample-report.md", "Output path for Markdown report")
	outCandidates := fs.String("out-candidates", "docs/samples/verification_candidates.json", "Output path for safe verification candidates JSON")
	if err := fs.Parse(args); err != nil {
		return 2
	}

	r := sample.GenerateReport()
	if err := report.WriteJSON(r, *outJSON); err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 1
	}
	if err := report.WriteMarkdown(r, *outMD); err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 1
	}
	if err := report.WriteVerificationCandidates(r, *outCandidates); err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 1
	}

	fmt.Printf("Generated sample report (%d findings across 10 categories):\n", r.Summary.TotalFindings)
	fmt.Printf("  JSON:       %s\n", *outJSON)
	fmt.Printf("  Markdown:   %s\n", *outMD)
	fmt.Printf("  Candidates: %s (%d safe checks)\n", *outCandidates, r.Summary.VerificationCandidatesCount)
	return 0
}

func runScan(args []string) int {
	fs := flag.NewFlagSet("scan", flag.ContinueOnError)
	targetPath := fs.String("target", ".", "Local directory to inspect")
	targetName := fs.String("name", "", "Display name for target (defaults to target path basename)")
	baseURL := fs.String("url", "", "Optional authorized staging/local URL for safe diagnostic checks")
	allowHosts := fs.String("allow-host", "", "Comma-separated list of explicitly authorized non-local hostnames")
	exclude := fs.String("exclude", "", "Comma-separated relative paths or glob patterns to exclude")
	baselinePath := fs.String("baseline", "", "Optional path to allowlist/baseline JSON file")
	outJSON := fs.String("out-json", "reports/turtle-ant-report.json", "Output path for JSON report")
	outMD := fs.String("out-md", "reports/turtle-ant-report.md", "Output path for Markdown report")
	outCandidates := fs.String("out-candidates", "reports/verification_candidates.json", "Output path for verification_candidates.json")
	analyzersFlag := fs.String("analyzers", "all", "Comma-separated built-in analyzers to run: all, static-ast, secrets-scanner, config-audit, supply-chain")
	enableExternal := fs.Bool("enable-external", false, "Also invoke installed optional open-source engines (semgrep, gitleaks, osv-scanner)")
	semgrepRules := fs.String("semgrep-rules", "rules/semgrep", "Path to Semgrep defensive rules directory when --enable-external is set")
	gitleaksConfig := fs.String("gitleaks-config", "rules/gitleaks/gitleaks.toml", "Path to Gitleaks config file when --enable-external is set")
	failOn := fs.String("fail-on", "", "Exit with code 3 if open findings meet or exceed severity (CRITICAL, HIGH, MEDIUM, LOW, INFO)")
	if err := fs.Parse(args); err != nil {
		return 2
	}

	var failSeverity model.Severity
	if strings.TrimSpace(*failOn) != "" {
		sev, err := model.ParseSeverity(*failOn)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error: %v\n", err)
			return 2
		}
		failSeverity = sev
	}

	name := strings.TrimSpace(*targetName)
	if name == "" {
		abs, err := filepath.Abs(*targetPath)
		if err == nil {
			name = filepath.Base(abs)
		}
	}

	orch := engine.NewOrchestrator()
	selected := makeSet(splitCSV(*analyzersFlag))
	useAll := len(selected) == 0 || selected["all"]
	if useAll || selected["static-ast"] {
		orch.Register(static.New())
	}
	if useAll || selected["secrets-scanner"] {
		orch.Register(secrets.New())
	}
	if useAll || selected["config-audit"] {
		orch.Register(configaudit.New())
	}
	if useAll || selected["supply-chain"] {
		orch.Register(supplychain.New())
	}
	if *enableExternal {
		orch.Register(external.NewSemgrep(*semgrepRules))
		orch.Register(external.NewGitleaks(*gitleaksConfig))
		orch.Register(external.NewOSV())
	}

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()

	r, err := orch.Run(ctx, engine.RunOptions{
		TargetName:      name,
		RootPath:        *targetPath,
		BaseURL:         *baseURL,
		AuthorizedHosts: splitCSV(*allowHosts),
		ExcludedPaths:   splitCSV(*exclude),
		BaselinePath:    *baselinePath,
		Mode:            "defensive-static",
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "scan aborted: %v\n", err)
		return 1
	}

	if err := report.WriteJSON(r, *outJSON); err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 1
	}
	if err := report.WriteMarkdown(r, *outMD); err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 1
	}
	if err := report.WriteVerificationCandidates(r, *outCandidates); err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 1
	}

	fmt.Printf("Scan %s complete: %d total (%d open, %d suppressed)\n",
		r.ScanID, r.Summary.TotalFindings, r.Summary.OpenFindings, r.Summary.SuppressedFindings)
	fmt.Printf("  JSON:       %s\n", *outJSON)
	fmt.Printf("  Markdown:   %s\n", *outMD)
	fmt.Printf("  Candidates: %s\n", *outCandidates)

	if failSeverity != "" && engine.ShouldFailCI(r, failSeverity) {
		fmt.Fprintf(os.Stderr, "CI gate triggered: open finding(s) >= %s\n", failSeverity)
		return 3
	}
	return 0
}

func runServe(args []string) int {
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	reportPath := fs.String("report", "docs/samples/sample-report.json", "Path to generated JSON report")
	addr := fs.String("addr", "127.0.0.1:8787", "Local bind address (loopback recommended)")
	corsOrigin := fs.String("cors-origin", "http://localhost:5173", "Allowed Web UI origin for local development")
	if err := fs.Parse(args); err != nil {
		return 2
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/api/health", func(w http.ResponseWriter, r *http.Request) {
		setLocalCORS(w, *corsOrigin)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"status":         "ok",
			"tool":           model.ToolName,
			"version":        model.ToolVersion,
			"defensive_only": true,
		})
	})

	mux.HandleFunc("/api/report", func(w http.ResponseWriter, r *http.Request) {
		setLocalCORS(w, *corsOrigin)
		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		if r.Method != http.MethodGet {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		data, err := os.ReadFile(*reportPath)
		if err != nil {
			http.Error(w, fmt.Sprintf("unable to read report: %v", err), http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(data)
	})

	srv := &http.Server{
		Addr:              *addr,
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
	}

	fmt.Printf("Serving Turtle Ant - Defender report (%s) on http://%s/api/report\n", *reportPath, *addr)
	if err := srv.ListenAndServe(); err != nil {
		fmt.Fprintf(os.Stderr, "server error: %v\n", err)
		return 1
	}
	return 0
}

func setLocalCORS(w http.ResponseWriter, origin string) {
	if origin != "" {
		w.Header().Set("Access-Control-Allow-Origin", origin)
		w.Header().Set("Vary", "Origin")
		w.Header().Set("Access-Control-Allow-Methods", "GET, OPTIONS")
		w.Header().Set("Access-Control-Allow-Headers", "Content-Type")
	}
}

func splitCSV(raw string) []string {
	if strings.TrimSpace(raw) == "" {
		return nil
	}
	parts := strings.Split(raw, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if trimmed := strings.TrimSpace(p); trimmed != "" {
			out = append(out, trimmed)
		}
	}
	return out
}

func makeSet(items []string) map[string]bool {
	out := make(map[string]bool, len(items))
	for _, item := range items {
		out[strings.ToLower(strings.TrimSpace(item))] = true
	}
	return out
}
