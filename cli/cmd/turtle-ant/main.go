package main

import (
	"bufio"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/itsZekiee/Turtle-Ant-Defender/cli/internal/analyzers/configaudit"
	"github.com/itsZekiee/Turtle-Ant-Defender/cli/internal/analyzers/external"
	"github.com/itsZekiee/Turtle-Ant-Defender/cli/internal/analyzers/runtimehttp"
	"github.com/itsZekiee/Turtle-Ant-Defender/cli/internal/analyzers/secrets"
	"github.com/itsZekiee/Turtle-Ant-Defender/cli/internal/analyzers/static"
	"github.com/itsZekiee/Turtle-Ant-Defender/cli/internal/analyzers/supplychain"
	"github.com/itsZekiee/Turtle-Ant-Defender/cli/internal/analyzers/workflow"
	"github.com/itsZekiee/Turtle-Ant-Defender/cli/internal/engine"
	"github.com/itsZekiee/Turtle-Ant-Defender/cli/internal/model"
	"github.com/itsZekiee/Turtle-Ant-Defender/cli/internal/report"
	"github.com/itsZekiee/Turtle-Ant-Defender/cli/internal/sample"
	"github.com/itsZekiee/Turtle-Ant-Defender/cli/internal/scope"
	"github.com/itsZekiee/Turtle-Ant-Defender/cli/internal/tui"
)

func main() {
	if len(os.Args) < 2 || (len(os.Args) == 2 && hasNoColorFlag(os.Args[1:])) {
		os.Exit(runInteractiveIntro(os.Stdin, os.Stdout, os.Stderr, hasNoColorFlag(os.Args[1:])))
	}

	cmd := os.Args[1]
	args := os.Args[2:]

	// Allow pasting a Git repository URL directly: `turtle-ant https://github.com/owner/repo`
	if scope.IsGitRepoURL(cmd) {
		scanArgs := append([]string{"--repo", cmd}, args...)
		os.Exit(runScan(scanArgs))
	}

	switch cmd {
	case "sample":
		os.Exit(runSample(args))
	case "scan":
		os.Exit(runScan(args))
	case "serve":
		os.Exit(runServe(args))
	case "version", "-v", "--version":
		ui := tui.New(os.Stdout, os.Stderr, hasNoColorFlag(args))
		ui.RenderVersion()
	case "help", "-h", "--help":
		ui := tui.New(os.Stdout, os.Stderr, hasNoColorFlag(args))
		ui.RenderHelp()
	default:
		ui := tui.New(os.Stdout, os.Stderr, hasNoColorFlag(args))
		ui.RenderHelp()
		ui.RenderErrorBox("UNKNOWN COMMAND", fmt.Sprintf("Unrecognized subcommand %q. Use scan, sample, serve, version, or help — or paste a Git repository URL.", cmd))
		os.Exit(2)
	}
}

// runInteractiveIntro displays the clean introduction banner and interactive arrow-key selector
// when `turtle-ant` is launched directly without a subcommand.
func runInteractiveIntro(in io.Reader, out, errOut io.Writer, noColor bool) int {
	ui := tui.New(out, errOut, noColor)
	ui.RenderBanner()

	options := []tui.MenuOption{
		{ID: "scan", Label: "scan", Description: "Scan a local directory or pasted Git repository link"},
		{ID: "sample", Label: "sample", Description: "Generate 10-category synthetic diagnostic report"},
		{ID: "serve", Label: "serve", Description: "Start local read-only API server for the Web UI"},
		{ID: "help", Label: "help", Description: "Show full command reference & defensive guardrails"},
		{ID: "version", Label: "version", Description: "Show agent version & runtime profile"},
		{ID: "exit", Label: "exit", Description: "Exit Turtle Ant - Defender"},
	}

	idx, extraArgs, cancelled := ui.SelectMenu(
		"Choose a command to run",
		"Use ↑/↓ arrow keys to navigate and Enter to select (or press 1-6)",
		options,
		in,
	)
	if cancelled || idx < 0 || idx >= len(options) {
		return 0
	}

	if noColor && !hasNoColorFlag(extraArgs) {
		extraArgs = append(extraArgs, "--no-color")
	}

	scanner := bufio.NewScanner(in)
	switch options[idx].ID {
	case "scan":
		if len(extraArgs) == 0 || (len(extraArgs) == 1 && hasNoColorFlag(extraArgs)) {
			extraArgs = promptScanArgs(ui, scanner, out, noColor)
		}
		return runScanWithIO(extraArgs, out, errOut, true)
	case "sample":
		return runSampleWithIO(extraArgs, out, errOut, true)
	case "serve":
		if len(extraArgs) == 0 || (len(extraArgs) == 1 && hasNoColorFlag(extraArgs)) {
			extraArgs = promptServeArgs(ui, scanner, noColor)
		}
		return runServeWithIO(extraArgs, out, errOut, true)
	case "help":
		ui.RenderHelpPanels()
		return 0
	case "version":
		ui.RenderVersionProfile()
		return 0
	case "exit":
		ui.RenderInlineStatus("Exiting Turtle Ant - Defender.")
		return 0
	default:
		return 0
	}
}

func promptScanArgs(ui *tui.Printer, scanner *bufio.Scanner, out io.Writer, noColor bool) []string {
	var args []string
	ui.RenderPrompt("  Repository URL or local directory", "[.]:")
	target := "."
	if scanner.Scan() {
		if v := strings.TrimSpace(strings.Trim(scanner.Text(), `"'`)); v != "" {
			target = v
		}
	}

	if scope.IsGitRepoURL(target) {
		args = append(args, "--repo", target)
		ui.RenderPrompt("  Git branch / tag", "(optional, Enter for default):")
		if scanner.Scan() {
			if b := strings.TrimSpace(scanner.Text()); b != "" {
				args = append(args, "--branch", b)
			}
		}
	} else {
		args = append(args, "--target", target)
	}

	ui.RenderPrompt("  Authorized runtime URL", "(optional, Enter to skip):")
	if scanner.Scan() {
		if u := strings.TrimSpace(strings.Trim(scanner.Text(), `"'`)); u != "" {
			args = append(args, "--url", u)
			if !strings.Contains(u, "localhost") && !strings.Contains(u, "127.0.0.1") && !strings.Contains(u, "::1") {
				ui.RenderPrompt("  Allowlist host (--allow-host)", "(optional, Enter to skip):")
				if scanner.Scan() {
					if h := strings.TrimSpace(scanner.Text()); h != "" {
						args = append(args, "--allow-host", h)
					}
				}
			}
		}
	}
	if noColor {
		args = append(args, "--no-color")
	}
	fmt.Fprintln(out)
	return args
}

func promptServeArgs(ui *tui.Printer, scanner *bufio.Scanner, noColor bool) []string {
	var args []string
	ui.RenderPrompt("  Report JSON path", "[docs/samples/sample-report.json]:")
	if scanner.Scan() {
		if v := strings.TrimSpace(strings.Trim(scanner.Text(), `"'`)); v != "" {
			args = append(args, "--report", v)
		}
	}
	if noColor {
		args = append(args, "--no-color")
	}
	return args
}

func runSample(args []string) int {
	return runSampleWithIO(args, os.Stdout, os.Stderr, false)
}

func runSampleWithIO(args []string, out, errOut io.Writer, skipBanner bool) int {
	fs := flag.NewFlagSet("sample", flag.ContinueOnError)
	fs.SetOutput(errOut)
	outJSON := fs.String("out-json", "docs/samples/sample-report.json", "Output path for JSON report")
	outMD := fs.String("out-md", "docs/samples/sample-report.md", "Output path for Markdown report")
	outCandidates := fs.String("out-candidates", "docs/samples/verification_candidates.json", "Output path for safe verification candidates JSON")
	noColor := fs.Bool("no-color", false, "Disable ANSI color output")
	if err := fs.Parse(args); err != nil {
		return 2
	}

	ui := tui.New(out, errOut, *noColor)
	if !skipBanner {
		ui.RenderBanner()
	}

	start := time.Now()
	r := sample.GenerateReport()

	ui.RenderKeyValuePanel("Synthetic Sample Session", tui.ColorBorder, []tui.KVRow{
		{Label: "Scan ID:", Value: r.ScanID, ValueColor: &tui.ColorWhite, BoldValue: true},
		{Label: "Target Project:", Value: fmt.Sprintf("%s (%s)", r.Target.Name, r.Target.RootPath), ValueColor: &tui.ColorCyanLight},
		{Label: "Execution Mode:", Value: r.Tool.Mode + " (10-category defensive fixture)", ValueColor: &tui.ColorText},
		{Label: "Guardrail Mode:", Value: "defensive-only · Secret Auto-Redaction ACTIVE", ValueColor: &tui.ColorEmerald, BoldValue: true},
	})

	if err := report.WriteJSON(r, *outJSON); err != nil {
		ui.RenderErrorBox("REPORT EXPORT FAILED", err.Error())
		return 1
	}
	if err := report.WriteMarkdown(r, *outMD); err != nil {
		ui.RenderErrorBox("REPORT EXPORT FAILED", err.Error())
		return 1
	}
	if err := report.WriteVerificationCandidates(r, *outCandidates); err != nil {
		ui.RenderErrorBox("REPORT EXPORT FAILED", err.Error())
		return 1
	}

	ui.RenderPriorityAlerts(r)
	ui.RenderCategoryMatrix(r, true)
	ui.RenderExportSummary(r, *outJSON, *outMD, *outCandidates, time.Since(start))
	return 0
}

func runScan(args []string) int {
	return runScanWithIO(args, os.Stdout, os.Stderr, false)
}

func runScanWithIO(args []string, out, errOut io.Writer, skipBanner bool) int {
	fs := flag.NewFlagSet("scan", flag.ContinueOnError)
	fs.SetOutput(errOut)
	targetPath := fs.String("target", ".", "Local directory or Git repository URL to inspect")
	repoURL := fs.String("repo", "", "Remote Git repository URL (https:// or git@...) to shallow-clone and scan defensively")
	repoBranch := fs.String("branch", "", "Optional Git branch or tag to checkout when scanning a repository URL")
	targetName := fs.String("name", "", "Display name for target (defaults to target path or repository name)")
	baseURL := fs.String("url", "", "Optional authorized staging/local URL for safe diagnostic checks")
	allowHosts := fs.String("allow-host", "", "Comma-separated list of explicitly authorized non-local hostnames")
	exclude := fs.String("exclude", "", "Comma-separated relative paths or glob patterns to exclude")
	baselinePath := fs.String("baseline", "", "Optional path to allowlist/baseline JSON file")
	outJSON := fs.String("out-json", "reports/turtle-ant-report.json", "Output path for JSON report")
	outMD := fs.String("out-md", "reports/turtle-ant-report.md", "Output path for Markdown report")
	outCandidates := fs.String("out-candidates", "reports/verification_candidates.json", "Output path for verification_candidates.json")
	analyzersFlag := fs.String("analyzers", "all", "Comma-separated built-in analyzers: all, static-ast, secrets-scanner, config-audit, supply-chain, workflow-audit, runtime-http")
	probeRateLimit := fs.Bool("probe-rate-limit", false, "Enable safe 3-request rate-limit header inspection when --url is set")
	enableExternal := fs.Bool("enable-external", false, "Also invoke installed optional open-source engines (semgrep, gitleaks, osv-scanner)")
	semgrepRules := fs.String("semgrep-rules", "rules/semgrep", "Path to Semgrep defensive rules directory when --enable-external is set")
	gitleaksConfig := fs.String("gitleaks-config", "rules/gitleaks/gitleaks.toml", "Path to Gitleaks config file when --enable-external is set")
	failOn := fs.String("fail-on", "", "Exit with code 3 if open findings meet or exceed severity (CRITICAL, HIGH, MEDIUM, LOW, INFO)")
	noColor := fs.Bool("no-color", false, "Disable ANSI color output")
	if err := fs.Parse(args); err != nil {
		return 2
	}

	ui := tui.New(out, errOut, *noColor)
	if !skipBanner {
		ui.RenderBanner()
	}

	var failSeverity model.Severity
	if strings.TrimSpace(*failOn) != "" {
		sev, err := model.ParseSeverity(*failOn)
		if err != nil {
			ui.RenderErrorBox("INVALID SEVERITY FLAG", err.Error())
			return 2
		}
		failSeverity = sev
	}

	// Support positional repo URL or path: `turtle-ant scan https://github.com/owner/repo`
	resolvedTarget := strings.TrimSpace(strings.Trim(*targetPath, `"'`))
	resolvedRepo := strings.TrimSpace(strings.Trim(*repoURL, `"'`))
	if resolvedRepo == "" && fs.NArg() > 0 {
		pos := strings.TrimSpace(strings.Trim(fs.Arg(0), `"'`))
		if scope.IsGitRepoURL(pos) {
			resolvedRepo = pos
		} else if resolvedTarget == "." && pos != "" {
			resolvedTarget = pos
		}
	}
	if resolvedRepo == "" && scope.IsGitRepoURL(resolvedTarget) {
		resolvedRepo = resolvedTarget
	}

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()

	start := time.Now()
	var cloned *scope.ClonedRepo
	if resolvedRepo != "" {
		_, previewURL, _, valErr := scope.ValidateGitRepoURL(resolvedRepo)
		if valErr != nil {
			ui.RenderErrorBox("INVALID REPOSITORY URL", valErr.Error())
			return 1
		}
		ui.RenderInlineStatus(fmt.Sprintf("Cloning repository %s (shallow · hooks disabled · symlinks off)...", previewURL))
		var cloneErr error
		cloned, cloneErr = scope.CloneGitRepo(ctx, resolvedRepo, *repoBranch)
		if cloneErr != nil {
			ui.RenderErrorBox("REPOSITORY CLONE FAILED", cloneErr.Error())
			return 1
		}
		defer cloned.Cleanup()
		resolvedTarget = cloned.LocalPath
	}

	name := strings.TrimSpace(*targetName)
	if name == "" {
		if cloned != nil {
			name = cloned.RepoName
		} else if abs, err := filepath.Abs(resolvedTarget); err == nil {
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
	if useAll || selected["workflow-audit"] {
		orch.Register(workflow.New())
	}
	if (useAll && strings.TrimSpace(*baseURL) != "") || selected["runtime-http"] {
		orch.Register(runtimehttp.New(runtimehttp.Options{
			ProbeRateLimit: *probeRateLimit,
		}))
	}
	if *enableExternal {
		orch.Register(external.NewSemgrep(*semgrepRules))
		orch.Register(external.NewGitleaks(*gitleaksConfig))
		orch.Register(external.NewOSV())
	}

	scanMode := "defensive-static"
	if strings.TrimSpace(*baseURL) != "" {
		scanMode = "defensive-hybrid"
	}

	filesDiscovered := 0
	runOpts := engine.RunOptions{
		TargetName:      name,
		RootPath:        resolvedTarget,
		BaseURL:         *baseURL,
		AuthorizedHosts: splitCSV(*allowHosts),
		ExcludedPaths:   splitCSV(*exclude),
		BaselinePath:    *baselinePath,
		Mode:            scanMode,
		OnFilesDiscovered: func(count int) {
			filesDiscovered = count
		},
	}
	if cloned != nil {
		runOpts.RepoURL = cloned.SanitizedURL
		runOpts.GitBranch = cloned.Branch
		runOpts.GitCommit = cloned.Commit
	}

	r, err := orch.Run(ctx, runOpts)
	if err != nil {
		ui.RenderErrorBox("SCAN ABORTED", err.Error())
		return 1
	}

	runtimeScope := "Local Static Only (loopback / --allow-host enforced)"
	if r.Target.BaseURL != "" {
		runtimeScope = r.Target.BaseURL + " (authorized)"
	}
	sessionRows := []tui.KVRow{
		{Label: "Scan ID:", Value: r.ScanID, ValueColor: &tui.ColorWhite, BoldValue: true},
		{Label: "Target Scope:", Value: fmt.Sprintf("%s (%s)", r.Target.Name, r.Target.RootPath), ValueColor: &tui.ColorCyanLight},
	}
	if cloned != nil {
		ref := strings.TrimSpace(cloned.Branch)
		if cloned.Commit != "" {
			if ref != "" {
				ref += " @ " + cloned.Commit
			} else {
				ref = cloned.Commit
			}
		}
		if ref != "" {
			sessionRows = append(sessionRows, tui.KVRow{
				Label:      "Git Snapshot:",
				Value:      ref + " (ephemeral shallow clone · auto-cleaned)",
				ValueColor: &tui.ColorText,
			})
		}
	}
	sessionRows = append(sessionRows,
		tui.KVRow{Label: "Runtime Target:", Value: runtimeScope, ValueColor: &tui.ColorText},
		tui.KVRow{Label: "Analyzers:", Value: strings.Join(r.Scope.AnalyzersEnabled, ", "), ValueColor: &tui.ColorText},
		tui.KVRow{Label: "Files Inspected:", Value: fmt.Sprintf("%d authorized source/config file(s)", filesDiscovered), ValueColor: &tui.ColorText},
		tui.KVRow{Label: "Guardrail Mode:", Value: "defensive-only · Secret Auto-Redaction ACTIVE", ValueColor: &tui.ColorEmerald, BoldValue: true},
	)
	if r.Scope.BaselinePath != "" {
		sessionRows = append(sessionRows, tui.KVRow{
			Label:      "Baseline Filter:",
			Value:      "Active -> " + r.Scope.BaselinePath,
			ValueColor: &tui.ColorMint,
		})
	}
	ui.RenderKeyValuePanel("Active Diagnostic Session", tui.ColorBorder, sessionRows)

	if err := report.WriteJSON(r, *outJSON); err != nil {
		ui.RenderErrorBox("REPORT EXPORT FAILED", err.Error())
		return 1
	}
	if err := report.WriteMarkdown(r, *outMD); err != nil {
		ui.RenderErrorBox("REPORT EXPORT FAILED", err.Error())
		return 1
	}
	if err := report.WriteVerificationCandidates(r, *outCandidates); err != nil {
		ui.RenderErrorBox("REPORT EXPORT FAILED", err.Error())
		return 1
	}

	ui.RenderPriorityAlerts(r)
	ui.RenderCategoryMatrix(r, false)
	ui.RenderExportSummary(r, *outJSON, *outMD, *outCandidates, time.Since(start))

	if failSeverity != "" && engine.ShouldFailCI(r, failSeverity) {
		ui.RenderCIGateBox(failSeverity, r)
		return 3
	}
	return 0
}

func runServe(args []string) int {
	return runServeWithIO(args, os.Stdout, os.Stderr, false)
}

func runServeWithIO(args []string, out, errOut io.Writer, skipBanner bool) int {
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	fs.SetOutput(errOut)
	reportPath := fs.String("report", "docs/samples/sample-report.json", "Path to generated JSON report")
	addr := fs.String("addr", "127.0.0.1:8787", "Local bind address (loopback recommended)")
	corsOrigin := fs.String("cors-origin", "http://localhost:5173", "Allowed Web UI origin for local development")
	noColor := fs.Bool("no-color", false, "Disable ANSI color output")
	if err := fs.Parse(args); err != nil {
		return 2
	}

	ui := tui.New(out, errOut, *noColor)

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

	if skipBanner {
		ui.RenderServePanel(*reportPath, *addr, *corsOrigin)
	} else {
		ui.RenderServeSession(*reportPath, *addr, *corsOrigin)
	}
	if err := srv.ListenAndServe(); err != nil {
		ui.RenderErrorBox("SERVER ERROR", err.Error())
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

func hasNoColorFlag(args []string) bool {
	for _, a := range args {
		if a == "--no-color" || a == "-no-color" {
			return true
		}
	}
	return false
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
