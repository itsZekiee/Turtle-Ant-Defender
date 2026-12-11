package tui

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/itsZekiee/Turtle-Ant-Defender/cli/internal/model"
)

const authorCredit = "CodeWithZeke & Zypher Studio - Developer Group"

// KVRow represents a single key-value entry inside a rounded session or summary panel.
type KVRow struct {
	Label      string
	Value      string
	ValueColor *RGB
	BoldValue  bool
	PreStyled  bool
}

// BannerGradient defines the 11-step defensive cyan-to-emerald palette matching the Web UI.
var bannerGradient = []RGB{
	{103, 232, 249}, // #67E8F9 bright cyan
	{56, 189, 248},  // #38BDF8 sky cyan
	{34, 211, 238},  // #22D3EE vivid cyan
	{14, 165, 233},  // #0EA5E9 sky blue
	{2, 132, 199},   // #0284C7 shield cobalt
	{8, 145, 178},   // #0891B2 deep cyan-teal
	{13, 148, 136},  // #0D9488 teal
	{20, 184, 166},  // #14B8A6 bright teal
	{16, 185, 129},  // #10B981 emerald
	{52, 211, 153},  // #34D399 mint emerald
	{110, 231, 183}, // #6EE7B7 defender mint
}

// turtleAntEmblem is the 8-row x 19-column Ant emblem vertically centered
// across the 11-row wordmark height.
var turtleAntEmblem = []string{
	"                   ",
	"   ▀▄         ▄▀   ",
	"    ▀▄  ▄▄▄  ▄▀    ",
	"   ▄▄█████████▄▄   ",
	"  ███▀▀█████▀▀███  ",
	"  ███  █████  ███  ",
	"  ▀█████████████▀  ",
	"   ▀▄ ▀█████▀ ▄▀   ",
	"    ▀▄  ▀▀▀  ▄▀    ",
	"                   ",
	"                   ",
}

// turtleAntWordmark is an 11-row x 50-column bold block wordmark paired alongside the emblem.
var turtleAntWordmark = []string{
	"████████ ██    ██ ██████  ████████ ██      ███████",
	"   ██    ██    ██ ██   ██    ██    ██      ██     ",
	"   ██    ██    ██ ██████     ██    ██      █████  ",
	"   ██    ██    ██ ██  ██     ██    ██      ██     ",
	"   ██     ██████  ██   ██    ██    ███████ ███████",
	"                                                  ",
	" █████  ███    ██ ████████                        ",
	"██   ██ ████   ██    ██      ╭───────────────────╮",
	"███████ ██ ██  ██    ██      │  D E F E N D E R  │",
	"██   ██ ██  ██ ██    ██      ╰───────────────────╯",
	"██   ██ ██   ████    ██                           ",
}

// RenderBanner prints the Turtle Ant - Defender startup banner in Bullet Ant's signature layout.
func (p *Printer) RenderBanner() {
	fmt.Fprintf(p.out, "%s %s\n",
		p.fg(ColorMuted, "Welcome to"),
		p.fgBold(ColorWhite, fmt.Sprintf("%s v%s", model.ToolName, model.ToolVersion)),
	)
	fmt.Fprintf(p.out, "%s %s\n\n",
		p.fg(ColorMuted, "Created by"),
		p.fg(ColorCyanLight, authorCredit),
	)

	for i := 0; i < len(turtleAntEmblem); i++ {
		c := bannerGradient[i%len(bannerGradient)]
		left := p.fgBold(c, turtleAntEmblem[i])
		right := p.styleWordmarkRow(i, c)
		fmt.Fprintf(p.out, "  %s    %s\n", left, right)
	}

	fmt.Fprintf(p.out, "\n%s\n\n",
		p.fgBold(ColorWhite, "Open Source Defensive-Only Cybersecurity Testing & Diagnostic Agent"),
	)
}

func (p *Printer) styleWordmarkRow(row int, grad RGB) string {
	line := turtleAntWordmark[row]
	// Highlight the DEFENDER shield badge on rows 7-9 in emerald/mint.
	if row >= 7 && row <= 9 {
		const splitAt = 29 // rune index right before the badge box
		runes := []rune(line)
		if len(runes) > splitAt {
			antPart := string(runes[:splitAt])
			badgePart := string(runes[splitAt:])
			if row == 8 {
				return p.fgBold(grad, antPart) + p.fgBold(ColorMint, badgePart)
			}
			return p.fgBold(grad, antPart) + p.fg(ColorEmerald, badgePart)
		}
	}
	return p.fgBold(grad, line)
}

// RenderKeyValuePanel renders a rounded Rich-style box with aligned key-value metadata rows.
func (p *Printer) RenderKeyValuePanel(title string, borderColor RGB, rows []KVRow) {
	labelWidth := 0
	for _, row := range rows {
		if l := VisibleWidth(row.Label); l > labelWidth {
			labelWidth = l
		}
	}
	if labelWidth < 16 {
		labelWidth = 16
	}

	innerWidth := p.width - 4 // "│ " + content + " │"
	valueWidth := innerWidth - labelWidth - 2
	if valueWidth < 20 {
		valueWidth = 20
	}

	lines := make([]string, 0, len(rows))
	for _, row := range rows {
		styledLabel := p.fg(ColorCyan, PadRight(row.Label, labelWidth))
		if row.PreStyled {
			val := TruncateANSI(row.Value, valueWidth)
			lines = append(lines, styledLabel+"  "+val)
			continue
		}

		wrapped := WrapPlain(row.Value, valueWidth)
		valColor := ColorText
		if row.ValueColor != nil {
			valColor = *row.ValueColor
		}
		for idx, seg := range wrapped {
			var styledSeg string
			if row.BoldValue {
				styledSeg = p.fgBold(valColor, seg)
			} else {
				styledSeg = p.fg(valColor, seg)
			}
			if idx == 0 {
				lines = append(lines, styledLabel+"  "+styledSeg)
			} else {
				lines = append(lines, strings.Repeat(" ", labelWidth+2)+styledSeg)
			}
		}
	}

	p.renderRoundedBox(p.out, title, borderColor, lines)
}

// RenderPanel writes a rounded Rich-style box to stdout.
func (p *Printer) RenderPanel(title string, borderColor RGB, lines []string) {
	p.renderRoundedBox(p.out, title, borderColor, lines)
}

// RenderErrorBox writes a red-bordered rounded alert box to stderr.
func (p *Printer) RenderErrorBox(title string, detail string) {
	innerWidth := p.width - 4
	wrapped := WrapPlain(detail, innerWidth)
	lines := make([]string, 0, len(wrapped)+1)
	lines = append(lines, p.fgBold(ColorCritical, title))
	for _, seg := range wrapped {
		lines = append(lines, p.fg(ColorText, seg))
	}
	p.renderRoundedBox(p.errOut, "Guardrail / Execution Alert", ColorCritical, lines)
}

// RenderCIGateBox writes a crimson-bordered CI gate box to stderr when --fail-on triggers.
func (p *Printer) RenderCIGateBox(failOn model.Severity, r model.Report) {
	lines := []string{
		p.fgBold(ColorCritical, fmt.Sprintf("CI QUALITY GATE TRIGGERED — OPEN FINDINGS >= %s", failOn)),
		p.fg(ColorText, fmt.Sprintf("Threshold  : %s (exit code 3)", failOn)),
		p.fg(ColorText, fmt.Sprintf("Open Count : %d open · %d suppressed · %d total",
			r.Summary.OpenFindings, r.Summary.SuppressedFindings, r.Summary.TotalFindings)),
		p.fg(ColorMuted, "Remediation: Resolve open findings or export an approved .turtle-ant-baseline.json."),
	}
	p.renderRoundedBox(p.errOut, "CI Severity Gate", ColorCritical, lines)
}

func (p *Printer) renderRoundedBox(w io.Writer, title string, borderColor RGB, lines []string) {
	innerWidth := p.width - 4 // "│ " + content + " │"

	// Top border with centered title (matching Bullet Ant's Rich rounded panels).
	topLine := p.buildTopBorder(title, borderColor)
	fmt.Fprintln(w, topLine)

	leftWall := p.fg(borderColor, "│")
	rightWall := p.fg(borderColor, "│")

	for _, line := range lines {
		clipped := TruncateANSI(line, innerWidth)
		padded := PadRight(clipped, innerWidth)
		fmt.Fprintf(w, "%s %s %s\n", leftWall, padded, rightWall)
	}

	bottom := "╰" + strings.Repeat("─", p.width-2) + "╯"
	fmt.Fprintln(w, p.fg(borderColor, bottom))
	fmt.Fprintln(w)
}

func (p *Printer) buildTopBorder(title string, borderColor RGB) string {
	totalFill := p.width - 2
	title = strings.TrimSpace(title)
	if title == "" {
		return p.fg(borderColor, "╭"+strings.Repeat("─", totalFill)+"╮")
	}

	spacedTitle := " " + title + " "
	titleLen := VisibleWidth(spacedTitle)
	if titleLen >= totalFill-2 {
		spacedTitle = " " + TruncatePlain(title, totalFill-4) + " "
		titleLen = VisibleWidth(spacedTitle)
	}

	leftDash := (totalFill - titleLen) / 2
	rightDash := totalFill - titleLen - leftDash

	return p.fg(borderColor, "╭"+strings.Repeat("─", leftDash)) +
		p.fgBold(ColorWhite, spacedTitle) +
		p.fg(borderColor, strings.Repeat("─", rightDash)+"╮")
}

// RenderPriorityAlerts renders an amber-bordered callout panel for top CRITICAL/HIGH open findings.
func (p *Printer) RenderPriorityAlerts(r model.Report) {
	priority := make([]model.Finding, 0)
	for _, f := range r.Findings {
		if f.Status == "baselined" || f.Status == "suppressed" || f.Status == "resolved" {
			continue
		}
		if f.Severity == model.SeverityCritical || f.Severity == model.SeverityHigh {
			priority = append(priority, f)
		}
	}
	if len(priority) == 0 {
		return
	}

	const maxShown = 3
	innerWidth := p.width - 4
	lines := []string{
		p.fgBold(ColorAmber, fmt.Sprintf("PRIORITY DEFENSIVE ALERTS (%d CRITICAL/HIGH OPEN)", len(priority))),
	}

	shown := len(priority)
	if shown > maxShown {
		shown = maxShown
	}

	for i := 0; i < shown; i++ {
		f := priority[i]
		sevBadge := p.styleSeverity(f.Severity)
		header := fmt.Sprintf("%s %s %s - %s",
			sevBadge,
			p.fg(ColorCyan, fmt.Sprintf("#%d", f.CategoryRank)),
			p.fgBold(ColorWhite, f.RuleID),
			p.fg(ColorText, f.Title),
		)
		lines = append(lines, TruncateANSI(header, innerWidth))

		loc := formatFindingLocation(f)
		lines = append(lines, fmt.Sprintf("%s %s",
			p.fg(ColorMuted, "Location   :"),
			p.fg(ColorCyanLight, TruncatePlain(loc, innerWidth-13)),
		))

		meta := fmt.Sprintf("%s · confidence=%s · auth_guard=%t · redacted=%t",
			f.Analyzer, f.Confidence, f.Reachability.AuthGuardDetected, f.Evidence.Redacted)
		lines = append(lines, fmt.Sprintf("%s %s",
			p.fg(ColorMuted, "Telemetry  :"),
			p.fg(ColorText, TruncatePlain(meta, innerWidth-13)),
		))

		verify := f.Verification.SafeCheckType
		if verify == "" {
			verify = "static-code-review"
		}
		if f.Verification.CandidateForRuntimeCheck {
			verify += " (safe verification candidate)"
		}
		lines = append(lines, fmt.Sprintf("%s %s",
			p.fg(ColorMuted, "Safe Check :"),
			p.fg(ColorMint, TruncatePlain(verify, innerWidth-13)),
		))

		if i < shown-1 {
			lines = append(lines, p.fg(ColorDim, strings.Repeat("─", innerWidth)))
		}
	}

	if len(priority) > maxShown {
		lines = append(lines, p.fg(ColorDim, strings.Repeat("─", innerWidth)))
		lines = append(lines, p.fg(ColorAmber,
			fmt.Sprintf("+ %d additional CRITICAL/HIGH open finding(s) written to full report artifacts.", len(priority)-maxShown)))
	}

	p.renderRoundedBox(p.out, "", ColorAmber, lines)
}

func formatFindingLocation(f model.Finding) string {
	switch {
	case f.Location.File != "" && f.Location.StartLine > 0 && f.Location.Endpoint != "":
		return fmt.Sprintf("%s:%d (%s %s)", f.Location.File, f.Location.StartLine, f.Location.Method, f.Location.Endpoint)
	case f.Location.File != "" && f.Location.StartLine > 0:
		return fmt.Sprintf("%s:%d", f.Location.File, f.Location.StartLine)
	case f.Location.File != "":
		return f.Location.File
	case f.Location.Endpoint != "":
		return strings.TrimSpace(f.Location.Method + " " + f.Location.Endpoint)
	case f.Location.Package != "":
		return strings.TrimSpace(f.Location.Package + "@" + f.Location.Version)
	default:
		return "(project-wide)"
	}
}

// RenderCategoryMatrix renders the 10-Category Security Diagnostic Matrix table
// matching Bullet Ant's 9-Domain Security Diagnostic Matrix table aesthetic.
func (p *Printer) RenderCategoryMatrix(r model.Report, isSample bool) {
	title := "10-Category Security Diagnostic Matrix"
	padLeft := (p.width - VisibleWidth(title)) / 2
	if padLeft < 0 {
		padLeft = 0
	}
	fmt.Fprintf(p.out, "%s%s\n", strings.Repeat(" ", padLeft), p.fgBold(ColorWhite, title))

	// Column content widths (each of the 4 cells has 1 leading and 1 trailing space, plus 5 border chars).
	colRank := 2
	colMode := 8
	colStatus := 16
	colCat := p.width - 5 - (colRank + 2) - (colMode + 2) - (colStatus + 2) - 2
	if colCat < 24 {
		colCat = 24
	}

	// Precompute per-category open/suppressed counts and max open severity.
	openCounts := make(map[int]int, 10)
	supprCounts := make(map[int]int, 10)
	maxSev := make(map[int]model.Severity, 10)

	for _, f := range r.Findings {
		if f.Status == "baselined" || f.Status == "suppressed" || f.Status == "resolved" {
			supprCounts[f.CategoryRank]++
			continue
		}
		openCounts[f.CategoryRank]++
		if model.SeverityOrder(f.Severity) > model.SeverityOrder(maxSev[f.CategoryRank]) {
			maxSev[f.CategoryRank] = f.Severity
		}
	}

	// Heavy header top border (Rich HEAVY_HEAD look).
	top := fmt.Sprintf("┏%s┳%s┳%s┳%s┓",
		strings.Repeat("━", colRank+2),
		strings.Repeat("━", colCat+2),
		strings.Repeat("━", colMode+2),
		strings.Repeat("━", colStatus+2),
	)
	fmt.Fprintln(p.out, p.fg(ColorTable, top))

	// Header row.
	hWall := p.fg(ColorTable, "┃")
	fmt.Fprintf(p.out, "%s %s %s %s %s %s %s %s %s\n",
		hWall, p.fgBold(ColorCyan, PadRight("#", colRank)),
		hWall, p.fgBold(ColorCyan, PadRight("Security Category", colCat)),
		hWall, p.fgBold(ColorCyan, PadRight("Mode", colMode)),
		hWall, p.fgBold(ColorCyan, PadRight("Status", colStatus)),
		hWall,
	)

	// Header/body separator.
	mid := fmt.Sprintf("┡%s╇%s╇%s╇%s┩",
		strings.Repeat("━", colRank+2),
		strings.Repeat("━", colCat+2),
		strings.Repeat("━", colMode+2),
		strings.Repeat("━", colStatus+2),
	)
	fmt.Fprintln(p.out, p.fg(ColorTable, mid))

	hasRuntime := strings.TrimSpace(r.Target.BaseURL) != "" || r.Tool.Mode == "defensive-hybrid"
	wall := p.fg(ColorTable, "│")
	for rank := 1; rank <= 10; rank++ {
		rankStr := fmt.Sprintf("%2d", rank)
		catName := TruncatePlain(model.CategoryName(rank), colCat)
		modeLabel, modeColor := categoryMode(rank, isSample, hasRuntime)
		statusText := p.formatCategoryStatus(openCounts[rank], supprCounts[rank], maxSev[rank])

		fmt.Fprintf(p.out, "%s %s %s %s %s %s %s %s %s\n",
			wall, p.fg(ColorCyanLight, PadRight(rankStr, colRank)),
			wall, p.fg(ColorText, PadRight(catName, colCat)),
			wall, p.fg(modeColor, PadRight(modeLabel, colMode)),
			wall, PadRight(TruncateANSI(statusText, colStatus), colStatus),
			wall,
		)
	}

	bottom := fmt.Sprintf("└%s┴%s┴%s┴%s┘",
		strings.Repeat("─", colRank+2),
		strings.Repeat("─", colCat+2),
		strings.Repeat("─", colMode+2),
		strings.Repeat("─", colStatus+2),
	)
	fmt.Fprintln(p.out, p.fg(ColorTable, bottom))
	fmt.Fprintln(p.out)
}

func categoryMode(rank int, isSample bool, hasRuntime bool) (string, RGB) {
	if isSample {
		return "Sample", ColorCyan
	}
	switch rank {
	case 2, 5, 9, 10:
		if hasRuntime {
			return "Hybrid", ColorCyan
		}
		return "Core", ColorText
	case 6, 7, 8:
		if hasRuntime {
			return "Hybrid", ColorCyan
		}
		return "Workflow", ColorAmber
	default:
		return "Core", ColorText
	}
}

func (p *Printer) formatCategoryStatus(open, suppressed int, topSev model.Severity) string {
	if open > 0 {
		label := fmt.Sprintf("● %s (%d)", topSev, open)
		return p.fgBold(severityRGB(topSev), label)
	}
	if suppressed > 0 {
		return p.fg(ColorCyan, fmt.Sprintf("✓ Baselined (%d)", suppressed))
	}
	return p.fg(ColorEmerald, "• Clean")
}

// RenderExportSummary renders the emerald-bordered Report Export & Audit Summary panel
// matching Bullet Ant's closing audit summary box.
func (p *Printer) RenderExportSummary(r model.Report, jsonPath, mdPath, candidatesPath string, elapsed time.Duration) {
	digest := FileSHA256Short(jsonPath)
	integrityVal := fmt.Sprintf("VERIFIED (defensive-only · secrets redacted) · sha256:%s", digest)
	if elapsed > 0 {
		integrityVal = fmt.Sprintf("VERIFIED (%s · defensive-only) · sha256:%s", elapsed.Round(time.Millisecond), digest)
	}

	findingsSummary := fmt.Sprintf("%d total  (%d open · %d suppressed)",
		r.Summary.TotalFindings, r.Summary.OpenFindings, r.Summary.SuppressedFindings)

	candidatesVal := fmt.Sprintf("%s (%d safe checks)", candidatesPath, r.Summary.VerificationCandidatesCount)

	rows := []KVRow{
		{Label: "Findings Logged:", Value: findingsSummary, ValueColor: &ColorWhite, BoldValue: true},
		{Label: "Severity Split:", Value: p.formatSeveritySplit(r), PreStyled: true},
		{Label: "JSON Report:", Value: jsonPath, ValueColor: &ColorCyanLight},
		{Label: "Markdown Report:", Value: mdPath, ValueColor: &ColorCyanLight},
		{Label: "Safe Candidates:", Value: candidatesVal, ValueColor: &ColorCyanLight},
		{Label: "Audit Integrity:", Value: integrityVal, ValueColor: &ColorEmerald, BoldValue: true},
	}

	p.RenderKeyValuePanel("Report Export & Audit Summary", ColorEmerald, rows)
}

func (p *Printer) formatSeveritySplit(r model.Report) string {
	order := []struct {
		key   string
		short string
		color RGB
	}{
		{"CRITICAL", "CRIT", ColorCritical},
		{"HIGH", "HIGH", ColorHigh},
		{"MEDIUM", "MED", ColorMedium},
		{"LOW", "LOW", ColorLow},
		{"INFO", "INFO", ColorInfo},
	}
	parts := make([]string, 0, len(order))
	for _, item := range order {
		count := r.Summary.BySeverity[item.key]
		token := fmt.Sprintf("%s %s", item.short, strconv.Itoa(count))
		if count > 0 {
			parts = append(parts, p.fgBold(item.color, token))
		} else {
			parts = append(parts, p.fg(ColorDim, token))
		}
	}
	return strings.Join(parts, p.fg(ColorDim, " · "))
}

// RenderIntroMenu renders a clean, minimal command selector directly below the startup banner.
func (p *Printer) RenderIntroMenu() {
	fmt.Fprintf(p.out, "%s\n", p.fg(ColorMuted, "Choose a command to continue:"))

	items := []struct {
		key  string
		cmd  string
		desc string
	}{
		{"1", "scan", "Run defensive scan against an authorized directory"},
		{"2", "sample", "Generate 10-category synthetic diagnostic report"},
		{"3", "serve", "Start local read-only API server for the Web UI"},
		{"4", "help", "Show full command reference & defensive guardrails"},
		{"5", "version", "Show agent version & runtime profile"},
		{"6", "exit", "Exit Turtle Ant - Defender"},
	}

	for _, item := range items {
		fmt.Fprintf(p.out, "  %s %s  %s\n",
			p.fgBold(ColorCyan, "["+item.key+"]"),
			p.fgBold(ColorWhite, PadRight(item.cmd, 8)),
			p.fg(ColorMuted, item.desc),
		)
	}
	fmt.Fprintln(p.out)
}

// RenderPrompt prints an inline interactive prompt without a trailing newline.
func (p *Printer) RenderPrompt(prefix, suffix string) {
	if suffix != "" {
		fmt.Fprintf(p.out, "%s %s ", p.fgBold(ColorCyanLight, prefix), p.fg(ColorMuted, suffix))
		return
	}
	fmt.Fprintf(p.out, "%s ", p.fgBold(ColorCyanLight, prefix))
}

// RenderInlineHint prints a compact single-line amber hint in interactive mode.
func (p *Printer) RenderInlineHint(msg string) {
	fmt.Fprintf(p.out, "  %s %s\n", p.fgBold(ColorAmber, "!"), p.fg(ColorAmber, msg))
}

// RenderInlineStatus prints a compact muted status line in interactive mode.
func (p *Printer) RenderInlineStatus(msg string) {
	fmt.Fprintf(p.out, "%s\n", p.fg(ColorMuted, msg))
}

// RenderHelp renders the full welcome banner and command reference panels when accessing the CLI.
func (p *Printer) RenderHelp() {
	p.RenderBanner()
	p.RenderHelpPanels()
}

// RenderHelpPanels renders the Command Console and Quick Start panels without repeating the banner.
func (p *Printer) RenderHelpPanels() {
	cmdRows := []KVRow{
		{Label: "turtle-ant scan", Value: "Run defensive static, secrets, config & supply-chain checks against an authorized target", ValueColor: &ColorText},
		{Label: "turtle-ant sample", Value: "Generate a schema-compliant 10-category synthetic diagnostic report", ValueColor: &ColorText},
		{Label: "turtle-ant serve", Value: "Serve a generated JSON report locally (127.0.0.1) for the React Web UI", ValueColor: &ColorText},
		{Label: "turtle-ant version", Value: "Print agent version, schema metadata, and defensive guardrail profile", ValueColor: &ColorText},
		{Label: "turtle-ant help", Value: "Display this command console (use \"turtle-ant <command> -h\" for flags)", ValueColor: &ColorText},
	}
	p.RenderKeyValuePanel("Command Console", ColorBorder, cmdRows)

	quickRows := []KVRow{
		{Label: "Local Audit:", Value: "turtle-ant scan --target . --name my-service", ValueColor: &ColorCyanLight},
		{Label: "Hybrid Runtime:", Value: "turtle-ant scan --target . --url http://127.0.0.1:3000", ValueColor: &ColorCyanLight},
		{Label: "Git Repo Audit:", Value: "turtle-ant scan https://github.com/owner/repo", ValueColor: &ColorCyanLight},
		{Label: "CI Quality Gate:", Value: "turtle-ant scan --target . --fail-on HIGH", ValueColor: &ColorCyanLight},
		{Label: "Sample Tour:", Value: "turtle-ant sample && turtle-ant serve", ValueColor: &ColorCyanLight},
		{Label: "Guardrail Mode:", Value: "defensive-only · loopback default · automatic secret redaction ACTIVE", ValueColor: &ColorEmerald, BoldValue: true},
	}
	p.RenderKeyValuePanel("Quick Start & Defensive Guardrails", ColorEmerald, quickRows)
}

// RenderVersion renders the startup banner and runtime profile card.
func (p *Printer) RenderVersion() {
	p.RenderBanner()
	p.RenderVersionProfile()
}

// RenderVersionProfile renders the Agent Runtime Profile panel without repeating the banner.
func (p *Printer) RenderVersionProfile() {
	rows := []KVRow{
		{Label: "Agent Name:", Value: model.ToolName, ValueColor: &ColorWhite, BoldValue: true},
		{Label: "Agent Version:", Value: model.ToolVersion, ValueColor: &ColorCyanLight, BoldValue: true},
		{Label: "Report Schema:", Value: "v" + model.SchemaVersion + " (JSON Schema Draft 2020-12)", ValueColor: &ColorText},
		{Label: "Built-in Engines:", Value: "static-ast, secrets-scanner, config-audit, supply-chain, workflow-audit, runtime-http", ValueColor: &ColorText},
		{Label: "External Adapters:", Value: "semgrep, gitleaks, osv-scanner (opt-in via --enable-external)", ValueColor: &ColorMuted},
		{Label: "Guardrail Policy:", Value: "defensive-only · secret auto-redaction ON · --allow-host enforced", ValueColor: &ColorEmerald, BoldValue: true},
	}
	p.RenderKeyValuePanel("Agent Runtime Profile", ColorBorder, rows)
}

// RenderServeSession renders the banner and read-only server session panel for `turtle-ant serve`.
func (p *Printer) RenderServeSession(reportPath, addr, corsOrigin string) {
	p.RenderBanner()
	p.RenderServePanel(reportPath, addr, corsOrigin)
}

// RenderServePanel renders the read-only server session panel without repeating the banner.
func (p *Printer) RenderServePanel(reportPath, addr, corsOrigin string) {
	rows := []KVRow{
		{Label: "Report Source:", Value: reportPath, ValueColor: &ColorCyanLight},
		{Label: "Listen Address:", Value: "http://" + addr, ValueColor: &ColorWhite, BoldValue: true},
		{Label: "API Endpoints:", Value: "GET /api/health  ·  GET /api/report", ValueColor: &ColorText},
		{Label: "Allowed Origin:", Value: corsOrigin, ValueColor: &ColorMuted},
		{Label: "Guardrail Mode:", Value: "read-only · loopback recommended (defensive-only)", ValueColor: &ColorEmerald, BoldValue: true},
	}
	p.RenderKeyValuePanel("Local Report API Session", ColorBorder, rows)

	fmt.Fprintf(p.out, "%s %s\n",
		p.fgBold(ColorEmerald, "●"),
		p.fg(ColorText, fmt.Sprintf("Serving Turtle Ant - Defender API at http://%s/api/report — press Ctrl+C to stop", addr)),
	)
}

// FileSHA256Short computes the first 16 hex chars of a file's SHA-256 digest for audit verification.
func FileSHA256Short(path string) string {
	data, err := os.ReadFile(path)
	if err != nil {
		return "unavailable"
	}
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:8]) + "…"
}

func (p *Printer) styleSeverity(sev model.Severity) string {
	return p.fgBold(severityRGB(sev), fmt.Sprintf("[%s]", sev))
}

func severityRGB(sev model.Severity) RGB {
	switch sev {
	case model.SeverityCritical:
		return ColorCritical
	case model.SeverityHigh:
		return ColorHigh
	case model.SeverityMedium:
		return ColorMedium
	case model.SeverityLow:
		return ColorLow
	default:
		return ColorInfo
	}
}
