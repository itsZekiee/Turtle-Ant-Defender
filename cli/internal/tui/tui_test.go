package tui

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/itsZekiee/Turtle-Ant-Defender/cli/internal/model"
	"github.com/itsZekiee/Turtle-Ant-Defender/cli/internal/sample"
)

func TestVisibleWidthAndTruncateANSI(t *testing.T) {
	styled := "\x1b[1m\x1b[38;2;56;189;248mTurtle Ant\x1b[0m"
	if got := StripANSI(styled); got != "Turtle Ant" {
		t.Fatalf("StripANSI() = %q, want %q", got, "Turtle Ant")
	}
	if got := VisibleWidth(styled); got != 10 {
		t.Fatalf("VisibleWidth() = %d, want 10", got)
	}

	trunc := TruncateANSI(styled, 7)
	if got := VisibleWidth(trunc); got != 7 {
		t.Fatalf("TruncateANSI visible width = %d, want 7 (raw=%q)", got, trunc)
	}
	if !strings.HasSuffix(StripANSI(trunc), "…") {
		t.Fatalf("TruncateANSI should end with ellipsis, got %q", StripANSI(trunc))
	}
}

func TestBannerAndPanelsExactAlignment(t *testing.T) {
	for _, color := range []bool{false, true} {
		var out, errOut bytes.Buffer
		const width = 94
		p := NewWithOptions(&out, &errOut, color, width)

		r := sample.GenerateReport()
		p.RenderBanner()
		p.RenderKeyValuePanel("Active Diagnostic Session", ColorBorder, []KVRow{
			{Label: "Scan ID:", Value: r.ScanID, ValueColor: &ColorWhite, BoldValue: true},
			{Label: "Target Scope:", Value: "very-long-target-name (C:\\Users\\developer\\workspace\\deeply\\nested\\project\\directory\\service)", ValueColor: &ColorCyanLight},
			{Label: "Guardrail Mode:", Value: "defensive-only · Secret Auto-Redaction ACTIVE", ValueColor: &ColorEmerald, BoldValue: true},
		})
		p.RenderPriorityAlerts(r)
		p.RenderCategoryMatrix(r, true)
		p.RenderExportSummary(r, "docs/samples/sample-report.json", "docs/samples/sample-report.md", "docs/samples/verification_candidates.json", 42*time.Millisecond)
		p.RenderCIGateBox(model.SeverityHigh, r)

		plainOut := StripANSI(out.String())
		if !strings.Contains(plainOut, "Welcome to Turtle Ant - Defender") {
			t.Fatalf("color=%t: missing welcome header", color)
		}
		if !strings.Contains(plainOut, "Created by CodeWithZeke & Zypher Studio - Developer Group") {
			t.Fatalf("color=%t: missing author credit", color)
		}
		if !strings.Contains(plainOut, "D E F E N D E R") {
			t.Fatalf("color=%t: missing DEFENDER badge", color)
		}
		if !strings.Contains(plainOut, "10-Category Security Diagnostic Matrix") {
			t.Fatalf("color=%t: missing 10-category matrix title", color)
		}
		if !strings.Contains(plainOut, "Report Export & Audit Summary") {
			t.Fatalf("color=%t: missing export summary title", color)
		}
		for rank := 1; rank <= 10; rank++ {
			cat := model.CategoryName(rank)
			if !strings.Contains(plainOut, cat) {
				t.Fatalf("color=%t: missing category #%d (%q) in matrix", color, rank, cat)
			}
		}

		// Verify every boxed/table line aligns to exact width.
		assertBoxLinesWidth(t, plainOut, width, color)
		assertBoxLinesWidth(t, StripANSI(errOut.String()), width, color)
	}
}

func assertBoxLinesWidth(t *testing.T, text string, want int, color bool) {
	t.Helper()
	for idx, line := range strings.Split(text, "\n") {
		if strings.HasPrefix(line, "╭") || strings.HasPrefix(line, "│") || strings.HasPrefix(line, "╰") ||
			strings.HasPrefix(line, "┏") || strings.HasPrefix(line, "┃") || strings.HasPrefix(line, "┡") || strings.HasPrefix(line, "└") {
			if got := VisibleWidth(line); got != want {
				t.Errorf("color=%t line %d width = %d, want %d:\n%s", color, idx+1, got, want, line)
			}
		}
	}
}

func TestHelpVersionAndServeRender(t *testing.T) {
	var out, errOut bytes.Buffer
	p := NewWithOptions(&out, &errOut, false, 94)

	p.RenderHelp()
	p.RenderVersion()
	p.RenderServeSession("reports/turtle-ant-report.json", "127.0.0.1:8787", "http://localhost:5173")

	got := out.String()
	for _, needle := range []string{
		"Command Console",
		"Quick Start & Defensive Guardrails",
		"Agent Runtime Profile",
		"Local Report API Session",
		"http://127.0.0.1:8787",
	} {
		if !strings.Contains(got, needle) {
			t.Errorf("expected output to contain %q", needle)
		}
	}
	assertBoxLinesWidth(t, got, 94, false)
}

func TestFileSHA256Short(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "report.json")
	if err := os.WriteFile(path, []byte(`{"ok":true}`), 0o600); err != nil {
		t.Fatalf("write temp file: %v", err)
	}

	got := FileSHA256Short(path)
	if !strings.HasSuffix(got, "…") || VisibleWidth(got) != 17 {
		t.Fatalf("FileSHA256Short() = %q, expected 16 hex chars + ellipsis", got)
	}
	if missing := FileSHA256Short(filepath.Join(dir, "missing.json")); missing != "unavailable" {
		t.Fatalf("FileSHA256Short(missing) = %q, want %q", missing, "unavailable")
	}
}
