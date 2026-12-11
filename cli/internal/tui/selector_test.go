package tui

import (
	"bytes"
	"io"
	"strings"
	"testing"
)

type sliceKeyReader struct {
	events []KeyEvent
	pos    int
}

func (s *sliceKeyReader) ReadKey() (KeyEvent, error) {
	if s.pos >= len(s.events) {
		return KeyEvent{}, io.EOF
	}
	ev := s.events[s.pos]
	s.pos++
	return ev, nil
}

func TestSelectMenuInteractive_ArrowNavigationAndWrapAround(t *testing.T) {
	opts := []MenuOption{
		{ID: "scan", Label: "scan", Description: "Run scan"},
		{ID: "sample", Label: "sample", Description: "Run sample"},
		{ID: "serve", Label: "serve", Description: "Run serve"},
		{ID: "help", Label: "help", Description: "Show help"},
		{ID: "version", Label: "version", Description: "Show version"},
		{ID: "exit", Label: "exit", Description: "Quit"},
	}

	var out, errOut bytes.Buffer
	p := NewWithOptions(&out, &errOut, true, 94)

	// Start at 0 (scan) -> Up wraps to 5 (exit) -> Down wraps to 0 -> Down (1) -> Down (2) -> Enter
	kr := &sliceKeyReader{events: []KeyEvent{
		{Key: KeyUp},
		{Key: KeyDown},
		{Key: KeyDown},
		{Key: KeyDown},
		{Key: KeyEnter},
	}}

	idx, ok := p.selectMenuInteractive("Choose a command to run", "Use ↑/↓ arrows and Enter", opts, kr)
	if !ok || idx != 2 {
		t.Fatalf("selectMenuInteractive() = (%d, %t), want (2, true)", idx, ok)
	}

	raw := out.String()
	// Verify cursor hide/show and in-place redraw escape sequences were emitted.
	if !strings.Contains(raw, "\x1b[?25l") || !strings.Contains(raw, "\x1b[?25h") {
		t.Errorf("expected cursor hide/show escape codes in interactive render")
	}
	if !strings.Contains(raw, "\x1b[6A") {
		t.Errorf("expected in-place cursor-up redraw escape sequence \\x1b[6A")
	}
	plain := StripANSI(raw)
	if !strings.Contains(plain, "❯ 3. serve") || !strings.Contains(plain, "✓") {
		t.Errorf("expected final highlighted option '❯ 3. serve ... ✓' in output")
	}
}

func TestSelectMenuInteractive_DigitShortcutAndCancel(t *testing.T) {
	opts := []MenuOption{
		{ID: "scan", Label: "scan", Description: "Run scan"},
		{ID: "help", Label: "help", Description: "Show help"},
		{ID: "version", Label: "version", Description: "Show version"},
	}

	var out, errOut bytes.Buffer
	p := NewWithOptions(&out, &errOut, false, 94)

	idx, ok := p.selectMenuInteractive("Choose", "", opts, &sliceKeyReader{events: []KeyEvent{
		{Key: KeyDigit, Digit: 3},
	}})
	if !ok || idx != 2 {
		t.Fatalf("digit shortcut = (%d, %t), want (2, true)", idx, ok)
	}

	out.Reset()
	idx, ok = p.selectMenuInteractive("Choose", "", opts, &sliceKeyReader{events: []KeyEvent{
		{Key: KeyEsc},
	}})
	if ok || idx != -1 {
		t.Fatalf("escape cancel = (%d, %t), want (-1, false)", idx, ok)
	}
}
