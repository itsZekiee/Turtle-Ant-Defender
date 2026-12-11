package tui

import (
	"bufio"
	"fmt"
	"io"
	"strconv"
	"strings"
)

// Key identifies a normalized navigation or selection keystroke.
type Key int

const (
	KeyNone Key = iota
	KeyUp
	KeyDown
	KeyEnter
	KeyEsc
	KeyCancel
	KeyDigit
)

// KeyEvent represents a single decoded keyboard interaction.
type KeyEvent struct {
	Key   Key
	Digit int
}

// KeyReader reads single keystrokes for arrow-key menu navigation.
type KeyReader interface {
	ReadKey() (KeyEvent, error)
}

// MenuOption describes one selectable command entry in the interactive launcher.
type MenuOption struct {
	ID          string
	Label       string
	Description string
}

// SelectMenu renders a Claude Code-style interactive selector below the startup banner.
// When attached to a live terminal, developers navigate with ↑/↓ (or j/k) and press Enter
// (or a 1-N shortcut key). When stdin is non-interactive (piped/tests), it gracefully falls
// back to a line-based prompt while returning the chosen option index and any extra args.
func (p *Printer) SelectMenu(heading, subtitle string, options []MenuOption, in io.Reader) (idx int, extraArgs []string, cancelled bool) {
	if len(options) == 0 {
		return -1, nil, true
	}

	kr, cleanup, isTTY := openRawKeyReader(in)
	if isTTY {
		defer cleanup()
		chosen, ok := p.selectMenuInteractive(heading, subtitle, options, kr)
		if !ok {
			return -1, nil, true
		}
		return chosen, nil, false
	}

	return p.selectMenuFallback(heading, subtitle, options, in)
}

// selectMenuInteractive runs the live ↑/↓ + Enter redraw loop using the supplied KeyReader.
func (p *Printer) selectMenuInteractive(heading, subtitle string, options []MenuOption, kr KeyReader) (int, bool) {
	p.renderMenuHeader(heading, subtitle)

	selected := 0
	// Hide cursor while navigating for flicker-free redraws.
	fmt.Fprint(p.out, "\x1b[?25l")
	defer fmt.Fprint(p.out, "\x1b[?25h")

	p.drawMenuOptions(options, selected, false)

	for {
		ev, err := kr.ReadKey()
		if err != nil {
			fmt.Fprintln(p.out)
			return -1, false
		}

		switch ev.Key {
		case KeyUp:
			selected = (selected - 1 + len(options)) % len(options)
			p.redrawMenuOptions(options, selected)
		case KeyDown:
			selected = (selected + 1) % len(options)
			p.redrawMenuOptions(options, selected)
		case KeyDigit:
			if ev.Digit >= 1 && ev.Digit <= len(options) {
				selected = ev.Digit - 1
				p.redrawMenuOptions(options, selected)
				fmt.Fprintln(p.out)
				return selected, true
			}
		case KeyEnter:
			fmt.Fprintln(p.out)
			return selected, true
		case KeyEsc, KeyCancel:
			fmt.Fprintln(p.out)
			return -1, false
		}
	}
}

func (p *Printer) renderMenuHeader(heading, subtitle string) {
	fmt.Fprintf(p.out, "%s\n", p.fgBold(ColorWhite, heading))
	if subtitle != "" {
		fmt.Fprintf(p.out, "%s\n", p.fg(ColorMuted, subtitle))
	}
	fmt.Fprintln(p.out)
}

func (p *Printer) redrawMenuOptions(options []MenuOption, selected int) {
	// Move cursor back up to the first option row and redraw each row cleanly.
	fmt.Fprintf(p.out, "\x1b[%dA", len(options))
	p.drawMenuOptions(options, selected, true)
}

func (p *Printer) drawMenuOptions(options []MenuOption, selected int, clearEOL bool) {
	labelWidth := 0
	for _, opt := range options {
		if w := VisibleWidth(opt.Label); w > labelWidth {
			labelWidth = w
		}
	}
	if labelWidth < 8 {
		labelWidth = 8
	}

	for i, opt := range options {
		num := fmt.Sprintf("%d.", i+1)
		paddedLabel := PadRight(opt.Label, labelWidth)
		var line string
		if i == selected {
			pointer := p.fgBold(ColorCyan, "❯")
			numStyled := p.fg(ColorMuted, num)
			labelStyled := p.fgBold(ColorEmerald, paddedLabel)
			descStyled := p.fg(ColorText, opt.Description)
			check := p.fgBold(ColorEmerald, "✓")
			line = fmt.Sprintf("%s %s %s  %s %s", pointer, numStyled, labelStyled, descStyled, check)
		} else {
			numStyled := p.fg(ColorDim, num)
			labelStyled := p.fgBold(ColorWhite, paddedLabel)
			descStyled := p.fg(ColorMuted, opt.Description)
			line = fmt.Sprintf("  %s %s  %s", numStyled, labelStyled, descStyled)
		}

		if clearEOL {
			fmt.Fprintf(p.out, "\r%s\x1b[K\n", line)
		} else {
			fmt.Fprintf(p.out, "%s\n", line)
		}
	}
}

func (p *Printer) selectMenuFallback(heading, subtitle string, options []MenuOption, in io.Reader) (int, []string, bool) {
	p.renderMenuHeader(heading, subtitle)
	p.drawMenuOptions(options, 0, false)
	fmt.Fprintln(p.out)

	scanner := bufio.NewScanner(in)
	for {
		p.RenderPrompt("turtle-ant ›", "")
		if !scanner.Scan() {
			fmt.Fprintln(p.out)
			return -1, nil, true
		}

		raw := strings.TrimSpace(scanner.Text())
		if raw == "" {
			continue
		}
		parts := strings.Fields(raw)
		token := strings.ToLower(parts[0])
		extra := parts[1:]

		if n, err := strconv.Atoi(token); err == nil && n >= 1 && n <= len(options) {
			return n - 1, extra, false
		}
		for i, opt := range options {
			if strings.EqualFold(opt.ID, token) || strings.EqualFold(opt.Label, token) {
				return i, extra, false
			}
		}
		if token == "q" || token == "quit" {
			for i, opt := range options {
				if opt.ID == "exit" {
					return i, nil, false
				}
			}
			return -1, nil, true
		}
		if token == "?" || token == "-h" || token == "--help" {
			for i, opt := range options {
				if opt.ID == "help" {
					return i, nil, false
				}
			}
		}
		if token == "-v" || token == "--version" {
			for i, opt := range options {
				if opt.ID == "version" {
					return i, nil, false
				}
			}
		}

		p.RenderInlineHint(fmt.Sprintf("Unknown selection %q — choose 1-%d or a command name.", parts[0], len(options)))
	}
}
