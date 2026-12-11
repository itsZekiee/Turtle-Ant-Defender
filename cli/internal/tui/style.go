package tui

import (
	"fmt"
	"io"
	"os"
	"regexp"
	"strings"
	"unicode/utf8"
)

// RGB represents a 24-bit terminal foreground color.
type RGB struct {
	R int
	G int
	B int
}

// Defensive blue-team palette inspired by Turtle Ant - Defender's Web UI
// and the structured terminal aesthetics of Bullet Ant.
var (
	ColorCyanLight = RGB{103, 232, 249} // #67E8F9
	ColorCyan      = RGB{56, 189, 248}  // #38BDF8
	ColorSky       = RGB{14, 165, 233}  // #0EA5E9
	ColorCobalt    = RGB{2, 132, 199}   // #0284C7
	ColorTeal      = RGB{20, 184, 166}  // #14B8A6
	ColorEmerald   = RGB{16, 185, 129}  // #10B981
	ColorMint      = RGB{110, 231, 183} // #6EE7B7

	ColorWhite   = RGB{241, 245, 249} // #F1F5F9
	ColorText    = RGB{226, 232, 240} // #E2E8F0
	ColorMuted   = RGB{148, 163, 184} // #94A3B8
	ColorDim     = RGB{100, 116, 139} // #64748B
	ColorBorder  = RGB{56, 189, 248}  // #38BDF8
	ColorTable   = RGB{71, 85, 105}   // #475569

	ColorCritical = RGB{239, 68, 68}  // #EF4444
	ColorHigh     = RGB{249, 115, 22} // #F97316
	ColorAmber    = RGB{245, 158, 11} // #F59E0B
	ColorMedium   = RGB{234, 179, 8}  // #EAB308
	ColorLow      = RGB{34, 197, 94}  // #22C55E
	ColorInfo     = RGB{56, 189, 248} // #38BDF8
)

const (
	ansiReset = "\x1b[0m"
	ansiBold  = "\x1b[1m"
	ansiDim   = "\x1b[2m"

	defaultBoxWidth = 94
)

var ansiPattern = regexp.MustCompile(`\x1b\[[0-9;]*[a-zA-Z]`)

// Printer renders styled defensive terminal UI components with automatic ANSI/Windows VT handling.
type Printer struct {
	out    io.Writer
	errOut io.Writer
	color  bool
	width  int
}

// New creates a Printer targeting out/errOut. ANSI color is enabled automatically when
// writing to an interactive terminal (or when FORCE_COLOR is set) unless disabled via
// noColor or the NO_COLOR environment variable.
func New(out, errOut io.Writer, noColor bool) *Printer {
	enableVirtualTerminal()
	if out == nil {
		out = os.Stdout
	}
	if errOut == nil {
		errOut = os.Stderr
	}
	return &Printer{
		out:    out,
		errOut: errOut,
		color:  shouldEnableColor(out, noColor),
		width:  defaultBoxWidth,
	}
}

// NewWithOptions creates a Printer with explicit color and width controls (useful for tests).
func NewWithOptions(out, errOut io.Writer, color bool, width int) *Printer {
	if out == nil {
		out = os.Stdout
	}
	if errOut == nil {
		errOut = os.Stderr
	}
	if width < 64 {
		width = defaultBoxWidth
	}
	return &Printer{
		out:    out,
		errOut: errOut,
		color:  color,
		width:  width,
	}
}

func shouldEnableColor(out io.Writer, noColor bool) bool {
	if noColor {
		return false
	}
	if strings.TrimSpace(os.Getenv("NO_COLOR")) != "" {
		return false
	}
	if fc := strings.TrimSpace(os.Getenv("FORCE_COLOR")); fc != "" && fc != "0" {
		return true
	}
	if strings.EqualFold(strings.TrimSpace(os.Getenv("TERM")), "dumb") {
		return false
	}
	f, ok := out.(*os.File)
	if !ok {
		return false
	}
	info, err := f.Stat()
	if err != nil {
		return false
	}
	return (info.Mode() & os.ModeCharDevice) != 0
}

func (p *Printer) fg(c RGB, s string) string {
	if !p.color || s == "" {
		return s
	}
	return fmt.Sprintf("\x1b[38;2;%d;%d;%dm%s%s", c.R, c.G, c.B, s, ansiReset)
}

func (p *Printer) fgBold(c RGB, s string) string {
	if !p.color || s == "" {
		return s
	}
	return fmt.Sprintf("%s\x1b[38;2;%d;%d;%dm%s%s", ansiBold, c.R, c.G, c.B, s, ansiReset)
}

func (p *Printer) bold(s string) string {
	if !p.color || s == "" {
		return s
	}
	return ansiBold + s + ansiReset
}

func (p *Printer) dim(s string) string {
	if !p.color || s == "" {
		return s
	}
	return ansiDim + s + ansiReset
}

// StripANSI removes all ANSI SGR/CSI escape codes from a string.
func StripANSI(s string) string {
	return ansiPattern.ReplaceAllString(s, "")
}

// VisibleWidth returns the terminal display column count of s ignoring ANSI escape sequences.
func VisibleWidth(s string) int {
	return utf8.RuneCountInString(StripANSI(s))
}

// PadRight pads s with trailing spaces until its visible width reaches width.
func PadRight(s string, width int) string {
	vis := VisibleWidth(s)
	if vis >= width {
		return s
	}
	return s + strings.Repeat(" ", width-vis)
}

// TruncatePlain truncates a plain (non-ANSI) string to maxWidth runes with an ellipsis if needed.
func TruncatePlain(s string, maxWidth int) string {
	if maxWidth <= 0 {
		return ""
	}
	runes := []rune(s)
	if len(runes) <= maxWidth {
		return s
	}
	if maxWidth == 1 {
		return "…"
	}
	return string(runes[:maxWidth-1]) + "…"
}

// TruncateANSI truncates a string that may contain ANSI codes to maxWidth visible runes,
// cleanly appending an ANSI reset if escape sequences were encountered.
func TruncateANSI(s string, maxWidth int) string {
	if maxWidth <= 0 {
		return ""
	}
	if VisibleWidth(s) <= maxWidth {
		return s
	}

	var b strings.Builder
	vis := 0
	limit := maxWidth - 1
	hasANSI := false

	for i := 0; i < len(s); {
		if s[i] == '\x1b' && i+1 < len(s) && s[i+1] == '[' {
			end := i + 2
			for end < len(s) && !((s[end] >= 'A' && s[end] <= 'Z') || (s[end] >= 'a' && s[end] <= 'z')) {
				end++
			}
			if end < len(s) {
				b.WriteString(s[i : end+1])
				hasANSI = true
				i = end + 1
				continue
			}
		}
		r, size := utf8.DecodeRuneInString(s[i:])
		if vis >= limit {
			break
		}
		b.WriteRune(r)
		vis++
		i += size
	}
	b.WriteRune('…')
	if hasANSI {
		b.WriteString(ansiReset)
	}
	return b.String()
}

// WrapPlain wraps plain text on word boundaries (or hard-splits long tokens/paths) to maxWidth.
func WrapPlain(s string, maxWidth int) []string {
	if maxWidth <= 0 {
		return []string{""}
	}
	s = strings.TrimSpace(s)
	if s == "" {
		return []string{""}
	}
	if utf8.RuneCountInString(s) <= maxWidth {
		return []string{s}
	}

	var lines []string
	words := strings.Fields(s)
	cur := ""
	for _, w := range words {
		wLen := utf8.RuneCountInString(w)
		if cur == "" {
			if wLen <= maxWidth {
				cur = w
				continue
			}
			// Hard-split overly long token (such as a long Windows path or URL).
			runes := []rune(w)
			for len(runes) > maxWidth {
				lines = append(lines, string(runes[:maxWidth]))
				runes = runes[maxWidth:]
			}
			cur = string(runes)
			continue
		}
		if utf8.RuneCountInString(cur)+1+wLen <= maxWidth {
			cur += " " + w
			continue
		}
		lines = append(lines, cur)
		if wLen <= maxWidth {
			cur = w
		} else {
			runes := []rune(w)
			for len(runes) > maxWidth {
				lines = append(lines, string(runes[:maxWidth]))
				runes = runes[maxWidth:]
			}
			cur = string(runes)
		}
	}
	if cur != "" {
		lines = append(lines, cur)
	}
	return lines
}
