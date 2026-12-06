package tui

import (
	"fmt"
	"math"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/Varun0856/nocturn/internal/redact"
)

const reset = "\x1b[0m"

// Colours are plain ANSI codes. Bubble Tea v2 lowers them to whatever the
// terminal supports, and drops them when output is not a terminal.
func style(code, s string) string {
	if s == "" {
		return s
	}
	return "\x1b[" + code + "m" + s + reset
}

func bold(s string) string    { return style("1", s) }
func dim(s string) string     { return style("2", s) }
func red(s string) string     { return style("31", s) }
func green(s string) string   { return style("32", s) }
func yellow(s string) string  { return style("33", s) }
func cyan(s string) string    { return style("36", s) }
func heading(s string) string { return bold(cyan(s)) }

var lineSafe = strings.NewReplacer("\n", " ", "\t", " ")

// oneLine makes text that came from the machine safe to draw on one screen
// line: no escape codes that could redraw the screen, no line breaks.
func oneLine(s string) string { return lineSafe.Replace(redact.Controls(s)) }

func runeLen(s string) int { return utf8.RuneCountInString(s) }

// clip shortens s to at most width characters, ending in "…" when it cuts.
// Wide characters (some CJK and emoji) take two cells and are not counted
// as such; machine names are almost always plain ASCII.
func clip(s string, width int) string {
	s = oneLine(s)
	if width <= 0 {
		return ""
	}
	if runeLen(s) <= width {
		return s
	}
	if width == 1 {
		return "…"
	}
	return string([]rune(s)[:width-1]) + "…"
}

// wrap breaks s into lines of at most width characters, splitting at spaces
// and cutting words that are longer than a line. Blank lines are kept.
func wrap(s string, width int) []string {
	if width < 10 {
		width = 10
	}
	s = strings.ReplaceAll(redact.Controls(s), "\t", " ")

	var lines []string
	for _, para := range strings.Split(s, "\n") {
		words := strings.Fields(para)
		if len(words) == 0 {
			lines = append(lines, "")
			continue
		}
		cur := ""
		for _, w := range words {
			for runeLen(w) > width {
				if cur != "" {
					lines = append(lines, cur)
					cur = ""
				}
				r := []rune(w)
				lines = append(lines, string(r[:width]))
				w = string(r[width:])
			}
			switch {
			case cur == "":
				cur = w
			case runeLen(cur)+1+runeLen(w) <= width:
				cur += " " + w
			default:
				lines = append(lines, cur)
				cur = w
			}
		}
		if cur != "" {
			lines = append(lines, cur)
		}
	}
	return lines
}

// bar draws a gauge such as "█████░░░░░".
func bar(pct float64, width int) string {
	if width < 1 {
		return ""
	}
	pct = math.Max(0, math.Min(100, pct))
	filled := int(math.Round(pct / 100 * float64(width)))
	return strings.Repeat("█", filled) + strings.Repeat("░", width-filled)
}

func gib(n uint64) float64 { return float64(n) / (1 << 30) }

func uptimeText(d time.Duration) string {
	days := int(d.Hours()) / 24
	hours := int(d.Hours()) % 24
	mins := int(d.Minutes()) % 60
	switch {
	case days > 0:
		return fmt.Sprintf("%dd %dh", days, hours)
	case hours > 0:
		return fmt.Sprintf("%dh %dm", hours, mins)
	default:
		return fmt.Sprintf("%dm", mins)
	}
}

// takeItems adds whole items, each a group of lines, while they fit in
// budget lines. If some are left out it keeps one line free for the caller's
// "… N more" note and reports how many were left out.
func takeItems(items [][]string, budget int) ([]string, int) {
	var out []string
	for i, it := range items {
		remaining := len(items) - i
		reserve := 0
		if remaining > 1 {
			reserve = 1
		}
		if len(out)+len(it)+reserve > budget {
			return out, remaining
		}
		out = append(out, it...)
	}
	return out, 0
}
