package tui

import (
	"fmt"
	"math"
	"regexp"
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
func inverse(s string) string { return style("7", s) }
func boldRed(s string) string { return style("1;31", s) }

var sgrRe = regexp.MustCompile(`\x1b\[[0-9;]*m`)

// stripStyles removes the colour codes this package adds.
func stripStyles(s string) string { return sgrRe.ReplaceAllString(s, "") }

func runeLen(s string) int { return utf8.RuneCountInString(s) }

// visibleLen is how many columns s takes on screen, ignoring colour codes.
func visibleLen(s string) int { return runeLen(stripStyles(s)) }

// padRight adds spaces until s is w columns wide.
func padRight(s string, w int) string {
	n := visibleLen(s)
	if n >= w {
		return s
	}
	return s + strings.Repeat(" ", w-n)
}

var lineSafe = strings.NewReplacer("\n", " ", "\t", " ")

// oneLine makes text that came from the machine safe to draw on one screen
// line: no escape codes that could redraw the screen, no line breaks.
func oneLine(s string) string { return lineSafe.Replace(redact.Controls(s)) }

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

// fitLine guarantees a styled line is at most w columns, dropping its colours
// if it has to be cut. It is the safety net behind every layout.
func fitLine(s string, w int) string {
	if visibleLen(s) <= w {
		return s
	}
	return clip(stripStyles(s), w)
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

const sparkLevels = "▁▂▃▄▅▆▇█"

// spark draws the newest values (each 0-100) as a tiny chart of at most width
// characters.
func spark(vals []float64, width int) string {
	if width <= 0 || len(vals) == 0 {
		return ""
	}
	if len(vals) > width {
		vals = vals[len(vals)-width:]
	}
	levels := []rune(sparkLevels)
	var b strings.Builder
	for _, v := range vals {
		v = math.Max(0, math.Min(100, v))
		b.WriteRune(levels[int(v/100*float64(len(levels)-1)+0.5)])
	}
	return b.String()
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

// scrollStart picks the first visible row so the cursor stays in view,
// centred when there is room.
func scrollStart(cursor, n, rows int) int {
	if n <= rows {
		return 0
	}
	return max(0, min(cursor-rows/2, n-rows))
}

// panel draws lines inside a box that is exactly w columns wide. Callers keep
// lines within w-4 columns; fitLine cuts any that are not.
func panel(title string, lines []string, w int) []string {
	if w < 10 {
		return lines
	}
	inner := w - 4
	title = clip(title, w-6)

	out := make([]string, 0, len(lines)+2)
	out = append(out, dim("┌─ ")+bold(title)+dim(" "+strings.Repeat("─", max(w-5-runeLen(title), 0))+"┐"))
	side := dim("│")
	for _, l := range lines {
		out = append(out, side+" "+padRight(fitLine(l, inner), inner)+" "+side)
	}
	return append(out, dim("└"+strings.Repeat("─", w-2)+"┘"))
}

// sideBySide places two blocks next to each other. Left lines are padded to
// lw columns; gap is the space between the blocks.
func sideBySide(left, right []string, lw, gap int) []string {
	out := make([]string, max(len(left), len(right)))
	for i := range out {
		var l, r string
		if i < len(left) {
			l = left[i]
		}
		if i < len(right) {
			r = right[i]
		}
		out[i] = padRight(l, lw) + strings.Repeat(" ", gap) + r
	}
	return out
}

// joinLR puts left and right at the two ends of a w-column line. If they do
// not both fit, the left side wins.
func joinLR(left, right string, w int) string {
	gap := w - visibleLen(left) - visibleLen(right)
	if gap < 2 {
		return left
	}
	return left + strings.Repeat(" ", gap) + right
}

func limitLines(lines []string, n int) []string {
	if n <= 0 || len(lines) <= n {
		return lines
	}
	return append(append([]string{}, lines[:n-1]...), dim("…"))
}

func indentAll(lines []string, prefix string) []string {
	out := make([]string, len(lines))
	for i, l := range lines {
		out[i] = prefix + l
	}
	return out
}
