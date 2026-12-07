package tui

import (
	"slices"
	"strings"
	"testing"
	"time"
	"unicode/utf8"
)

func TestClip(t *testing.T) {
	tests := []struct {
		in    string
		width int
		want  string
	}{
		{"hello", 3, "he…"},
		{"hi", 5, "hi"},
		{"anything", 0, ""},
		{"abc", 1, "…"},
		{"line one\nline two", 40, "line one line two"},
		{"\x1b[31mred", 40, "[31mred"}, // the escape character is removed
	}
	for _, tt := range tests {
		if got := clip(tt.in, tt.width); got != tt.want {
			t.Errorf("clip(%q, %d) = %q, want %q", tt.in, tt.width, got, tt.want)
		}
	}
}

func TestWrap(t *testing.T) {
	tests := []struct {
		in    string
		width int
		want  []string
	}{
		{"the quick brown fox", 10, []string{"the quick", "brown fox"}},
		{"abcdefghijkl", 10, []string{"abcdefghij", "kl"}},
		{"a\n\nb", 20, []string{"a", "", "b"}},
		{"tab\tseparated", 20, []string{"tab separated"}},
	}
	for _, tt := range tests {
		if got := wrap(tt.in, tt.width); !slices.Equal(got, tt.want) {
			t.Errorf("wrap(%q, %d) = %q, want %q", tt.in, tt.width, got, tt.want)
		}
	}
}

func TestBarAndSpark(t *testing.T) {
	if got := bar(50, 10); got != "█████░░░░░" {
		t.Errorf("bar(50,10) = %q", got)
	}
	if got := bar(150, 4); got != "████" {
		t.Errorf("bar(150,4) = %q", got)
	}
	if got := bar(-5, 4); got != "░░░░" {
		t.Errorf("bar(-5,4) = %q", got)
	}
	if got := spark([]float64{0, 50, 100}, 10); got != "▁▅█" {
		t.Errorf("spark = %q, want ▁▅█", got)
	}
	if got := spark([]float64{0, 100, 0, 100}, 2); utf8.RuneCountInString(got) != 2 {
		t.Errorf("spark should keep only the newest 2 values, got %q", got)
	}
	if spark(nil, 5) != "" || spark([]float64{1}, 0) != "" {
		t.Error("spark of nothing should be empty")
	}
}

func TestTakeItems(t *testing.T) {
	five := [][]string{{"1"}, {"2"}, {"3"}, {"4"}, {"5"}}

	if out, hidden := takeItems(five, 3); len(out) != 2 || hidden != 3 {
		t.Errorf("budget 3: got %v, hidden %d; want 2 lines and 3 hidden (one line is kept for the note)", out, hidden)
	}
	if out, hidden := takeItems(five, 0); len(out) != 0 || hidden != 5 {
		t.Errorf("budget 0: got %v, hidden %d", out, hidden)
	}
	if out, hidden := takeItems(five[:3], 3); len(out) != 3 || hidden != 0 {
		t.Errorf("everything fits: got %v, hidden %d", out, hidden)
	}
	if out, hidden := takeItems([][]string{{"a", "b"}, {"c", "d"}}, 3); len(out) != 2 || hidden != 1 {
		t.Errorf("multi-line items: got %v, hidden %d", out, hidden)
	}
}

func TestScrollStart(t *testing.T) {
	tests := []struct{ cursor, n, rows, want int }{
		{0, 5, 10, 0},   // everything fits
		{0, 100, 10, 0}, // at the top
		{50, 100, 10, 45},
		{99, 100, 10, 90}, // at the bottom
	}
	for _, tt := range tests {
		if got := scrollStart(tt.cursor, tt.n, tt.rows); got != tt.want {
			t.Errorf("scrollStart(%d, %d, %d) = %d, want %d", tt.cursor, tt.n, tt.rows, got, tt.want)
		}
	}
}

func TestUptimeText(t *testing.T) {
	tests := map[time.Duration]string{
		26 * time.Hour:   "1d 2h",
		90 * time.Minute: "1h 30m",
		5 * time.Minute:  "5m",
	}
	for d, want := range tests {
		if got := uptimeText(d); got != want {
			t.Errorf("uptimeText(%v) = %q, want %q", d, got, want)
		}
	}
}

func TestStyling(t *testing.T) {
	if red("") != "" {
		t.Error("styling an empty string should give an empty string")
	}
	if !strings.HasPrefix(red("x"), "\x1b[31m") || !strings.HasSuffix(red("x"), reset) {
		t.Errorf("red(x) = %q", red("x"))
	}
	if got := visibleLen(red("abc") + bold("de")); got != 5 {
		t.Errorf("visibleLen = %d, want 5", got)
	}
	if got := padRight(red("ab"), 5); visibleLen(got) != 5 {
		t.Errorf("padRight gave %d visible columns", visibleLen(got))
	}
	if got := stripStyles(bold(red("x"))); got != "x" {
		t.Errorf("stripStyles = %q", got)
	}
}

func TestFitLine(t *testing.T) {
	long := red(strings.Repeat("a", 50))
	if got := fitLine(long, 20); visibleLen(got) > 20 {
		t.Errorf("fitLine left %d columns", visibleLen(got))
	}
	short := red("ab")
	if got := fitLine(short, 20); got != short {
		t.Error("fitLine should leave a line that fits alone")
	}
}

func TestPanelIsExactlyTheRequestedWidth(t *testing.T) {
	lines := []string{"plain", red("coloured"), strings.Repeat("x", 80)} // the last is too long
	for _, w := range []int{20, 40, 77} {
		got := panel("Title", lines, w)
		if len(got) != len(lines)+2 {
			t.Fatalf("panel has %d lines, want %d", len(got), len(lines)+2)
		}
		for i, l := range got {
			if visibleLen(l) != w {
				t.Errorf("width %d, line %d is %d columns: %q", w, i, visibleLen(l), stripStyles(l))
			}
		}
		if !strings.HasPrefix(stripStyles(got[0]), "┌") || !strings.HasPrefix(stripStyles(got[len(got)-1]), "└") {
			t.Errorf("panel corners are wrong:\n%s", strings.Join(got, "\n"))
		}
	}
}

func TestSideBySide(t *testing.T) {
	got := sideBySide([]string{"aa", "bb", "cc"}, []string{"1"}, 4, 2)
	want := []string{"aa    1", "bb    ", "cc    "}
	if !slices.Equal(got, want) {
		t.Errorf("got %q, want %q", got, want)
	}
}

func TestJoinLR(t *testing.T) {
	if got := joinLR("left", "right", 20); visibleLen(got) != 20 || !strings.HasPrefix(got, "left") || !strings.HasSuffix(got, "right") {
		t.Errorf("joinLR = %q", got)
	}
	if got := joinLR("left", "right", 8); got != "left" {
		t.Errorf("when both do not fit the left side should win, got %q", got)
	}
}

func TestLimitLines(t *testing.T) {
	lines := []string{"1", "2", "3", "4"}
	if got := limitLines(lines, 10); len(got) != 4 {
		t.Errorf("under the limit: %v", got)
	}
	got := limitLines(lines, 3)
	if len(got) != 3 || stripStyles(got[2]) != "…" {
		t.Errorf("limitLines = %q", got)
	}
}
