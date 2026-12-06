package tui

import (
	"slices"
	"strings"
	"testing"
	"time"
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

func TestBar(t *testing.T) {
	tests := []struct {
		pct   float64
		width int
		want  string
	}{
		{50, 10, "█████░░░░░"},
		{150, 4, "████"},
		{-5, 4, "░░░░"},
		{50, 0, ""},
	}
	for _, tt := range tests {
		if got := bar(tt.pct, tt.width); got != tt.want {
			t.Errorf("bar(%v, %d) = %q, want %q", tt.pct, tt.width, got, tt.want)
		}
	}
}

func TestTakeItems(t *testing.T) {
	five := [][]string{{"1"}, {"2"}, {"3"}, {"4"}, {"5"}}

	out, hidden := takeItems(five, 3)
	if len(out) != 2 || hidden != 3 {
		t.Errorf("budget 3: got %v, hidden %d; want 2 lines and 3 hidden (one line is kept for the note)", out, hidden)
	}
	out, hidden = takeItems(five, 0)
	if len(out) != 0 || hidden != 5 {
		t.Errorf("budget 0: got %v, hidden %d", out, hidden)
	}
	out, hidden = takeItems(five[:3], 3)
	if len(out) != 3 || hidden != 0 {
		t.Errorf("everything fits: got %v, hidden %d", out, hidden)
	}
	out, hidden = takeItems([][]string{{"a", "b"}, {"c", "d"}}, 3)
	if len(out) != 2 || hidden != 1 {
		t.Errorf("multi-line items: got %v, hidden %d", out, hidden)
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

func TestStylesWrapOnlyNonEmptyText(t *testing.T) {
	if red("") != "" {
		t.Error("styling an empty string should give an empty string")
	}
	if !strings.HasPrefix(red("x"), "\x1b[31m") || !strings.HasSuffix(red("x"), reset) {
		t.Errorf("red(x) = %q", red("x"))
	}
}
