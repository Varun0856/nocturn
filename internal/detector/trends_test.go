package detector

import (
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Varun0856/nocturn/internal/trend"
)

type fakeHistory struct{ series map[string][]trend.Point }

func (f fakeHistory) Series(name string, from, to time.Time, _ time.Duration) ([]trend.Point, error) {
	var out []trend.Point
	for _, p := range f.series[name] {
		if !p.T.Before(from) && p.T.Before(to) {
			out = append(out, p)
		}
	}
	return out, nil
}

func (f fakeHistory) Names(prefix string) ([]string, error) {
	var out []string
	for name := range f.series {
		if strings.HasPrefix(name, prefix) {
			out = append(out, name)
		}
	}
	slices.Sort(out)
	return out, nil
}

var trendNow = time.Date(2026, 12, 6, 14, 5, 0, 0, time.UTC)

// ending produces n points, five minutes apart, the last one at now.
func ending(n int, f func(i int) float64) []trend.Point {
	pts := make([]trend.Point, n)
	for i := range pts {
		pts[i] = trend.Point{T: trendNow.Add(-time.Duration(n-1-i) * 5 * time.Minute), V: f(i)}
	}
	return pts
}

const (
	gibF = float64(1 << 30)
	mibF = float64(1 << 20)
)

func trendByID(fs []Finding) map[string]Finding {
	m := map[string]Finding{}
	for _, f := range fs {
		m[f.ID] = f
	}
	return m
}

func TestDiskFillingFindings(t *testing.T) {
	// 48 hours at 5-minute steps: 576 points.
	filling := func(startGiB, perDayGiB float64) fakeHistory {
		return fakeHistory{series: map[string][]trend.Point{
			"disk.free_bytes:/var": ending(576, func(i int) float64 {
				days := float64(i) * 5 / (60 * 24)
				return (startGiB - perDayGiB*days) * gibF
			}),
		}}
	}

	// 20 GiB falling by 5 GiB a day: 10 GiB left now, two days to go.
	f := trendByID(TrendFindings(filling(20, 5), trendNow, DefaultConfig()))["trend-disk-full:/var"]
	if f.Severity != Warning || !strings.Contains(f.Title, "/var will be full in about 2 days") || !strings.Contains(f.Detail, "5.0 GiB a day") {
		t.Errorf("finding = %+v", f)
	}

	// 20 GiB falling by 8 GiB a day: 4 GiB left, half a day to go.
	f = trendByID(TrendFindings(filling(20, 8), trendNow, DefaultConfig()))["trend-disk-full:/var"]
	if f.Severity != Critical || !strings.Contains(f.Title, "12 hours") {
		t.Errorf("finding = %+v", f)
	}

	// 100 GiB falling by 1 GiB a day: 98 days left, far beyond a week.
	if got := TrendFindings(filling(100, 1), trendNow, DefaultConfig()); len(got) != 0 {
		t.Errorf("plenty of time left: %+v", got)
	}
}

func TestDiskTrendIsIgnoredWhenItShouldBe(t *testing.T) {
	cfg := DefaultConfig()
	at := func(f func(i int) float64, n int) map[string][]trend.Point {
		return map[string][]trend.Point{"disk.free_bytes:/": ending(n, f)}
	}
	falling := func(i int) float64 { return 20*gibF - float64(i)*20*mibF }

	tests := map[string]fakeHistory{
		"too little history": {at(falling, 60)}, // five hours
		"rising":             {at(func(i int) float64 { return 20*gibF + float64(i)*20*mibF }, 576)},
		"flat":               {at(func(int) float64 { return 20 * gibF }, 576)},
		"a sawtooth is not a trend": {at(func(i int) float64 {
			return 20*gibF - float64(i%48)*100*mibF // log rotation: it fills, then resets
		}, 576)},
		"filling too slowly to matter": {at(func(i int) float64 { return 100*gibF - float64(i)*0.001*mibF }, 576)},
	}
	for name, h := range tests {
		if got := TrendFindings(h, trendNow, cfg); len(got) != 0 {
			t.Errorf("%s: got %+v", name, got)
		}
	}

	cfg.DiskFullWarn, cfg.DiskFullCrit = 0, 0
	h := fakeHistory{at(func(i int) float64 { return (20 - 8*float64(i)*5/(60*24)) * gibF }, 576)}
	if got := TrendFindings(h, trendNow, cfg); len(got) != 0 {
		t.Errorf("zero turns the rule off: %+v", got)
	}
}

func TestMemoryLeakFindings(t *testing.T) {
	// 24 hours (288 points): 1 GiB growing to 3 GiB.
	growing := func(from, to float64) map[string][]trend.Point {
		return map[string][]trend.Point{
			"proc.rss:postgres": ending(288, func(i int) float64 { return (from + (to-from)*float64(i)/287) * gibF }),
		}
	}

	w := trendByID(TrendFindings(fakeHistory{growing(1, 3)}, trendNow, DefaultConfig()))["trend-leak:postgres"]
	if w.Severity != Warning || !strings.Contains(w.Title, "grown from") || !strings.Contains(w.Title, "possible memory leak") {
		t.Errorf("finding = %+v", w)
	}

	// The same growth on a machine with 4 GiB would use everything in about 12 hours.
	h := fakeHistory{growing(1, 3)}
	h.series["mem.total_bytes"] = ending(12, func(int) float64 { return 4 * gibF })
	c := trendByID(TrendFindings(h, trendNow, DefaultConfig()))["trend-leak:postgres"]
	if c.Severity != Critical || !strings.Contains(c.Detail, "use all the memory in about 12 hours") {
		t.Errorf("finding = %+v", c)
	}
}

func TestMemoryGrowthThatIsNotALeak(t *testing.T) {
	cfg := DefaultConfig()
	line := func(from, to float64, n int) fakeHistory {
		return fakeHistory{map[string][]trend.Point{
			"proc.rss:app": ending(n, func(i int) float64 { return from + (to-from)*float64(i)/float64(n-1) }),
		}}
	}
	tests := map[string]fakeHistory{
		"grew less than one and a half times": line(1*gibF, 1.3*gibF, 288),
		"grew by too little to matter":        line(50*mibF, 100*mibF, 288),
		"shrinking":                           line(3*gibF, 1*gibF, 288),
		"too little history":                  line(1*gibF, 3*gibF, 40),
	}
	for name, h := range tests {
		if got := TrendFindings(h, trendNow, cfg); len(got) != 0 {
			t.Errorf("%s: got %+v", name, got)
		}
	}
	cfg.LeakGrowth = 0
	if got := TrendFindings(line(1*gibF, 3*gibF, 288), trendNow, cfg); len(got) != 0 {
		t.Errorf("zero turns the rule off: %+v", got)
	}
}

// unusual builds a week of history plus the last quarter hour.
func unusual(now time.Time, past func(time.Time) float64, recent float64) fakeHistory {
	var pts []trend.Point
	for t := now.Add(-7 * 24 * time.Hour); t.Before(now.Add(-time.Hour)); t = t.Add(5 * time.Minute) {
		pts = append(pts, trend.Point{T: t, V: past(t)})
	}
	for t := now.Add(-14 * time.Minute); !t.After(now); t = t.Add(time.Minute) {
		pts = append(pts, trend.Point{T: t, V: recent})
	}
	return fakeHistory{map[string][]trend.Point{"cpu.percent": pts}}
}

func busyAfternoons(t time.Time) float64 {
	if h := t.Hour(); h >= 13 && h < 16 {
		return 80
	}
	return 10
}

func TestUnusualForThisTimeOfDay(t *testing.T) {
	cfg := DefaultConfig()

	// 80% at 14:05 is normal when every afternoon is busy.
	if got := TrendFindings(unusual(trendNow, busyAfternoons, 80), trendNow, cfg); len(got) != 0 {
		t.Errorf("a busy afternoon should not be unusual: %+v", got)
	}

	// The same 80% at 03:05 is very unusual.
	night := time.Date(2026, 12, 6, 3, 5, 0, 0, time.UTC)
	f := trendByID(TrendFindings(unusual(night, busyAfternoons, 80), night, cfg))["trend-unusual:cpu.percent"]
	if f.Severity != Warning || !strings.Contains(f.Title, "CPU use is unusually high for this time of day") ||
		!strings.Contains(f.Title, "80% now, usually about 10%") {
		t.Errorf("finding = %+v", f)
	}
}

func TestUnusualWithoutEnoughDaysUsesAGeneralBaseline(t *testing.T) {
	cfg := DefaultConfig()
	var pts []trend.Point
	for t := trendNow.Add(-20 * time.Hour); t.Before(trendNow.Add(-time.Hour)); t = t.Add(5 * time.Minute) {
		pts = append(pts, trend.Point{T: t, V: 10})
	}
	for t := trendNow.Add(-14 * time.Minute); !t.After(trendNow); t = t.Add(time.Minute) {
		pts = append(pts, trend.Point{T: t, V: 80})
	}
	f := trendByID(TrendFindings(fakeHistory{map[string][]trend.Point{"cpu.percent": pts}}, trendNow, cfg))["trend-unusual:cpu.percent"]
	if f.ID == "" || strings.Contains(f.Title, "time of day") {
		t.Errorf("finding = %+v (a general baseline should not claim to be about the time of day)", f)
	}
}

func TestUnusualNeedsARealChange(t *testing.T) {
	cfg := DefaultConfig()
	flat := func(time.Time) float64 { return 10 }

	if got := TrendFindings(unusual(trendNow, flat, 25), trendNow, cfg); len(got) != 0 {
		t.Errorf("15 points above normal is under the 20-point minimum: %+v", got)
	}
	if got := TrendFindings(unusual(trendNow, flat, 5), trendNow, cfg); len(got) != 0 {
		t.Errorf("a drop is not reported: %+v", got)
	}

	cfg.AnomalyZ = 0
	if got := TrendFindings(unusual(trendNow, flat, 90), trendNow, cfg); len(got) != 0 {
		t.Errorf("zero turns the rule off: %+v", got)
	}
}

func TestUnusualNeedsHistoryAndRecentReadings(t *testing.T) {
	cfg := DefaultConfig()
	flat := func(time.Time) float64 { return 10 }

	short := unusual(trendNow, flat, 90)
	short.series["cpu.percent"] = short.series["cpu.percent"][len(short.series["cpu.percent"])-60:] // only the recent minutes
	if got := TrendFindings(short, trendNow, cfg); len(got) != 0 {
		t.Errorf("no baseline: %+v", got)
	}

	noRecent := unusual(trendNow, flat, 90)
	pts := noRecent.series["cpu.percent"]
	noRecent.series["cpu.percent"] = pts[:len(pts)-15]
	if got := TrendFindings(noRecent, trendNow, cfg); len(got) != 0 {
		t.Errorf("no recent readings: %+v", got)
	}
}

func TestTrendFindingsWithoutAHistory(t *testing.T) {
	if got := TrendFindings(nil, trendNow, DefaultConfig()); got != nil {
		t.Errorf("got %+v", got)
	}
	if got := TrendFindings(fakeHistory{}, trendNow, DefaultConfig()); len(got) != 0 {
		t.Errorf("got %+v", got)
	}
}

func TestMergeAndSort(t *testing.T) {
	a := []Finding{{ID: "b", Severity: Warning, Title: "from a"}, {ID: "z", Severity: Info}}
	b := []Finding{{ID: "b", Severity: Critical, Title: "from b"}, {ID: "a", Severity: Critical}, {ID: "c", Severity: Warning}}
	got := Merge(a, nil, b)

	var ids []string
	for _, f := range got {
		ids = append(ids, f.ID)
	}
	if want := "a b c z"; strings.Join(ids, " ") != want {
		t.Errorf("order = %v, want %s (critical first, then warning, then info; ties by id)", ids, want)
	}
	for _, f := range got {
		if f.ID == "b" && f.Title != "from a" {
			t.Error("when an ID repeats, the first list wins")
		}
	}
	if Merge() != nil {
		t.Error("merging nothing gives nothing")
	}
}

func TestHumanSpan(t *testing.T) {
	tests := map[time.Duration]string{
		30 * time.Second:   "1 minute",
		40 * time.Minute:   "40 minutes",
		time.Hour:          "1 hour",
		5 * time.Hour:      "5 hours",
		47 * time.Hour:     "47 hours",
		72 * time.Hour:     "3 days",
		24 * 7 * time.Hour: "7 days",
	}
	for d, want := range tests {
		if got := humanSpan(d); got != want {
			t.Errorf("humanSpan(%v) = %q, want %q", d, got, want)
		}
	}
}

func TestSizeText(t *testing.T) {
	tests := map[float64]string{512 * 1024: "512 KiB", 300 * mibF: "300 MiB", 2.5 * gibF: "2.5 GiB"}
	for b, want := range tests {
		if got := sizeText(b); got != want {
			t.Errorf("sizeText(%v) = %q, want %q", b, got, want)
		}
	}
}
