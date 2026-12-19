package trend

import (
	"math"
	"testing"
	"time"
)

var base = time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)

func series(n int, step time.Duration, f func(i int) float64) []Point {
	pts := make([]Point, n)
	for i := range pts {
		pts[i] = Point{T: base.Add(time.Duration(i) * step), V: f(i)}
	}
	return pts
}

func near(a, b, tol float64) bool { return math.Abs(a-b) <= tol }

func TestMeanMedianMAD(t *testing.T) {
	if Mean(nil) != 0 || Median(nil) != 0 {
		t.Error("an empty list should give 0")
	}
	if got := Mean([]float64{1, 2, 3, 6}); got != 3 {
		t.Errorf("Mean = %v", got)
	}
	if got := Median([]float64{5, 1, 3}); got != 3 {
		t.Errorf("odd Median = %v", got)
	}
	if got := Median([]float64{4, 1, 3, 2}); got != 2.5 {
		t.Errorf("even Median = %v", got)
	}
	in := []float64{9, 1, 5}
	Median(in)
	if in[0] != 9 {
		t.Error("Median must not reorder its input")
	}
	// One wild reading barely moves the MAD.
	vs := []float64{10, 11, 9, 10, 10, 1000}
	if mad := MAD(vs, Median(vs)); mad > 1 {
		t.Errorf("MAD = %v, want it to ignore the outlier", mad)
	}
}

func TestRobustZ(t *testing.T) {
	if got := RobustZ(80, 10, 0, 5); got != 14 {
		t.Errorf("a flat history should use the minimum spread: %v", got)
	}
	if got := RobustZ(10, 10, 3, 0.1); got != 0 {
		t.Errorf("the median itself is not unusual: %v", got)
	}
	if got := RobustZ(5, 5, 0, 0); got != 0 {
		t.Errorf("no spread at all must not divide by zero: %v", got)
	}
	if RobustZ(2, 10, 1, 0.5) >= 0 {
		t.Error("a value below the median should be negative")
	}
}

func TestLinearFitOfAPerfectLine(t *testing.T) {
	pts := series(10, time.Hour, func(i int) float64 { return 100 - 2*float64(i) })
	fit, ok := LinearFit(pts)
	if !ok {
		t.Fatal("no fit")
	}
	if !near(fit.R2, 1, 1e-9) || !near(fit.PerDay(), -48, 1e-6) || fit.N != 10 {
		t.Errorf("fit = %+v", fit)
	}
	last := pts[len(pts)-1].T
	if !near(fit.At(last), 82, 1e-6) {
		t.Errorf("At(last) = %v", fit.At(last))
	}
	left, ok := fit.TimeUntil(0, last)
	if !ok || !near(left.Hours(), 41, 0.01) {
		t.Errorf("TimeUntil = %v, %v; want 41h", left, ok)
	}
}

func TestLinearFitRefusesWhatItCannotFit(t *testing.T) {
	if _, ok := LinearFit(series(2, time.Hour, func(i int) float64 { return float64(i) })); ok {
		t.Error("two points are not enough")
	}
	same := []Point{{base, 1}, {base, 2}, {base, 3}}
	if _, ok := LinearFit(same); ok {
		t.Error("points all at the same time have no slope")
	}
}

func TestFlatAndNoisySeriesHaveNoTrend(t *testing.T) {
	flat, _ := LinearFit(series(20, time.Hour, func(int) float64 { return 7 }))
	if flat.Slope != 0 || flat.R2 != 0 {
		t.Errorf("flat fit = %+v", flat)
	}
	if _, ok := flat.TimeUntil(0, base); ok {
		t.Error("a flat line never reaches anything")
	}

	noisy, _ := LinearFit(series(40, time.Hour, func(i int) float64 { return float64(i % 2 * 50) }))
	if noisy.R2 > 0.1 {
		t.Errorf("a saw-tooth should not look like a trend, R2 = %v", noisy.R2)
	}
}

func TestTimeUntilOnlyLooksForward(t *testing.T) {
	rising := series(10, time.Hour, func(i int) float64 { return float64(i) })
	fit, _ := LinearFit(rising)
	last := rising[9].T
	if _, ok := fit.TimeUntil(-5, last); ok {
		t.Error("a rising line is moving away from a limit below it")
	}
	if left, ok := fit.TimeUntil(19, last); !ok || !near(left.Hours(), 10, 0.01) {
		t.Errorf("TimeUntil = %v, %v", left, ok)
	}

	slow := series(10, time.Hour, func(i int) float64 { return float64(i) * 1e-12 })
	fit, _ = LinearFit(slow)
	if _, ok := fit.TimeUntil(1, slow[9].T); ok {
		t.Error("a prediction more than five years away is not worth making")
	}
}

// busyAfternoons is 80 between 13:00 and 16:00 and 10 otherwise.
func busyAfternoons(t time.Time) float64 {
	if h := t.Hour(); h >= 13 && h < 16 {
		return 80
	}
	return 10
}

func history(now time.Time, days int, f func(time.Time) float64) []Point {
	var pts []Point
	for t := now.Add(-time.Duration(days) * 24 * time.Hour); t.Before(now.Add(-time.Hour)); t = t.Add(5 * time.Minute) {
		pts = append(pts, Point{T: t, V: f(t)})
	}
	return pts
}

func TestBaselineComparesLikeWithLike(t *testing.T) {
	now := time.Date(2026, 12, 6, 14, 5, 0, 0, time.UTC)
	b, ok := BaselineAt(history(now, 6, busyAfternoons), now)
	if !ok || !b.Seasonal || b.Median != 80 {
		t.Errorf("at 14:05 the normal value is 80: %+v, %v", b, ok)
	}

	night := time.Date(2026, 12, 6, 3, 5, 0, 0, time.UTC)
	b, ok = BaselineAt(history(night, 6, busyAfternoons), night)
	if !ok || !b.Seasonal || b.Median != 10 {
		t.Errorf("at 03:05 the normal value is 10: %+v, %v", b, ok)
	}
}

func TestBaselineWrapsAroundMidnight(t *testing.T) {
	now := time.Date(2026, 12, 6, 23, 45, 0, 0, time.UTC)
	f := func(t time.Time) float64 {
		if t.Hour() == 23 || t.Hour() == 0 {
			return 50
		}
		return 5
	}
	b, ok := BaselineAt(history(now, 6, f), now)
	if !ok || !b.Seasonal || b.Median != 50 {
		t.Errorf("23:45 and 00:30 are close on the clock: %+v, %v", b, ok)
	}
}

func TestBaselineFallsBackToEverythingThenGivesUp(t *testing.T) {
	now := time.Date(2026, 12, 6, 14, 5, 0, 0, time.UTC)

	// Only a day of history: not enough days to compare like with like.
	b, ok := BaselineAt(history(now, 1, busyAfternoons), now)
	if !ok || b.Seasonal {
		t.Errorf("a day of history should give a general baseline: %+v, %v", b, ok)
	}

	// Six hours is not enough for anything.
	short := history(now, 1, busyAfternoons)
	short = short[len(short)-72:]
	if _, ok := BaselineAt(short, now); ok {
		t.Error("six hours of history should not produce a baseline")
	}
	if _, ok := BaselineAt(nil, now); ok {
		t.Error("no history, no baseline")
	}
}

func TestSparkline(t *testing.T) {
	if got := Sparkline([]float64{0, 5, 10}, 10); got != "▁▅█" {
		t.Errorf("got %q", got)
	}
	if got := Sparkline([]float64{3, 3, 3}, 10); got != "▄▄▄" {
		t.Errorf("a flat series should be a flat line, got %q", got)
	}
	long := make([]float64, 100)
	for i := range long {
		long[i] = float64(i)
	}
	if got := []rune(Sparkline(long, 20)); len(got) != 20 || got[0] != '▁' || got[19] != '█' {
		t.Errorf("a long series should be squeezed to the width: %q", string(got))
	}
	if Sparkline(nil, 5) != "" || Sparkline([]float64{1}, 0) != "" {
		t.Error("nothing to draw")
	}
}

func TestSpanAndValues(t *testing.T) {
	pts := series(5, time.Hour, func(i int) float64 { return float64(i) })
	if Span(pts) != 4*time.Hour || Span(pts[:1]) != 0 || Span(nil) != 0 {
		t.Errorf("Span = %v", Span(pts))
	}
	if v := Values(pts); len(v) != 5 || v[4] != 4 {
		t.Errorf("Values = %v", v)
	}
}
