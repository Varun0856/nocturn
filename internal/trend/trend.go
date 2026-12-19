// Package trend does the small amount of statistics nocturn needs to turn a
// history of readings into "this is unusual" and "this will run out in N days".
package trend

import (
	"math"
	"slices"
	"strings"
	"time"
)

// Point is one reading.
type Point struct {
	T time.Time
	V float64
}

// Values returns just the numbers.
func Values(pts []Point) []float64 {
	out := make([]float64, len(pts))
	for i, p := range pts {
		out[i] = p.V
	}
	return out
}

// Span is the time between the first and last point of an ordered series.
func Span(pts []Point) time.Duration {
	if len(pts) < 2 {
		return 0
	}
	return pts[len(pts)-1].T.Sub(pts[0].T)
}

// Mean is the average. An empty list gives 0.
func Mean(vs []float64) float64 {
	if len(vs) == 0 {
		return 0
	}
	sum := 0.0
	for _, v := range vs {
		sum += v
	}
	return sum / float64(len(vs))
}

// Median is the middle value. An empty list gives 0.
func Median(vs []float64) float64 {
	if len(vs) == 0 {
		return 0
	}
	s := slices.Clone(vs)
	slices.Sort(s)
	if n := len(s); n%2 == 0 {
		return (s[n/2-1] + s[n/2]) / 2
	}
	return s[len(s)/2]
}

// MAD is the median absolute deviation: how far values typically are from
// the median. Unlike a standard deviation, a few wild readings do not move it.
func MAD(vs []float64, median float64) float64 {
	dev := make([]float64, len(vs))
	for i, v := range vs {
		dev[i] = math.Abs(v - median)
	}
	return Median(dev)
}

// RobustZ says how unusual x is, in units of typical spread. The spread is
// never allowed below minSpread: a metric that has been perfectly flat has a
// spread of zero, and the slightest change would otherwise look enormous.
func RobustZ(x, median, mad, minSpread float64) float64 {
	spread := math.Max(1.4826*mad, minSpread) // 1.4826 makes MAD comparable to a standard deviation
	if spread <= 0 {
		return 0
	}
	return (x - median) / spread
}

// Fit is a straight line through a series, found by least squares.
type Fit struct {
	Slope     float64 // change per second
	Intercept float64 // value at T0
	R2        float64 // how well a line explains the data: 1 is perfect, 0 is not at all
	N         int
	T0        time.Time // the time of the first point
}

// LinearFit fits a line through the points. It needs at least three points
// that are not all at the same time.
func LinearFit(pts []Point) (Fit, bool) {
	n := len(pts)
	if n < 3 {
		return Fit{}, false
	}
	t0 := pts[0].T
	xs := make([]float64, n)
	var sx, sy float64
	for i, p := range pts {
		xs[i] = p.T.Sub(t0).Seconds()
		sx += xs[i]
		sy += p.V
	}
	mx, my := sx/float64(n), sy/float64(n)

	var sxx, sxy, syy float64
	for i, p := range pts {
		dx, dy := xs[i]-mx, p.V-my
		sxx += dx * dx
		sxy += dx * dy
		syy += dy * dy
	}
	if sxx == 0 {
		return Fit{}, false
	}
	slope := sxy / sxx
	r2 := 0.0
	if syy > 0 { // a perfectly flat series has no trend to explain
		r2 = (sxy * sxy) / (sxx * syy)
	}
	return Fit{Slope: slope, Intercept: my - slope*mx, R2: r2, N: n, T0: t0}, true
}

// At is the fitted value at time t.
func (f Fit) At(t time.Time) float64 { return f.Intercept + f.Slope*t.Sub(f.T0).Seconds() }

// PerDay is the fitted change over 24 hours.
func (f Fit) PerDay() float64 { return f.Slope * 86400 }

// maxHorizon is how far ahead a prediction is worth making.
const maxHorizon = 5 * 365 * 24 * time.Hour

// TimeUntil is how long, from the given time, until the fitted line reaches
// limit. It reports false if the line is moving away from the limit, is flat,
// or would take longer than five years.
func (f Fit) TimeUntil(limit float64, from time.Time) (time.Duration, bool) {
	if f.Slope == 0 {
		return 0, false
	}
	secs := (limit - f.At(from)) / f.Slope
	if secs < 0 || secs > maxHorizon.Seconds() {
		return 0, false
	}
	return time.Duration(secs * float64(time.Second)), true
}

// Baseline describes what a metric normally looks like.
type Baseline struct {
	Median   float64
	MAD      float64
	Seasonal bool // true when it is the normal value for this time of day
	N        int
}

const (
	seasonalRadius    = time.Hour // "this time of day" means within an hour of it
	minSeasonalDays   = 3
	minSeasonalPoints = 20
	minGeneralSpan    = 12 * time.Hour
	minGeneralPoints  = 30
)

// BaselineAt works out what is normal at the time now, from an ordered
// history that ends before the moment being judged. With at least three
// different days of data near this time of day it compares like with like;
// otherwise it falls back to everything it has, if that covers half a day.
func BaselineAt(history []Point, now time.Time) (Baseline, bool) {
	loc := now.Location()
	var seasonal []float64
	days := map[string]bool{}
	for _, p := range history {
		if clockDistance(p.T, now, loc) <= seasonalRadius {
			seasonal = append(seasonal, p.V)
			days[p.T.In(loc).Format("2006-01-02")] = true
		}
	}
	if len(days) >= minSeasonalDays && len(seasonal) >= minSeasonalPoints {
		med := Median(seasonal)
		return Baseline{Median: med, MAD: MAD(seasonal, med), Seasonal: true, N: len(seasonal)}, true
	}
	if Span(history) >= minGeneralSpan && len(history) >= minGeneralPoints {
		vs := Values(history)
		med := Median(vs)
		return Baseline{Median: med, MAD: MAD(vs, med), N: len(vs)}, true
	}
	return Baseline{}, false
}

// clockDistance is how far apart two moments are on the clock face,
// ignoring the date. 23:30 and 00:30 are an hour apart.
func clockDistance(a, b time.Time, loc *time.Location) time.Duration {
	sec := func(t time.Time) int {
		h, m, s := t.In(loc).Clock()
		return h*3600 + m*60 + s
	}
	d := sec(a) - sec(b)
	if d < 0 {
		d = -d
	}
	if d > 12*3600 {
		d = 24*3600 - d
	}
	return time.Duration(d) * time.Second
}

// Sparkline draws values as a tiny chart of at most width characters, scaled
// from the lowest to the highest value. A flat series is drawn as a flat line.
func Sparkline(vals []float64, width int) string {
	if width <= 0 || len(vals) == 0 {
		return ""
	}
	if len(vals) > width {
		vals = resample(vals, width)
	}
	lo, hi := vals[0], vals[0]
	for _, v := range vals {
		lo, hi = math.Min(lo, v), math.Max(hi, v)
	}
	levels := []rune("▁▂▃▄▅▆▇█")
	var b strings.Builder
	for _, v := range vals {
		idx := 3
		if hi > lo {
			idx = int((v-lo)/(hi-lo)*float64(len(levels)-1) + 0.5)
		}
		b.WriteRune(levels[idx])
	}
	return b.String()
}

func resample(vals []float64, width int) []float64 {
	out := make([]float64, width)
	for i := range out {
		a, b := i*len(vals)/width, (i+1)*len(vals)/width
		if b <= a {
			b = a + 1
		}
		out[i] = Mean(vals[a:b])
	}
	return out
}
