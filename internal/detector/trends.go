package detector

import (
	"cmp"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/Varun0856/nocturn/internal/trend"
)

// History is what the trend rules read. *store.Store provides it.
type History interface {
	Series(name string, from, to time.Time, step time.Duration) ([]trend.Point, error)
	Names(prefix string) ([]string, error)
}

const (
	trendStep      = 5 * time.Minute
	diskWindow     = 72 * time.Hour
	minDiskHistory = 12 * time.Hour
	leakWindow     = 48 * time.Hour
	minLeakHistory = 6 * time.Hour
	recentWindow   = 15 * time.Minute
	baselineWindow = 7 * 24 * time.Hour
	minFitR2       = 0.8
	minDiskGrowth  = 50 << 20  // bytes a day: a disk filling slower than this is not news
	minLeakBytes   = 200 << 20 // a process that grew by less than this is not a leak
	minTrendPoints = 24
)

// TrendFindings looks at the history for slow problems that a single
// snapshot cannot show: a filesystem that is filling up, a process whose
// memory keeps growing, and readings that are unusual for this time of day.
// A history that cannot be read is skipped, not an error: trends are a bonus.
func TrendFindings(h History, now time.Time, cfg Config) []Finding {
	if h == nil {
		return nil
	}
	var out []Finding
	out = append(out, diskFullFindings(h, now, cfg)...)
	out = append(out, leakFindings(h, now, cfg)...)
	out = append(out, anomalyFindings(h, now, cfg)...)
	return out
}

func diskFullFindings(h History, now time.Time, cfg Config) []Finding {
	if cfg.DiskFullWarn <= 0 && cfg.DiskFullCrit <= 0 {
		return nil
	}
	names, err := h.Names("disk.free_bytes:")
	if err != nil {
		return nil
	}
	var out []Finding
	for _, name := range names {
		mount := strings.TrimPrefix(name, "disk.free_bytes:")
		pts, err := h.Series(name, now.Add(-diskWindow), now.Add(time.Second), trendStep)
		if err != nil || len(pts) < minTrendPoints || trend.Span(pts) < minDiskHistory {
			continue
		}
		fit, ok := trend.LinearFit(pts)
		if !ok || fit.R2 < minFitR2 || fit.Slope >= 0 {
			continue
		}
		perDay := -fit.PerDay()
		if perDay < minDiskGrowth {
			continue
		}
		left, ok := fit.TimeUntil(0, now)
		if !ok {
			continue
		}

		var sev Severity
		switch {
		case cfg.DiskFullCrit > 0 && left <= cfg.DiskFullCrit:
			sev = Critical
		case cfg.DiskFullWarn > 0 && left <= cfg.DiskFullWarn:
			sev = Warning
		default:
			continue
		}
		out = append(out, Finding{
			ID: "trend-disk-full:" + mount, Severity: sev, Subject: mount,
			Title:  fmt.Sprintf("Filesystem %s will be full in about %s at the current rate", mount, humanSpan(left)),
			Detail: fmt.Sprintf("It has been filling by %s a day over the last %s", sizeText(perDay), humanSpan(trend.Span(pts))),
		})
	}
	return out
}

func leakFindings(h History, now time.Time, cfg Config) []Finding {
	if cfg.LeakGrowth <= 1 {
		return nil
	}
	names, err := h.Names("proc.rss:")
	if err != nil {
		return nil
	}
	memTotal := latestValue(h, "mem.total_bytes", now)

	var out []Finding
	for _, name := range names {
		proc := strings.TrimPrefix(name, "proc.rss:")
		pts, err := h.Series(name, now.Add(-leakWindow), now.Add(time.Second), trendStep)
		if err != nil || len(pts) < minTrendPoints || trend.Span(pts) < minLeakHistory {
			continue
		}
		fit, ok := trend.LinearFit(pts)
		if !ok || fit.R2 < minFitR2 || fit.Slope <= 0 {
			continue
		}
		// Compare the first and last tenth of the series, which smooths over
		// a single odd reading at either end.
		edge := max(len(pts)/10, 1)
		first := trend.Mean(trend.Values(pts[:edge]))
		last := trend.Mean(trend.Values(pts[len(pts)-edge:]))
		if first <= 0 || last/first < cfg.LeakGrowth || last-first < minLeakBytes {
			continue
		}

		sev := Warning
		detail := fmt.Sprintf("Growing by about %s an hour", sizeText(fit.Slope*3600))
		if memTotal > 0 {
			if left, ok := fit.TimeUntil(memTotal, now); ok && left <= 24*time.Hour {
				sev = Critical
				detail += fmt.Sprintf("; at this rate it would use all the memory in about %s", humanSpan(left))
			}
		}
		out = append(out, Finding{
			ID: "trend-leak:" + proc, Severity: sev, Subject: proc,
			Title: fmt.Sprintf("Process %s has grown from %s to %s over %s (a possible memory leak)",
				proc, sizeText(first), sizeText(last), humanSpan(trend.Span(pts))),
			Detail: detail,
		})
	}
	return out
}

// anomalyMetrics are the readings compared with what is normal. minSpread
// stops a perfectly steady metric from making a small change look huge, and
// minDelta stops a small change from being reported however unusual it is.
var anomalyMetrics = []struct {
	name, label string
	percent     bool
	minSpread   float64
	minDelta    float64
}{
	{"cpu.percent", "CPU use", true, 5, 20},
	{"mem.used_percent", "Memory use", true, 3, 15},
	{"load.5", "Load", false, 0.5, 1.5},
	{"pressure.cpu.some", "CPU pressure", true, 3, 10},
	{"pressure.mem.some", "Memory pressure", true, 2, 8},
	{"pressure.io.some", "Disk pressure", true, 3, 10},
}

func anomalyFindings(h History, now time.Time, cfg Config) []Finding {
	if cfg.AnomalyZ <= 0 {
		return nil
	}
	var out []Finding
	for _, m := range anomalyMetrics {
		recent, err := h.Series(m.name, now.Add(-recentWindow), now.Add(time.Second), 0)
		if err != nil || len(recent) < 3 {
			continue
		}
		past, err := h.Series(m.name, now.Add(-baselineWindow), now.Add(-time.Hour), trendStep)
		if err != nil {
			continue
		}
		base, ok := trend.BaselineAt(past, now)
		if !ok {
			continue
		}

		// Judge the last quarter hour, not the last reading, so a single spike is ignored.
		current := trend.Mean(trend.Values(recent))
		z := trend.RobustZ(current, base.Median, base.MAD, m.minSpread)
		if current-base.Median < m.minDelta || z < cfg.AnomalyZ {
			continue
		}

		sev := Info
		if z >= 2*cfg.AnomalyZ {
			sev = Warning
		}
		when := ""
		if base.Seasonal {
			when = " for this time of day"
		}
		out = append(out, Finding{
			ID: "trend-unusual:" + m.name, Severity: sev, Subject: m.label,
			Title: fmt.Sprintf("%s is unusually high%s: %s now, usually about %s",
				m.label, when, valueText(current, m.percent), valueText(base.Median, m.percent)),
			Detail: fmt.Sprintf("Averaged over the last %d minutes, compared with %d earlier readings", int(recentWindow.Minutes()), base.N),
		})
	}
	return out
}

func latestValue(h History, name string, now time.Time) float64 {
	pts, err := h.Series(name, now.Add(-time.Hour), now.Add(time.Second), 0)
	if err != nil || len(pts) == 0 {
		return 0
	}
	return pts[len(pts)-1].V
}

func valueText(v float64, percent bool) string {
	if percent {
		return fmt.Sprintf("%.0f%%", v)
	}
	return fmt.Sprintf("%.1f", v)
}

func sizeText(b float64) string {
	switch {
	case b >= 1<<30:
		return fmt.Sprintf("%.1f GiB", b/(1<<30))
	case b >= 1<<20:
		return fmt.Sprintf("%.0f MiB", b/(1<<20))
	default:
		return fmt.Sprintf("%.0f KiB", b/(1<<10))
	}
}

func humanSpan(d time.Duration) string {
	unit := func(n int, name string) string {
		if n == 1 {
			return fmt.Sprintf("1 %s", name)
		}
		return fmt.Sprintf("%d %ss", n, name)
	}
	switch {
	case d < time.Hour:
		return unit(max(int(d.Minutes()), 1), "minute")
	case d < 48*time.Hour:
		return unit(int(d.Hours()+0.5), "hour")
	default:
		return unit(int(d.Hours()/24+0.5), "day")
	}
}

// Sort puts the most urgent findings first, then orders them by ID.
func Sort(findings []Finding) {
	slices.SortFunc(findings, func(a, b Finding) int {
		if c := cmp.Compare(b.Severity, a.Severity); c != 0 {
			return c
		}
		return strings.Compare(a.ID, b.ID)
	})
}

// Merge combines lists of findings into one sorted list. If an ID appears
// more than once, the first one wins.
func Merge(lists ...[]Finding) []Finding {
	seen := map[string]bool{}
	var out []Finding
	for _, list := range lists {
		for _, f := range list {
			if !seen[f.ID] {
				seen[f.ID] = true
				out = append(out, f)
			}
		}
	}
	Sort(out)
	return out
}
