// Package prom exposes nocturn's own readings in the Prometheus text format.
// It is written by hand, so it needs no dependency, and it opens a port only
// when asked to.
package prom

import (
	"context"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Varun0856/nocturn/internal/agent"
	"github.com/Varun0856/nocturn/internal/detector"
)

// Exporter holds the latest readings and serves them.
type Exporter struct {
	version, commit string

	mu       sync.Mutex
	metrics  map[string]float64
	findings []detector.Finding
	samples  uint64
	failures uint64
	last     time.Time
	duration time.Duration
}

// New returns an Exporter that reports the given build.
func New(version, commit string) *Exporter {
	return &Exporter{version: version, commit: commit, metrics: map[string]float64{}}
}

// Observe records the result of one agent sample.
func (e *Exporter) Observe(s agent.Sample) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if s.Err != nil {
		e.failures++
		return
	}
	e.samples++
	e.metrics, e.findings, e.last, e.duration = s.Metrics, s.Findings, s.Time, s.Duration
}

var labelEscaper = strings.NewReplacer(`\`, `\\`, `"`, `\"`, "\n", `\n`)

type sample struct {
	labels string
	value  float64
}

type family struct {
	help, kind string
	samples    []sample
}

// split turns a recorded metric name such as "disk.used_percent:/data" into a
// Prometheus name and a label.
func split(metric string) (name, labelKey, labelValue string) {
	base, value, hasLabel := strings.Cut(metric, ":")
	name = "nocturn_" + strings.Map(func(r rune) rune {
		if r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '_' {
			return r
		}
		return '_'
	}, base)
	if !hasLabel {
		return name, "", ""
	}
	switch {
	case strings.HasPrefix(base, "disk.") || strings.HasPrefix(base, "inodes."):
		return name, "mount", value
	case strings.HasPrefix(base, "proc."):
		return name, "process", value
	}
	return name, "label", value
}

func labels(kv ...string) string {
	parts := make([]string, 0, len(kv)/2)
	for i := 0; i+1 < len(kv); i += 2 {
		parts = append(parts, kv[i]+`="`+labelEscaper.Replace(kv[i+1])+`"`)
	}
	if len(parts) == 0 {
		return ""
	}
	return "{" + strings.Join(parts, ",") + "}"
}

func (e *Exporter) families() map[string]*family {
	e.mu.Lock()
	defer e.mu.Unlock()
	fams := map[string]*family{}
	add := func(name, help, kind, lbl string, v float64) {
		if math.IsNaN(v) || math.IsInf(v, 0) {
			return
		}
		f := fams[name]
		if f == nil {
			f = &family{help: help, kind: kind}
			fams[name] = f
		}
		f.samples = append(f.samples, sample{lbl, v})
	}

	for metric, v := range e.metrics {
		name, key, val := split(metric)
		lbl := ""
		if key != "" {
			lbl = labels(key, val)
		}
		add(name, "A reading recorded by the nocturn agent.", "gauge", lbl, v)
	}

	counts := map[string]float64{"info": 0, "warning": 0, "critical": 0}
	for _, f := range e.findings {
		sev := f.Severity.String()
		counts[sev]++
		add("nocturn_finding", "1 for each problem nocturn currently sees.", "gauge", labels("id", f.ID, "severity", sev), 1)
	}
	for sev, n := range counts {
		add("nocturn_findings", "How many problems nocturn currently sees, by severity.", "gauge", labels("severity", sev), n)
	}

	add("nocturn_build_info", "The nocturn build.", "gauge", labels("version", e.version, "commit", e.commit), 1)
	add("nocturn_agent_samples_total", "Samples the agent has recorded.", "counter", "", float64(e.samples))
	add("nocturn_agent_sample_errors_total", "Samples that failed.", "counter", "", float64(e.failures))
	add("nocturn_agent_sample_duration_seconds", "How long the last sample took.", "gauge", "", e.duration.Seconds())
	if !e.last.IsZero() {
		add("nocturn_agent_last_sample_timestamp_seconds", "When the last sample was taken.", "gauge", "", float64(e.last.Unix()))
	}
	return fams
}

// Render writes every metric in the Prometheus text format, in a fixed order.
func (e *Exporter) Render(w io.Writer) error {
	fams := e.families()
	names := make([]string, 0, len(fams))
	for n := range fams {
		names = append(names, n)
	}
	slices.Sort(names)

	for _, n := range names {
		f := fams[n]
		slices.SortFunc(f.samples, func(a, b sample) int { return strings.Compare(a.labels, b.labels) })
		if _, err := fmt.Fprintf(w, "# HELP %s %s\n# TYPE %s %s\n", n, f.help, n, f.kind); err != nil {
			return err
		}
		for _, s := range f.samples {
			if _, err := fmt.Fprintf(w, "%s%s %s\n", n, s.labels, strconv.FormatFloat(s.value, 'g', -1, 64)); err != nil {
				return err
			}
		}
	}
	return nil
}

// Handler serves /metrics and /healthz, and nothing else.
func (e *Exporter) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/metrics", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
		if r.Method == http.MethodGet {
			_ = e.Render(w)
		}
	})
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "ok\n")
	})
	return mux
}

// Serve serves h on ln until ctx ends, then shuts down. A normal stop returns nil.
func Serve(ctx context.Context, ln net.Listener, h http.Handler) error {
	srv := &http.Server{
		Handler:           h,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      10 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	done := make(chan struct{})

	go func() {
		<-ctx.Done()

		shutdown, cancel := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
		defer cancel()

		_ = srv.Shutdown(shutdown)
		close(done)
	}()

	err := srv.Serve(ln)
	if err == http.ErrServerClosed {
		<-done
		return nil
	}
	return err
}
