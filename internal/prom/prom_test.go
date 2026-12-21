package prom

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Varun0856/nocturn/internal/agent"
	"github.com/Varun0856/nocturn/internal/detector"
)

func sampleWith(t time.Time) agent.Sample {
	return agent.Sample{
		Time: t, Duration: 250 * time.Millisecond,
		Metrics: map[string]float64{
			"cpu.percent":           37.5,
			"disk.used_percent:/":   60,
			"disk.free_bytes:/data": 1 << 30,
			"proc.rss:post\"gres":   2 << 30,
			"net.tcp.established":   41,
		},
		Findings: []detector.Finding{
			{ID: "disk", Severity: detector.Warning},
			{ID: "unit-failed:nginx.service", Severity: detector.Critical},
		},
	}
}

func render(t *testing.T, e *Exporter) string {
	t.Helper()
	var b bytes.Buffer
	if err := e.Render(&b); err != nil {
		t.Fatal(err)
	}
	return b.String()
}

func TestNamesAndLabels(t *testing.T) {
	tests := []struct{ in, name, key, val string }{
		{"cpu.percent", "nocturn_cpu_percent", "", ""},
		{"mem.used_percent", "nocturn_mem_used_percent", "", ""},
		{"disk.used_percent:/data", "nocturn_disk_used_percent", "mount", "/data"},
		{"inodes.used_percent:/", "nocturn_inodes_used_percent", "mount", "/"},
		{"proc.rss:postgres", "nocturn_proc_rss", "process", "postgres"},
		{"weird-name.x:y", "nocturn_weird_name_x", "label", "y"},
	}
	for _, tt := range tests {
		if n, k, v := split(tt.in); n != tt.name || k != tt.key || v != tt.val {
			t.Errorf("split(%q) = %q, %q, %q; want %q, %q, %q", tt.in, n, k, v, tt.name, tt.key, tt.val)
		}
	}
}

func TestRenderFormat(t *testing.T) {
	e := New("1.2.3", "abc")
	e.Observe(sampleWith(time.Unix(1_700_000_000, 0)))
	out := render(t, e)

	for _, want := range []string{
		"# HELP nocturn_cpu_percent", "# TYPE nocturn_cpu_percent gauge",
		"nocturn_cpu_percent 37.5\n",
		`nocturn_disk_used_percent{mount="/"} 60` + "\n",
		`nocturn_disk_free_bytes{mount="/data"} 1.073741824e+09` + "\n",
		`nocturn_proc_rss{process="post\"gres"} 2.147483648e+09` + "\n", // a quote in a name is escaped
		`nocturn_findings{severity="critical"} 1`, `nocturn_findings{severity="warning"} 1`, `nocturn_findings{severity="info"} 0`,
		`nocturn_finding{id="unit-failed:nginx.service",severity="critical"} 1`,
		`nocturn_build_info{version="1.2.3",commit="abc"} 1`,
		"# TYPE nocturn_agent_samples_total counter", "nocturn_agent_samples_total 1\n",
		"nocturn_agent_sample_errors_total 0\n", "nocturn_agent_sample_duration_seconds 0.25\n",
		"nocturn_agent_last_sample_timestamp_seconds 1.7e+09\n",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("output is missing %q:\n%s", want, out)
		}
	}
	if render(t, e) != out {
		t.Error("the output must be the same every time")
	}
}

func TestEachFamilyHasOneHelpAndTypeAndIsSorted(t *testing.T) {
	e := New("v", "c")
	e.Observe(sampleWith(time.Now()))
	out := render(t, e)
	if n := strings.Count(out, "# TYPE nocturn_findings "); n != 1 {
		t.Errorf("TYPE nocturn_findings appears %d times", n)
	}
	var names []string
	for _, l := range strings.Split(out, "\n") {
		if strings.HasPrefix(l, "# TYPE ") {
			names = append(names, strings.Fields(l)[2])
		}
	}
	for i := 1; i < len(names); i++ {
		if names[i-1] >= names[i] {
			t.Errorf("families are not sorted: %v", names)
		}
	}
}

func TestFailuresAreCountedAndDoNotReplaceTheReadings(t *testing.T) {
	e := New("v", "c")
	e.Observe(sampleWith(time.Now()))
	e.Observe(agent.Sample{Err: errors.New("boom")})
	out := render(t, e)
	if !strings.Contains(out, "nocturn_agent_sample_errors_total 1\n") || !strings.Contains(out, "nocturn_cpu_percent 37.5") {
		t.Errorf("output:\n%s", out)
	}
}

func TestBeforeTheFirstSample(t *testing.T) {
	out := render(t, New("v", "c"))
	if strings.Contains(out, "last_sample_timestamp") || !strings.Contains(out, "nocturn_build_info") || !strings.Contains(out, "nocturn_agent_samples_total 0") {
		t.Errorf("output:\n%s", out)
	}
}

func TestHandler(t *testing.T) {
	e := New("v", "c")
	e.Observe(sampleWith(time.Now()))
	srv := httptest.NewServer(e.Handler())
	defer srv.Close()

	resp, err := http.Get(srv.URL + "/metrics")
	if err != nil {
		t.Fatal(err)
	}

	body, err := io.ReadAll(resp.Body)
	resp.Body.Close()
	if err != nil {
		t.Fatal(err)
	}

	if resp.StatusCode != http.StatusOK ||
		!strings.HasPrefix(resp.Header.Get("Content-Type"), "text/plain; version=0.0.4") ||
		!strings.Contains(string(body), "nocturn_cpu_percent") {
		t.Errorf("status %d, type %q", resp.StatusCode, resp.Header.Get("Content-Type"))
	}

	resp, err = http.Post(srv.URL+"/metrics", "text/plain", nil)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()

	if resp.StatusCode != http.StatusMethodNotAllowed {
		t.Errorf("POST gave %d", resp.StatusCode)
	}

	resp, err = http.Get(srv.URL + "/healthz")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		t.Errorf("healthz gave %d", resp.StatusCode)
	}

	resp, err = http.Get(srv.URL + "/other")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()

	if resp.StatusCode != http.StatusNotFound {
		t.Errorf("an unknown path gave %d", resp.StatusCode)
	}
}

func TestServeStopsWhenAskedTo(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	done := make(chan error, 1)
	go func() {
		done <- Serve(ctx, ln, New("v", "c").Handler())
	}()

	resp, err := http.Get("http://" + ln.Addr().String() + "/healthz")
	if err != nil {
		t.Fatalf("not serving: %v", err)
	}
	resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		t.Fatalf("not serving: status %d", resp.StatusCode)
	}

	cancel()

	select {
	case err := <-done:
		if err != nil {
			t.Errorf("a normal stop must not be an error: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Serve did not stop")
	}
}
