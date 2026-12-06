package main

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/Varun0856/nocturn/internal/collector"
)

func TestCPUMeter(t *testing.T) {
	dir := t.TempDir()
	write := func(content string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, "stat"), []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	write("cpu  100 0 100 800 0 0 0 0 0 0\n")
	m := newCPUMeter(&collector.SystemCollector{ProcDir: dir})
	m.warmup = 0

	// The first reading takes two samples with no time between them here.
	if pct, ok := m.read(); !ok || pct != 0 {
		t.Fatalf("first read = %v, %v; want 0, true", pct, ok)
	}

	// 300 more ticks went by and 100 of them were idle: two thirds busy.
	write("cpu  200 0 200 900 0 0 0 0 0 0\n")
	pct, ok := m.read()
	if !ok || pct < 66 || pct > 67 {
		t.Fatalf("second read = %v, %v; want about 66.7", pct, ok)
	}
}

func TestCPUMeterWithoutProc(t *testing.T) {
	m := newCPUMeter(&collector.SystemCollector{ProcDir: t.TempDir()})
	m.warmup = 0
	if _, ok := m.read(); ok {
		t.Error("CPU use cannot be measured without /proc/stat")
	}
}
