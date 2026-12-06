package main

import (
	"context"
	"os"
	"sync"
	"time"

	tea "charm.land/bubbletea/v2"

	"github.com/Varun0856/nocturn/internal/advisor"
	"github.com/Varun0856/nocturn/internal/collector"
	"github.com/Varun0856/nocturn/internal/config"
	"github.com/Varun0856/nocturn/internal/detector"
	"github.com/Varun0856/nocturn/internal/llm"
	"github.com/Varun0856/nocturn/internal/tui"
)

// cpuMeter turns the kernel's running CPU counters into a percentage. CPU use
// is the change between two samples, so the first reading takes a second
// sample shortly after the first.
type cpuMeter struct {
	mu     sync.Mutex
	sys    *collector.SystemCollector
	warmup time.Duration
	prev   collector.CPUSample
	have   bool
}

func newCPUMeter(sys *collector.SystemCollector) *cpuMeter {
	return &cpuMeter{sys: sys, warmup: 250 * time.Millisecond}
}

// read returns CPU use as 0-100, or false if it cannot be measured here.
func (c *cpuMeter) read() (float64, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()

	cur, err := c.sys.CPUSample()
	if err != nil {
		return 0, false
	}
	if !c.have {
		time.Sleep(c.warmup)
		next, err := c.sys.CPUSample()
		if err != nil {
			return 0, false
		}
		c.prev, c.have = cur, true
		cur = next
	}
	pct := collector.CPUPercent(c.prev, cur)
	c.prev = cur
	return pct, true
}

func newReader() func(context.Context) tui.Reading {
	collectors := collector.Default()
	meter := newCPUMeter(collector.NewSystemCollector())
	return func(ctx context.Context) tui.Reading {
		r := tui.Reading{Snapshot: collectors.Collect(ctx)}
		r.CPUPercent, r.HasCPU = meter.read()
		return r
	}
}

func newDashboardExplainer(adv *advisor.Advisor, fetch logFetcher) func(context.Context, []detector.Finding) (advisor.Advice, error) {
	return func(ctx context.Context, findings []detector.Finding) (advisor.Advice, error) {
		logs := collectLogs(ctx, findings, fetch)
		return adv.Explain(ctx, advisor.Input{Findings: findings, Logs: logs})
	}
}

// dashboardCommand opens the full-screen dashboard. Commands run from it go
// through the same engine as `nocturn exec`: classified, approved in the
// dashboard, audited, then run.
func dashboardCommand() error {
	approver := tui.NewApprover()
	eng, closer, err := newEngineWith(approver)
	if err != nil {
		return err
	}
	defer closer.Close()

	host, _ := os.Hostname()
	deps := tui.Deps{
		Collect: newReader(),
		Run:     eng.Execute,
		Detect:  detector.DefaultConfig(),
		Refresh: 5 * time.Second,
		Host:    host,
	}

	// A model is optional: without one the dashboard still works, and
	// pressing "e" explains how to set one up.
	if os.Getenv(config.EnvLLMModel) != "" {
		cfg, err := config.LoadLLM()
		if err != nil {
			return err
		}
		provider, err := llm.NewOllama(llm.OllamaConfig{
			BaseURL: cfg.URL, Model: cfg.Model, AllowRemote: cfg.AllowRemote,
		})
		if err != nil {
			return err
		}
		deps.Explain = newDashboardExplainer(advisor.New(provider), newLogFetcher())
		deps.Model = cfg.Model
	}

	p := tea.NewProgram(tui.New(deps))
	approver.Attach(p.Send)
	_, err = p.Run()
	return err
}
