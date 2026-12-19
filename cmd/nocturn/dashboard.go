package main

import (
	"context"
	"fmt"
	"io"
	"os"
	"sync"
	"time"

	tea "charm.land/bubbletea/v2"

	"github.com/Varun0856/nocturn/internal/advisor"
	"github.com/Varun0856/nocturn/internal/audit"
	"github.com/Varun0856/nocturn/internal/collector"
	"github.com/Varun0856/nocturn/internal/config"
	"github.com/Varun0856/nocturn/internal/detector"
	"github.com/Varun0856/nocturn/internal/llm"
	"github.com/Varun0856/nocturn/internal/tui"
)

// historyEntries is how many audit entries the History tab loads.
const historyEntries = 200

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

func newReader(history *historySource, cfg detector.Config) func(context.Context) tui.Reading {
	collectors := collector.Default()
	meter := newCPUMeter(collector.NewSystemCollector())
	return func(ctx context.Context) tui.Reading {
		r := tui.Reading{Snapshot: collectors.Collect(ctx)}
		r.CPUPercent, r.HasCPU = meter.read()
		r.Trends = history.Trends(time.Now(), cfg)
		return r
	}
}

// newLogReader reads the last lines of a container's or service's log.
func newLogReader() func(context.Context, detector.LogRef, int) (string, error) {
	docker := collector.NewDockerCollector(collector.DefaultDockerSocket())
	journal := collector.NewJournalLogs(collector.SafeRunner{})
	return func(ctx context.Context, ref detector.LogRef, lines int) (string, error) {
		var src collector.LogSource
		switch ref.Kind {
		case detector.LogDocker:
			src = docker
		case detector.LogSystemd:
			src = journal
		default:
			return "", fmt.Errorf("unknown log source %q", ref.Kind)
		}
		return src.Logs(ctx, ref.Name, lines)
	}
}

func newHistoryReader() func() ([]audit.Entry, error) {
	return func() ([]audit.Entry, error) {
		path, err := config.AuditPath()
		if err != nil {
			return nil, err
		}
		return audit.Tail(path, historyEntries)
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
func dashboardCommand(ctx context.Context, args []string, out io.Writer) error {
	if done, err := noArguments("dashboard", args, out, usageDashboard); done || err != nil {
		return err
	}
	st, err := loadSettings()
	if err != nil {
		return err
	}

	approver := tui.NewApprover()
	eng, closer, err := newEngineWith(approver)
	if err != nil {
		return err
	}
	defer closer.Close()

	// With the agent's history, slow trends appear among the findings.
	cfg := st.detector()
	history := newHistorySource(historyPath(st))
	defer history.Close()

	host, _ := os.Hostname()
	deps := tui.Deps{
		Collect: newReader(history, cfg),
		Run:     eng.Execute,
		Logs:    newLogReader(),
		History: newHistoryReader(),
		Detect:  cfg,
		Refresh: st.refresh(),
		Host:    host,
	}

	// A model is optional: without one the dashboard still works, and
	// pressing "e" explains how to set one up.
	if st.llmConfigured() {
		llmCfg, err := st.llm()
		if err != nil {
			return err
		}
		provider, err := llm.NewOllama(llm.OllamaConfig{
			BaseURL: llmCfg.URL, Model: llmCfg.Model, AllowRemote: llmCfg.AllowRemote,
		})
		if err != nil {
			return err
		}
		deps.Explain = newDashboardExplainer(advisor.New(provider), newLogFetcher())
		deps.Model = llmCfg.Model
	}

	p := tea.NewProgram(tui.New(deps), tea.WithContext(ctx))
	approver.Attach(p.Send)
	_, err = p.Run()
	return err
}
