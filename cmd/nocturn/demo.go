package main

import (
	"context"
	"io"
	"time"

	tea "charm.land/bubbletea/v2"

	"github.com/Varun0856/nocturn/internal/demo"
	"github.com/Varun0856/nocturn/internal/engine"
	"github.com/Varun0856/nocturn/internal/tui"
)

// demoCommand opens the dashboard on a pretend server. Commands go through the
// real approval engine, but the runner underneath is pretend and the audit
// entries stay in memory, so nothing real is touched or written.
func demoCommand(ctx context.Context, args []string, out io.Writer) error {
	if done, err := noArguments("demo", args, out, usageDemo); done || err != nil {
		return err
	}

	world := demo.New(time.Now)
	approver := tui.NewApprover()
	eng, err := engine.New(world, approver, world)
	if err != nil {
		return err
	}

	deps := tui.Deps{
		Collect: func(ctx context.Context) tui.Reading {
			snap, cpu := world.Sample(ctx)
			return tui.Reading{Snapshot: snap, CPUPercent: cpu, HasCPU: true, Trends: world.Trends()}
		},
		Explain: world.Explain,
		Run:     eng.Execute,
		Logs:    world.Logs,
		History: world.History,
		Detect:  demo.DetectorConfig(),
		Refresh: 2 * time.Second,
		Host:    demo.HostName,
		Model:   "demo: answers written in advance",
	}

	p := tea.NewProgram(tui.New(deps), tea.WithContext(ctx))
	approver.Attach(p.Send)
	_, err = p.Run()
	return err
}
