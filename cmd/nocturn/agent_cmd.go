package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"time"

	"github.com/Varun0856/nocturn/internal/agent"
	"github.com/Varun0856/nocturn/internal/collector"
	"github.com/Varun0856/nocturn/internal/config"
	"github.com/Varun0856/nocturn/internal/detector"
	"github.com/Varun0856/nocturn/internal/prom"
	"github.com/Varun0856/nocturn/internal/store"
)

func agentCommand(ctx context.Context, args []string, out io.Writer) error {
	if len(args) == 0 || args[0] == "-h" || args[0] == "--help" || args[0] == "help" {
		fmt.Fprint(out, usageAgent)
		return nil
	}
	switch args[0] {
	case "run":
		return agentRun(ctx, args[1:], out)
	case "status":
		return agentStatus(args[1:], out)
	case "unit":
		return agentUnit(args[1:], out)
	}
	return fmt.Errorf("unknown agent subcommand %q (see: nocturn help agent)", args[0])
}

func agentRun(ctx context.Context, args []string, out io.Writer) error {
	fs := flag.NewFlagSet("agent run", flag.ContinueOnError)
	interval := fs.Duration("interval", 0, "how often to record (default: from the settings, 30s)")
	retention := fs.String("retention", "", "how long to keep history, such as 14d")
	dbPath := fs.String("db", "", "the history database (default: from the settings)")
	listen := fs.String("metrics-listen", "", `serve Prometheus metrics here, such as "127.0.0.1:9477"`)
	if done, err := parseFlags(fs, args, out, usageAgent); done || err != nil {
		return err
	}
	if fs.NArg() > 0 {
		return fmt.Errorf("agent run takes no arguments, got %q", fs.Arg(0))
	}

	st, err := loadSettings()
	if err != nil {
		return err
	}
	path, err := metricsPath(st, *dbPath)
	if err != nil {
		return err
	}
	every, keep := st.file.AgentInterval(), st.file.AgentRetention()
	if *interval > 0 {
		every = *interval
	}
	if *retention != "" {
		if keep, err = config.ParseDuration(*retention); err != nil {
			return fmt.Errorf("--retention: %w", err)
		}
	}
	addr := st.file.Agent.MetricsListen
	if *listen != "" {
		addr = *listen
	}

	db, err := store.Open(path)
	if err != nil {
		return err
	}
	defer db.Close()

	collectors := collector.Default()
	meter := newCPUMeter(collector.NewSystemCollector())
	cfg := st.detector()

	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	deps := agent.Deps{
		Collect: func(ctx context.Context) (collector.Snapshot, float64, bool) {
			snap := collectors.Collect(ctx)
			cpu, ok := meter.read()
			return snap, cpu, ok
		},
		Store: db,
		Findings: func(snap collector.Snapshot, now time.Time) []detector.Finding {
			return detector.Merge(detector.Detect(snap, cfg), detector.TrendFindings(db, now, cfg))
		},
		Interval:  every,
		Retention: keep,
		// Standard error goes to the journal when this runs under systemd.
		Logf: func(format string, args ...any) { fmt.Fprintf(os.Stderr, "agent: "+format+"\n", args...) },
	}

	if addr != "" {
		ln, err := net.Listen("tcp", addr)
		if err != nil {
			return fmt.Errorf("metrics: %w", err)
		}
		exporter := prom.New(version, commit)
		deps.OnSample = exporter.Observe
		go func() { _ = prom.Serve(runCtx, ln, exporter.Handler()) }()
		fmt.Fprintf(os.Stderr, "agent: metrics at http://%s/metrics\n", ln.Addr())
		if host, _, _ := net.SplitHostPort(ln.Addr().String()); !net.ParseIP(host).IsLoopback() {
			fmt.Fprintln(os.Stderr, "agent: warning: the metrics port has no authentication and is reachable from other machines")
		}
	}

	a, err := agent.New(deps)
	if err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "agent: history is in %s\n", path)
	return a.Run(runCtx)
}

func agentStatus(args []string, out io.Writer) error {
	fs := flag.NewFlagSet("agent status", flag.ContinueOnError)
	dbPath := fs.String("db", "", "the history database (default: from the settings)")
	if done, err := parseFlags(fs, args, out, usageAgent); done || err != nil {
		return err
	}
	st, err := loadSettings()
	if err != nil {
		return err
	}
	path, err := metricsPath(st, *dbPath)
	if err != nil {
		return err
	}

	db, err := store.OpenExisting(path)
	if errors.Is(err, store.ErrNotFound) {
		fmt.Fprintf(out, "no history yet at %s\nstart the agent with: nocturn agent run\nto run it in the background: nocturn agent unit (see: nocturn help agent)\n", path)
		return &exitError{code: 3}
	}
	if err != nil {
		return err
	}
	defer db.Close()

	now := time.Now()
	stats, err := db.Stats()
	if err != nil {
		return err
	}
	info, registered, err := db.AgentInfo()
	if err != nil {
		return err
	}

	fmt.Fprintf(out, "history    %s\n", safe(path))
	running := registered && info.Alive(now)
	switch {
	case running:
		fmt.Fprintf(out, "agent      running (pid %d), recording every %s, last heard from %s ago\n",
			info.PID, info.Interval, now.Sub(info.Heartbeat).Round(time.Second))
	case registered:
		fmt.Fprintf(out, "agent      not running (pid %d was last heard from %s ago)\n", info.PID, spanText(now.Sub(info.Heartbeat)))
	default:
		fmt.Fprintln(out, "agent      not running")
	}
	if stats.Samples == 0 {
		fmt.Fprintln(out, "recorded   nothing yet")
	} else {
		fmt.Fprintf(out, "recorded   %s of history: %d readings of %d metrics\n",
			spanText(stats.Newest.Sub(stats.Oldest)), stats.Samples, stats.Metrics)
	}
	fmt.Fprintf(out, "kept for   %s\n", spanText(st.file.AgentRetention()))

	if !running {
		return &exitError{code: 3} // the convention of systemctl status: 3 means not running
	}
	return nil
}

func agentUnit(args []string, out io.Writer) error {
	fs := flag.NewFlagSet("agent unit", flag.ContinueOnError)
	binary := fs.String("binary", "/usr/bin/nocturn", "where nocturn is installed")
	if done, err := parseFlags(fs, args, out, usageAgent); done || err != nil {
		return err
	}
	if strings.ContainsAny(*binary, " \t\n\"'\\") {
		return fmt.Errorf("--binary %q contains characters a systemd unit cannot take unquoted", *binary)
	}
	fmt.Fprint(out, systemdUnit(*binary))
	return nil
}

// systemdUnit is the service file for the agent. It runs as root, which it
// needs to see every process, the kernel log and the container socket, but it
// only reads, and it can write only to its own state directory.
func systemdUnit(binary string) string {
	return strings.ReplaceAll(unitTemplate, "@BINARY@", binary)
}

const unitTemplate = `[Unit]
Description=nocturn agent: records metrics so nocturn can spot trends
Documentation=https://github.com/Varun0856/nocturn
After=network.target

[Service]
Type=simple
ExecStart=@BINARY@ agent run
Restart=on-failure
RestartSec=10

# The history lives in /var/lib/nocturn, which systemd creates.
StateDirectory=nocturn
Environment=NOCTURN_STATE_DIR=/var/lib/nocturn

# The agent only reads the machine, and writes only to its state directory.
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=read-only
PrivateTmp=yes
ProtectKernelTunables=yes
ProtectControlGroups=yes
RestrictSUIDSGID=yes
LockPersonality=yes

[Install]
WantedBy=multi-user.target
`

// spanText formats a duration for people: "3d 4h", "2h 5m" or "40s".
func spanText(d time.Duration) string {
	d = d.Round(time.Second)
	switch {
	case d >= 24*time.Hour:
		return fmt.Sprintf("%dd %dh", int(d.Hours())/24, int(d.Hours())%24)
	case d >= time.Hour:
		return fmt.Sprintf("%dh %dm", int(d.Hours()), int(d.Minutes())%60)
	case d >= time.Minute:
		return fmt.Sprintf("%dm", int(d.Minutes()))
	}
	return fmt.Sprintf("%ds", int(d.Seconds()))
}
