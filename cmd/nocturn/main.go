// Command nocturn is a local-first AI copilot for DevOps and SRE work.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/Varun0856/nocturn/internal/collector"
)

const appName = "nocturn"

// version is set at build time with -ldflags "-X main.version=1.2.3".
var version = "dev"

// commit and date are set at build time with -ldflags (see the Makefile and
// .goreleaser.yaml).
var (
	commit = "unknown"
	date   = "unknown"
)

type command struct {
	name    string
	summary string
	usage   string
	run     func(ctx context.Context, args []string, in io.Reader, out io.Writer) error
}

// commandList is a function, not a variable, because help refers to it and
// the commands refer to help.
func commandList() []command {
	return []command{
		{"dashboard", "open the full-screen live dashboard", usageDashboard,
			func(ctx context.Context, args []string, _ io.Reader, out io.Writer) error {
				return dashboardCommand(ctx, args, out)
			}},
		{"status", "print one snapshot of the machine", usageStatus,
			func(ctx context.Context, args []string, _ io.Reader, out io.Writer) error {
				return statusCommand(ctx, args, out)
			}},
		{"doctor", "find problems and show the logs behind them", usageDoctor,
			func(ctx context.Context, args []string, _ io.Reader, out io.Writer) error {
				return doctorCommand(ctx, args, out)
			}},
		{"explain", "ask a local model what is wrong, then act with approval", usageExplain,
			func(ctx context.Context, args []string, in io.Reader, out io.Writer) error {
				if done, err := noArguments("explain", args, out, usageExplain); done || err != nil {
					return err
				}
				return explainCommand(ctx, in, out)
			}},
		{"exec", "run one command through the approval engine", usageExec,
			func(ctx context.Context, args []string, in io.Reader, out io.Writer) error {
				if len(args) > 0 && (args[0] == "-h" || args[0] == "--help") {
					fmt.Fprint(out, usageExec)
					return nil
				}
				return execCommand(ctx, args, in, out)
			}},
		{"audit", "check the audit log has not been tampered with", usageAudit,
			func(_ context.Context, args []string, _ io.Reader, out io.Writer) error {
				if len(args) > 0 && (args[0] == "-h" || args[0] == "--help") {
					fmt.Fprint(out, usageAudit)
					return nil
				}
				return auditCommand(args, out)
			}},
		{"config", "create, show and check the settings file", usageConfig,
			func(_ context.Context, args []string, _ io.Reader, out io.Writer) error {
				return configCommand(args, out)
			}},
		{"demo", "try nocturn on a pretend broken server (nothing real is touched)", usageDemo,
			func(ctx context.Context, args []string, _ io.Reader, out io.Writer) error {
				return demoCommand(ctx, args, out)
			}},
		{"completion", "print a shell completion script (bash, zsh or fish)", usageCompletion,
			func(_ context.Context, args []string, _ io.Reader, out io.Writer) error {
				return completionCommand(args, out)
			}},
		{"version", "print the version", usageVersion,
			func(_ context.Context, args []string, _ io.Reader, out io.Writer) error {
				return versionCommand(args, out)
			}},
		{"help", "show help for nocturn or one command", usageHelp,
			func(_ context.Context, args []string, _ io.Reader, out io.Writer) error {
				return helpCommand(args, out)
			}},
	}
}

func main() { os.Exit(realMain()) }

func realMain() int {
	// Ctrl-C and SIGTERM cancel the context, so running commands and the
	// dashboard stop cleanly instead of being cut off.
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	return exitCode(runContext(ctx, os.Args[1:], os.Stdin, os.Stdout), os.Stderr)
}

// run is runContext without cancellation. Tests use it.
func run(args []string, in io.Reader, out io.Writer) error {
	return runContext(context.Background(), args, in, out)
}

func runContext(ctx context.Context, args []string, in io.Reader, out io.Writer) error {
	configOverride = ""
	args, done, err := parseGlobal(args, out)
	if err != nil || done {
		return err
	}
	if len(args) == 0 {
		printHelp(out)
		return nil
	}

	name, rest := args[0], args[1:]
	for _, c := range commandList() {
		if c.name == name {
			return c.run(ctx, rest, in, out)
		}
	}
	return fmt.Errorf("unknown command %q (see: nocturn help)", name)
}

// parseGlobal handles the options that come before the command name.
func parseGlobal(args []string, out io.Writer) (rest []string, done bool, err error) {
	for len(args) > 0 && strings.HasPrefix(args[0], "-") {
		arg := args[0]
		switch {
		case arg == "-h" || arg == "--help":
			printHelp(out)
			return nil, true, nil
		case arg == "-v" || arg == "--version":
			fmt.Fprintln(out, appName, version)
			return nil, true, nil
		case arg == "--config":
			if len(args) < 2 {
				return nil, false, errors.New("--config needs a file name")
			}
			configOverride, args = args[1], args[2:]
		case strings.HasPrefix(arg, "--config="):
			configOverride, args = strings.TrimPrefix(arg, "--config="), args[1:]
		default:
			return nil, false, fmt.Errorf("unknown option %q (see: nocturn help)", arg)
		}
		if configOverride == "" && strings.HasPrefix(arg, "--config") {
			return nil, false, errors.New("--config needs a file name")
		}
	}
	return args, false, nil
}

// ---- status ----------------------------------------------------------------

func statusCommand(ctx context.Context, args []string, out io.Writer) error {
	fs := flag.NewFlagSet("status", flag.ContinueOnError)
	asJSON := fs.Bool("json", false, "print machine-readable JSON")
	if done, err := parseFlags(fs, args, out, usageStatus); done || err != nil {
		return err
	}
	if fs.NArg() > 0 {
		return fmt.Errorf("status takes no arguments, got %q (see: nocturn help status)", fs.Arg(0))
	}

	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()

	// CPU usage needs two readings with a gap between them.
	sys := collector.NewSystemCollector()
	first, cpuErr := sys.CPUSample()
	select {
	case <-time.After(500 * time.Millisecond):
	case <-ctx.Done():
		return ctx.Err()
	}
	second, err := sys.CPUSample()
	if cpuErr == nil {
		cpuErr = err
	}
	var cpu *float64
	if cpuErr == nil {
		pct := collector.CPUPercent(first, second)
		cpu = &pct
	}

	snap := collector.Default().Collect(ctx)
	if *asJSON {
		return writeJSON(out, buildStatus(snap, cpu))
	}
	printStatus(out, snap, cpu)
	return nil
}

// printStatus writes the human-readable snapshot. One missing source never
// stops the others from showing.
func printStatus(out io.Writer, snap collector.Snapshot, cpu *float64) {
	fmt.Fprintf(out, "%s status  (%s)\n\n", appName, snap.Time.Format("15:04:05"))

	if err := snap.Errors["system"]; err != nil {
		fmt.Fprintf(out, "system    unavailable: %s\n", safe(err.Error()))
	} else {
		s := snap.System
		fmt.Fprintf(out, "load      %.2f %.2f %.2f\n", s.Load1, s.Load5, s.Load15)
		if cpu != nil {
			fmt.Fprintf(out, "cpu       %.1f%%\n", *cpu)
		}
		fmt.Fprintf(out, "memory    %s / %s (%.0f%% used)\n",
			humanBytes(s.MemTotal-min(s.MemAvailable, s.MemTotal)), humanBytes(s.MemTotal), s.MemUsedPercent())
		fmt.Fprintf(out, "disk /    %s free of %s (%.0f%% used)\n",
			humanBytes(s.DiskFree), humanBytes(s.DiskTotal), s.DiskUsedPercent())
		fmt.Fprintf(out, "uptime    %s\n", humanDuration(s.Uptime))
	}

	fmt.Fprintln(out, "\ndocker")
	printSource(out, snap.Errors["docker"], func() {
		if len(snap.Containers) == 0 {
			fmt.Fprintln(out, "  no containers")
		}
		for _, c := range snap.Containers {
			fmt.Fprintf(out, "  %-24s %-10s %s\n", safe(c.Name), safe(c.State), safe(c.Status))
		}
	})

	fmt.Fprintln(out, "\nsystemd")
	printSource(out, snap.Errors["systemd"], func() {
		failed := 0
		for _, u := range snap.Units {
			if u.Active == "failed" {
				failed++
				fmt.Fprintf(out, "  FAILED  %s\n", safe(u.Name))
			}
		}
		fmt.Fprintf(out, "  %d services, %d failed\n", len(snap.Units), failed)
	})
}

// printSource shows a friendly line when a source is missing, and otherwise
// runs ok.
func printSource(out io.Writer, err error, ok func()) {
	switch {
	case err == nil:
		ok()
	case errors.Is(err, collector.ErrUnavailable):
		fmt.Fprintln(out, "  not available on this machine")
	default:
		fmt.Fprintf(out, "  error: %s\n", safe(err.Error()))
	}
}

// ---- status as JSON --------------------------------------------------------

type jsonStatus struct {
	Time       time.Time         `json:"time"`
	System     *jsonSystem       `json:"system,omitempty"`
	Containers []jsonContainer   `json:"containers"`
	Units      []jsonUnit        `json:"units"`
	Errors     map[string]string `json:"errors,omitempty"`
}

type jsonSystem struct {
	Load1                float64  `json:"load1"`
	Load5                float64  `json:"load5"`
	Load15               float64  `json:"load15"`
	CPUPercent           *float64 `json:"cpu_percent,omitempty"`
	MemoryTotalBytes     uint64   `json:"memory_total_bytes"`
	MemoryAvailableBytes uint64   `json:"memory_available_bytes"`
	MemoryUsedPercent    float64  `json:"memory_used_percent"`
	DiskTotalBytes       uint64   `json:"disk_total_bytes"`
	DiskFreeBytes        uint64   `json:"disk_free_bytes"`
	DiskUsedPercent      float64  `json:"disk_used_percent"`
	UptimeSeconds        float64  `json:"uptime_seconds"`
}

type jsonContainer struct {
	ID     string `json:"id"`
	Name   string `json:"name"`
	Image  string `json:"image"`
	State  string `json:"state"`
	Status string `json:"status"`
}

type jsonUnit struct {
	Name        string `json:"name"`
	Active      string `json:"active"`
	Sub         string `json:"sub"`
	Description string `json:"description"`
}

func buildStatus(snap collector.Snapshot, cpu *float64) jsonStatus {
	st := jsonStatus{Time: snap.Time, Containers: []jsonContainer{}, Units: []jsonUnit{}}

	for name, err := range snap.Errors {
		if err == nil {
			continue
		}
		if st.Errors == nil {
			st.Errors = map[string]string{}
		}
		st.Errors[name] = err.Error()
	}

	if snap.Errors["system"] == nil {
		s := snap.System
		st.System = &jsonSystem{
			Load1: s.Load1, Load5: s.Load5, Load15: s.Load15, CPUPercent: cpu,
			MemoryTotalBytes: s.MemTotal, MemoryAvailableBytes: s.MemAvailable, MemoryUsedPercent: s.MemUsedPercent(),
			DiskTotalBytes: s.DiskTotal, DiskFreeBytes: s.DiskFree, DiskUsedPercent: s.DiskUsedPercent(),
			UptimeSeconds: s.Uptime.Seconds(),
		}
	}
	for _, c := range snap.Containers {
		st.Containers = append(st.Containers, jsonContainer{ID: c.ID, Name: c.Name, Image: c.Image, State: c.State, Status: c.Status})
	}
	for _, u := range snap.Units {
		st.Units = append(st.Units, jsonUnit{Name: u.Name, Active: u.Active, Sub: u.Sub, Description: u.Description})
	}
	return st
}

// ---- formatting ------------------------------------------------------------

func humanBytes(n uint64) string {
	const unit = 1024
	if n < unit {
		return fmt.Sprintf("%d B", n)
	}
	div, exp := uint64(unit), 0
	for m := n / unit; m >= unit; m /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.1f %ciB", float64(n)/float64(div), "KMGTPE"[exp])
}

func humanDuration(d time.Duration) string {
	days := int(d.Hours()) / 24
	hours := int(d.Hours()) % 24
	mins := int(d.Minutes()) % 60
	if days > 0 {
		return fmt.Sprintf("%dd %dh %dm", days, hours, mins)
	}
	return fmt.Sprintf("%dh %dm", hours, mins)
}
