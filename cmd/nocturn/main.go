// Command nocturn is a local-first AI copilot for DevOps and SRE work.
package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/Varun0856/nocturn/internal/collector"
)

const appName = "nocturn"

// version is set at build time with -ldflags "-X main.version=1.2.3".
var version = "dev"

func main() {
	if err := run(os.Args[1:], os.Stdin, os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

func run(args []string, in io.Reader, out io.Writer) error {
	if len(args) == 0 {
		fmt.Fprintln(out, appName, version)
		return nil
	}
	switch args[0] {
	case "version":
		fmt.Fprintln(out, appName, version)
		return nil
	case "status":
		return status(out)
	case "exec":
		return execCommand(context.Background(), args[1:], in, out)
	case "audit":
		return auditCommand(args[1:], out)
	case "doctor":
		return doctor(out)
	case "explain":
		return explainCommand(context.Background(), in, out)
	case "dashboard":
		return dashboardCommand()
	default:
		return fmt.Errorf("unknown command %q (try: dashboard, status, dcotor, explain, exec, audit, version)", args[0])
	}
}

// status prints one snapshot of the machine. It is the first visible result
// of the collectors, and later becomes the data source for the TUI.
func status(out io.Writer) error {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	// CPU usage needs two readings with a gap between them.
	sys := collector.NewSystemCollector()
	first, cpuErr := sys.CPUSample()
	time.Sleep(500 * time.Millisecond)
	second, err := sys.CPUSample()
	if cpuErr == nil {
		cpuErr = err
	}

	snap := collector.Default().Collect(ctx)

	fmt.Fprintf(out, "%s status  (%s)\n\n", appName, snap.Time.Format("15:04:05"))

	if err := snap.Errors["system"]; err != nil {
		fmt.Fprintf(out, "system    unavailable: %v\n", err)
	} else {
		s := snap.System
		fmt.Fprintf(out, "load      %.2f %.2f %.2f\n", s.Load1, s.Load5, s.Load15)
		if cpuErr == nil {
			fmt.Fprintf(out, "cpu       %.1f%%\n", collector.CPUPercent(first, second))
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
			fmt.Fprintf(out, "  %-24s %-10s %s\n", c.Name, c.State, c.Status)
		}
	})

	fmt.Fprintln(out, "\nsystemd")
	printSource(out, snap.Errors["systemd"], func() {
		failed := 0
		for _, u := range snap.Units {
			if u.Active == "failed" {
				failed++
				fmt.Fprintf(out, "  FAILED  %s\n", u.Name)
			}
		}
		fmt.Fprintf(out, "  %d services, %d failed\n", len(snap.Units), failed)
	})
	return nil
}

// printSource shows a friendly line when a source is missing, and otherwise
// runs ok. One missing source never stops the others from showing.
func printSource(out io.Writer, err error, ok func()) {
	switch {
	case err == nil:
		ok()
	case errors.Is(err, collector.ErrUnavailable):
		fmt.Fprintln(out, "  not available on this machine")
	default:
		fmt.Fprintf(out, "  error: %v\n", err)
	}
}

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
