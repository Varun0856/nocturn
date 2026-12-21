// Command nocturn is a local-first AI copilot for DevOps and SRE work.
package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"syscall"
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
		{"agent", "record history in the background (trends, baselines, incidents)", usageAgent,
			func(ctx context.Context, args []string, _ io.Reader, out io.Writer) error {
				return agentCommand(ctx, args, out)
			}},
		{"trends", "show how the machine behaved over time", usageTrends,
			func(_ context.Context, args []string, _ io.Reader, out io.Writer) error {
				return trendsCommand(args, out)
			}},
		{"incidents", "list the problems the agent has seen, and for how long", usageIncidents,
			func(_ context.Context, args []string, _ io.Reader, out io.Writer) error {
				return incidentsCommand(args, out)
			}},
		{"investigate", "find the likely cause behind the findings", usageInvestigate,
			func(ctx context.Context, args []string, _ io.Reader, out io.Writer) error {
				return investigateCommand(ctx, args, out)
			}},
		{"chat", "ask questions about this machine and follow up", usageChat,
			func(ctx context.Context, args []string, in io.Reader, out io.Writer) error {
				return chatCommand(ctx, args, in, out)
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
