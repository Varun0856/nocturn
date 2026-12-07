package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"strings"

	"github.com/Varun0856/nocturn/internal/redact"
)

// Exit statuses of `nocturn doctor`, so scripts can react to it.
const (
	exitWarning  = 1
	exitCritical = 2
)

// exitError asks main to exit with a status without printing anything more.
// If err is set, it is printed first.
type exitError struct {
	code int
	err  error
}

func (e *exitError) Error() string {
	if e.err != nil {
		return e.err.Error()
	}
	return fmt.Sprintf("exit status %d", e.code)
}

func (e *exitError) Unwrap() error { return e.err }

// exitCode turns a command's error into a process exit status, writing what
// the person needs to see to stderr.
func exitCode(err error, stderr io.Writer) int {
	if err == nil {
		return 0
	}
	var ee *exitError
	if errors.As(err, &ee) {
		if ee.err != nil {
			fmt.Fprintln(stderr, "error:", ee.err)
		}
		return ee.code
	}
	if errors.Is(err, context.Canceled) {
		fmt.Fprintln(stderr, "interrupted")
		return 130
	}
	fmt.Fprintln(stderr, "error:", err)
	return 1
}

// parseFlags parses a command's flags. If the person asked for help it prints
// it and reports done.
func parseFlags(fs *flag.FlagSet, args []string, out io.Writer, help string) (done bool, err error) {
	fs.SetOutput(io.Discard) // we print our own help
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			fmt.Fprint(out, help)
			return true, nil
		}
		return false, fmt.Errorf("%w (see: nocturn help %s)", err, fs.Name())
	}
	return false, nil
}

// noArguments is parseFlags for commands that take no flags or arguments.
func noArguments(name string, args []string, out io.Writer, help string) (done bool, err error) {
	if len(args) == 0 {
		return false, nil
	}
	if args[0] == "-h" || args[0] == "--help" {
		fmt.Fprint(out, help)
		return true, nil
	}
	return false, fmt.Errorf("%s takes no arguments, got %q (see: nocturn help %s)", name, args[0], name)
}

func writeJSON(out io.Writer, v any) error {
	enc := json.NewEncoder(out)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}

// safe makes text that came from the machine fit to print on a terminal: no
// escape codes that could redraw the screen or hide output.
func safe(s string) string { return strings.ReplaceAll(redact.Controls(s), "\t", " ") }
