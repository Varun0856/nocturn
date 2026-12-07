package main

import (
	"flag"
	"fmt"
	"io"
	"runtime"
	"runtime/debug"
)

func versionCommand(args []string, out io.Writer) error {
	fs := flag.NewFlagSet("version", flag.ContinueOnError)
	long := fs.Bool("long", false, "also print build details")
	if done, err := parseFlags(fs, args, out, usageVersion); done || err != nil {
		return err
	}
	if fs.NArg() > 0 {
		return fmt.Errorf("version takes no arguments, got %q (see: nocturn help version)", fs.Arg(0))
	}

	fmt.Fprintln(out, appName, version)
	if *long {
		revision, built := buildDetails()
		fmt.Fprintf(out, "commit:    %s\nbuilt:     %s\ngo:        %s\nplatform:  %s/%s\n",
			revision, built, runtime.Version(), runtime.GOOS, runtime.GOARCH)
	}
	return nil
}

// buildDetails returns the commit and build time: from the linker flags in
// release builds, otherwise from the version control data Go records.
func buildDetails() (revision, built string) {
	revision, built = commit, date
	if info, ok := debug.ReadBuildInfo(); ok {
		for _, s := range info.Settings {
			switch s.Key {
			case "vcs.revision":
				if revision == "unknown" {
					revision = s.Value
				}
			case "vcs.time":
				if built == "unknown" {
					built = s.Value
				}
			}
		}
	}
	return revision, built
}
