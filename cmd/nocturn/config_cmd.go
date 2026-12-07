package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/Varun0856/nocturn/internal/config"
)

func configCommand(args []string, out io.Writer) error {
	if len(args) == 0 || args[0] == "-h" || args[0] == "--help" || args[0] == "help" {
		fmt.Fprint(out, usageConfig)
		return nil
	}
	sub, rest := args[0], args[1:]
	switch sub {
	case "path":
		return configPath(rest, out)
	case "show":
		return configShow(rest, out)
	case "init":
		return configInit(rest, out)
	case "check":
		return configCheck(rest, out)
	}
	return fmt.Errorf("unknown config subcommand %q (see: nocturn help config)", sub)
}

func configPath(args []string, out io.Writer) error {
	if done, err := noArguments("config path", args, out, usageConfig); done || err != nil {
		return err
	}
	path, _, err := configFilePath()
	if err != nil {
		return err
	}
	fmt.Fprintln(out, path)
	return nil
}

func configShow(args []string, out io.Writer) error {
	if done, err := noArguments("config show", args, out, usageConfig); done || err != nil {
		return err
	}
	st, err := loadSettings()
	if err != nil {
		return err
	}
	data, err := config.Marshal(st.file)
	if err != nil {
		return err
	}

	source := "built-in defaults (no settings file yet)"
	if st.found {
		source = st.path
	}
	fmt.Fprintf(out, "# settings in effect: %s\n", source)
	if names := envOverrides(); len(names) > 0 {
		fmt.Fprintf(out, "# overridden by the environment: %s\n", strings.Join(names, ", "))
	}
	_, err = out.Write(data)
	return err
}

func envOverrides() []string {
	var names []string
	for _, name := range []string{config.EnvLLMModel, config.EnvLLMURL, config.EnvLLMAllowRemote} {
		if os.Getenv(name) != "" {
			names = append(names, name)
		}
	}
	return names
}

func configInit(args []string, out io.Writer) error {
	fs := flag.NewFlagSet("config init", flag.ContinueOnError)
	force := fs.Bool("force", false, "overwrite an existing file")
	if done, err := parseFlags(fs, args, out, usageConfig); done || err != nil {
		return err
	}
	if fs.NArg() > 0 {
		return fmt.Errorf("config init takes no arguments, got %q (see: nocturn help config)", fs.Arg(0))
	}

	path, _, err := configFilePath()
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return fmt.Errorf("create %s: %w", filepath.Dir(path), err)
	}

	flags := os.O_WRONLY | os.O_CREATE | os.O_EXCL // never replace a file by accident
	if *force {
		flags = os.O_WRONLY | os.O_CREATE | os.O_TRUNC
	}
	f, err := os.OpenFile(path, flags, 0o600)
	if errors.Is(err, os.ErrExist) {
		return fmt.Errorf("%s already exists; use --force to overwrite it", path)
	}
	if err != nil {
		return fmt.Errorf("write %s: %w", path, err)
	}
	if _, err := f.WriteString(config.Template); err != nil {
		closeErr := f.Close()
		return fmt.Errorf("write %s: %w", path, errors.Join(err, closeErr))
	}

	if err := f.Close(); err != nil {
		return fmt.Errorf("write %s: %w", path, err)
	}

	fmt.Fprintf(out, "wrote %s\nEdit it, then check it with: nocturn config check\n", path)
	return nil
}

func configCheck(args []string, out io.Writer) error {
	if done, err := noArguments("config check", args, out, usageConfig); done || err != nil {
		return err
	}
	path, _, err := configFilePath()
	if err != nil {
		return err
	}
	f, found, err := config.Load(path)
	if err != nil {
		return err
	}
	if !found {
		fmt.Fprintf(out, "no settings file at %s: the defaults are in use\n(create one with: nocturn config init)\n", path)
	} else {
		fmt.Fprintf(out, "ok: %s\n", path)
	}

	st := settings{file: f, path: path, found: found}
	if !st.llmConfigured() {
		fmt.Fprintln(out, "model: none set (explain is unavailable)")
		return nil
	}
	described, err := st.checkLLM()
	if err != nil {
		return err
	}
	fmt.Fprintf(out, "model: %s\n", described)
	return nil
}
