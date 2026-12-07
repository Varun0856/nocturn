package config

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"time"

	toml "github.com/pelletier/go-toml/v2"
)

const (
	// EnvConfig names the config file to use instead of the default location.
	EnvConfig = "NOCTURN_CONFIG"

	configFileName = "config.toml"
	minRefresh     = time.Second
)

// File is nocturn's settings file. Every setting is optional: a missing one
// keeps the value from DefaultFile.
type File struct {
	Dashboard  Dashboard  `toml:"dashboard"`
	Thresholds Thresholds `toml:"thresholds"`
	Ignore     Ignore     `toml:"ignore"`
	LLM        LLMFile    `toml:"llm"`
}

// Dashboard holds settings for the live dashboard.
type Dashboard struct {
	Refresh string `toml:"refresh"` // a duration such as "5s"; at least 1s
}

// Thresholds says when the detector raises findings. A value of 0 turns that
// level off.
type Thresholds struct {
	MemoryWarn float64 `toml:"memory_warn"` // percent of memory in use
	MemoryCrit float64 `toml:"memory_crit"`
	DiskWarn   float64 `toml:"disk_warn"` // percent of the disk in use
	DiskCrit   float64 `toml:"disk_crit"`
	LoadWarn   float64 `toml:"load_warn"` // 5-minute load average per CPU
	LoadCrit   float64 `toml:"load_crit"`
	CPUs       int     `toml:"cpus"` // 0 means detect
}

// Ignore lists containers and units that never raise findings. Entries are
// patterns that may use * and ? wildcards.
type Ignore struct {
	Containers []string `toml:"containers"`
	Units      []string `toml:"units"`
}

// LLMFile is the [llm] section: which local model to ask.
type LLMFile struct {
	Model       string `toml:"model"`
	URL         string `toml:"url"`
	AllowRemote bool   `toml:"allow_remote"`
}

// DefaultFile returns the settings used when there is no config file.
func DefaultFile() File {
	return File{
		Dashboard: Dashboard{Refresh: "5s"},
		Thresholds: Thresholds{
			MemoryWarn: 80, MemoryCrit: 90,
			DiskWarn: 85, DiskCrit: 95,
			LoadWarn: 1.5, LoadCrit: 3,
		},
		Ignore: Ignore{Containers: []string{}, Units: []string{}},
	}
}

// Path returns where the config file lives, and whether that was chosen
// explicitly through NOCTURN_CONFIG (so a missing file is a mistake rather
// than "use the defaults").
//
// Order: $NOCTURN_CONFIG, then $XDG_CONFIG_HOME/nocturn/config.toml, then
// ~/.config/nocturn/config.toml.
func Path() (file string, explicit bool, err error) {
	if p := os.Getenv(EnvConfig); p != "" {
		return p, true, nil
	}
	if d := os.Getenv("XDG_CONFIG_HOME"); d != "" {
		if !filepath.IsAbs(d) {
			return "", false, fmt.Errorf("config: XDG_CONFIG_HOME must be an absolute path, got %q", d)
		}
		return filepath.Join(d, appDirName, configFileName), false, nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", false, errors.Join(errors.New("config: cannot find home directory"), err)
	}
	return filepath.Join(home, ".config", appDirName, configFileName), false, nil
}

// Load reads the config file at file. A missing file is not an error: it
// returns the defaults and found == false.
func Load(file string) (f File, found bool, err error) {
	data, err := os.ReadFile(file)
	if errors.Is(err, os.ErrNotExist) {
		return DefaultFile(), false, nil
	}
	if err != nil {
		return File{}, false, fmt.Errorf("config: read %s: %w", file, err)
	}
	f, err = Parse(data)
	if err != nil {
		return File{}, false, fmt.Errorf("config: %s: %w", file, err)
	}
	return f, true, nil
}

// Parse reads settings from TOML text. Settings that are not mentioned keep
// their defaults, and a setting nocturn does not know is an error, so a typo
// never goes unnoticed.
func Parse(data []byte) (File, error) {
	f := DefaultFile()
	dec := toml.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&f); err != nil {
		return File{}, describeDecodeError(err)
	}
	if err := f.Validate(); err != nil {
		return File{}, err
	}
	return f, nil
}

func describeDecodeError(err error) error {
	var strict *toml.StrictMissingError
	if errors.As(err, &strict) {
		return fmt.Errorf("unknown setting (check the spelling):\n%s", strict.String())
	}
	var derr *toml.DecodeError
	if errors.As(err, &derr) {
		return errors.New(derr.String())
	}
	return err
}

// Validate reports every problem it finds, not just the first.
func (f File) Validate() error {
	var problems []string
	add := func(format string, args ...any) { problems = append(problems, fmt.Sprintf(format, args...)) }

	if d, err := time.ParseDuration(f.Dashboard.Refresh); err != nil || d < minRefresh {
		add(`dashboard.refresh must be a duration of at least 1s, such as "5s" (got %q)`, f.Dashboard.Refresh)
	}

	t := f.Thresholds
	pair := func(name string, warn, crit, limit float64) {
		switch {
		case warn < 0 || crit < 0:
			add("thresholds.%s_warn and thresholds.%s_crit must not be negative", name, name)
		case limit > 0 && (warn > limit || crit > limit):
			add("thresholds.%s_warn and thresholds.%s_crit must be at most %g", name, name, limit)
		case warn > 0 && crit > 0 && warn >= crit:
			add("thresholds.%s_warn (%g) must be lower than thresholds.%s_crit (%g)", name, warn, name, crit)
		}
	}
	pair("memory", t.MemoryWarn, t.MemoryCrit, 100)
	pair("disk", t.DiskWarn, t.DiskCrit, 100)
	pair("load", t.LoadWarn, t.LoadCrit, 0)
	if t.CPUs < 0 {
		add("thresholds.cpus must not be negative")
	}

	for _, p := range f.Ignore.Containers {
		if _, err := path.Match(p, ""); err != nil {
			add("ignore.containers: %q is not a valid pattern", p)
		}
	}
	for _, p := range f.Ignore.Units {
		if _, err := path.Match(p, ""); err != nil {
			add("ignore.units: %q is not a valid pattern", p)
		}
	}

	if len(problems) == 0 {
		return nil
	}
	return fmt.Errorf("invalid settings:\n  - %s", strings.Join(problems, "\n  - "))
}

// RefreshInterval is how often the dashboard re-reads the machine.
func (f File) RefreshInterval() time.Duration {
	d, err := time.ParseDuration(f.Dashboard.Refresh)
	if err != nil || d < minRefresh {
		return 5 * time.Second
	}
	return d
}

// ResolveLLM returns the model settings: values from the file, overridden by
// the NOCTURN_LLM_* environment variables.
func (f File) ResolveLLM() (LLM, error) {
	cfg := LLM{URL: DefaultLLMURL, Model: f.LLM.Model, AllowRemote: f.LLM.AllowRemote}
	if f.LLM.URL != "" {
		cfg.URL = f.LLM.URL
	}
	if u := os.Getenv(EnvLLMURL); u != "" {
		cfg.URL = u
	}
	if m := os.Getenv(EnvLLMModel); m != "" {
		cfg.Model = m
	}
	if v := os.Getenv(EnvLLMAllowRemote); v != "" {
		allow, err := parseBool(v)
		if err != nil {
			return LLM{}, fmt.Errorf("config: %s must be true or false, got %q", EnvLLMAllowRemote, v)
		}
		cfg.AllowRemote = allow
	}
	if cfg.Model == "" {
		return LLM{}, fmt.Errorf("config: no model is set: put model = \"...\" under [llm] in the config file (nocturn config init), or set %s (run `ollama list` to see what is installed)", EnvLLMModel)
	}
	return cfg, nil
}

// Marshal writes the settings as TOML.
func Marshal(f File) ([]byte, error) { return toml.Marshal(f) }

// Equal reports whether two settings are the same.
func (f File) Equal(o File) bool {
	return f.Dashboard == o.Dashboard && f.Thresholds == o.Thresholds && f.LLM == o.LLM &&
		slices.Equal(f.Ignore.Containers, o.Ignore.Containers) &&
		slices.Equal(f.Ignore.Units, o.Ignore.Units)
}

// Template is the commented file written by `nocturn config init`. A test
// keeps it in step with DefaultFile.
const Template = `# nocturn settings
#
# Every setting is optional: a missing one uses the value shown here.
# Environment variables NOCTURN_LLM_MODEL, NOCTURN_LLM_URL and
# NOCTURN_LLM_ALLOW_REMOTE override the [llm] section.
# Check this file at any time with: nocturn config check

[dashboard]
# How often the dashboard re-reads the machine. At least 1s.
refresh = "5s"

[thresholds]
# Percent of memory and of the disk in use at which a finding is raised.
# Setting a value to 0 turns that level off.
memory_warn = 80.0
memory_crit = 90.0
disk_warn = 85.0
disk_crit = 95.0

# Five-minute load average per CPU.
load_warn = 1.5
load_crit = 3.0

# How many CPUs to judge load against. 0 means detect it.
cpus = 0

[ignore]
# Containers and systemd units that should never raise findings, such as
# one-off jobs or things you know are noisy. Patterns use * and ? wildcards:
#   containers = ["buildkit*", "tmp-*"]
#   units = ["fwupd-refresh.service", "*.mount"]
containers = []
units = []

[llm]
# Needed for "nocturn explain" and the dashboard's "e" key. Use a model name
# from "ollama list".
# model = "qwen2.5-coder:3b"
# url = "http://127.0.0.1:11434"
# Only set this if your model server is NOT on this machine. Prompts contain
# data from your servers.
# allow_remote = false
`
