package config

import (
	"bytes"
	"errors"
	"fmt"
	"net"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	toml "github.com/pelletier/go-toml/v2"
)

const (
	// EnvConfig names the config file to use instead of the default location.
	EnvConfig = "NOCTURN_CONFIG"

	configFileName = "config.toml"
	metricsFile    = "metrics.db"
	minRefresh     = time.Second
	minInterval    = 5 * time.Second
	minRetention   = time.Hour
)

// File is nocturn's settings file. Every setting is optional: a missing one
// keeps the value from DefaultFile.
type File struct {
	Dashboard  Dashboard  `toml:"dashboard"`
	Thresholds Thresholds `toml:"thresholds"`
	Ignore     Ignore     `toml:"ignore"`
	Agent      Agent      `toml:"agent"`
	LLM        LLMFile    `toml:"llm"`
}

// Dashboard holds settings for the live dashboard.
type Dashboard struct {
	Refresh string `toml:"refresh"` // a duration such as "5s"; at least 1s
}

// Thresholds says when the detector raises findings. A value of 0 turns that
// level off. Durations accept "h", "m", "s" and also "d" for days.
type Thresholds struct {
	MemoryWarn float64 `toml:"memory_warn"` // percent of memory in use
	MemoryCrit float64 `toml:"memory_crit"`
	DiskWarn   float64 `toml:"disk_warn"` // percent of a filesystem in use
	DiskCrit   float64 `toml:"disk_crit"`
	LoadWarn   float64 `toml:"load_warn"` // 5-minute load average per CPU
	LoadCrit   float64 `toml:"load_crit"`
	CPUs       int     `toml:"cpus"` // 0 means detect

	InodesWarn         float64 `toml:"inodes_warn"` // percent of a filesystem's inodes in use
	InodesCrit         float64 `toml:"inodes_crit"`
	PressureCPUWarn    float64 `toml:"pressure_cpu_warn"` // percent of the last 10 seconds that work waited
	PressureCPUCrit    float64 `toml:"pressure_cpu_crit"`
	PressureMemoryWarn float64 `toml:"pressure_memory_warn"`
	PressureMemoryCrit float64 `toml:"pressure_memory_crit"`
	PressureIOWarn     float64 `toml:"pressure_io_warn"`
	PressureIOCrit     float64 `toml:"pressure_io_crit"`
	ProcessMemoryWarn  float64 `toml:"process_memory_warn"` // percent of all memory one process holds
	ProcessMemoryCrit  float64 `toml:"process_memory_crit"`
	Zombies            int     `toml:"zombies"`       // how many zombie processes
	CloseWait          int     `toml:"close_wait"`    // TCP connections stuck in CLOSE_WAIT
	SynRecv            int     `toml:"syn_recv"`      // half-open TCP connections
	KernelWindow       string  `toml:"kernel_window"` // how far back kernel events count

	DiskFullWarn     string  `toml:"disk_full_warn"` // trend: time left before a disk fills
	DiskFullCrit     string  `toml:"disk_full_crit"`
	MemoryLeakGrowth float64 `toml:"memory_leak_growth"` // trend: steady growth by this factor, 0 = off
	Anomaly          float64 `toml:"anomaly"`            // trend: how unusual counts as unusual, 0 = off
}

// Ignore lists containers and units that never raise findings. Entries are
// patterns that may use * and ? wildcards.
type Ignore struct {
	Containers []string `toml:"containers"`
	Units      []string `toml:"units"`
}

// Agent holds settings for `nocturn agent`, which records history.
type Agent struct {
	Interval      string `toml:"interval"`       // how often to record; at least 5s
	Retention     string `toml:"retention"`      // how long to keep history; at least 1h
	Path          string `toml:"path"`           // the history database; empty means the state directory
	MetricsListen string `toml:"metrics_listen"` // serve Prometheus metrics here, such as "127.0.0.1:9477"; empty means off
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

			InodesWarn: 90, InodesCrit: 98,
			PressureCPUWarn: 40, PressureCPUCrit: 80,
			PressureMemoryWarn: 10, PressureMemoryCrit: 30,
			PressureIOWarn: 20, PressureIOCrit: 50,
			ProcessMemoryWarn: 50, ProcessMemoryCrit: 70,
			Zombies: 10, CloseWait: 100, SynRecv: 100,
			KernelWindow: "24h",

			DiskFullWarn: "7d", DiskFullCrit: "24h",
			MemoryLeakGrowth: 1.5,
			Anomaly:          4,
		},
		Ignore: Ignore{Containers: []string{}, Units: []string{}},
		Agent:  Agent{Interval: "30s", Retention: "14d"},
	}
}

// ParseDuration is time.ParseDuration that also accepts whole or fractional
// days, such as "7d".
func ParseDuration(s string) (time.Duration, error) {
	if num, ok := strings.CutSuffix(s, "d"); ok {
		n, err := strconv.ParseFloat(num, 64)
		if err != nil || n < 0 {
			return 0, fmt.Errorf("invalid duration %q", s)
		}
		return time.Duration(n * 24 * float64(time.Hour)), nil
	}
	return time.ParseDuration(s)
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
	pair("inodes", t.InodesWarn, t.InodesCrit, 100)
	pair("pressure_cpu", t.PressureCPUWarn, t.PressureCPUCrit, 100)
	pair("pressure_memory", t.PressureMemoryWarn, t.PressureMemoryCrit, 100)
	pair("pressure_io", t.PressureIOWarn, t.PressureIOCrit, 100)
	pair("process_memory", t.ProcessMemoryWarn, t.ProcessMemoryCrit, 100)
	if t.CPUs < 0 {
		add("thresholds.cpus must not be negative")
	}
	if t.Zombies < 0 || t.CloseWait < 0 || t.SynRecv < 0 {
		add("thresholds.zombies, thresholds.close_wait and thresholds.syn_recv must not be negative")
	}

	span := func(key, value string) time.Duration {
		d, err := ParseDuration(value)
		if err != nil || d < 0 {
			add(`thresholds.%s must be a duration such as "24h" or "7d" (got %q)`, key, value)
			return 0
		}
		return d
	}
	span("kernel_window", t.KernelWindow)
	warn, crit := span("disk_full_warn", t.DiskFullWarn), span("disk_full_crit", t.DiskFullCrit)
	if warn > 0 && crit > 0 && crit >= warn {
		add("thresholds.disk_full_crit (%s) must be shorter than thresholds.disk_full_warn (%s)", t.DiskFullCrit, t.DiskFullWarn)
	}
	if t.MemoryLeakGrowth < 0 || (t.MemoryLeakGrowth > 0 && t.MemoryLeakGrowth <= 1) {
		add("thresholds.memory_leak_growth must be 0 (off) or more than 1, such as 1.5 (got %g)", t.MemoryLeakGrowth)
	}
	if t.Anomaly < 0 {
		add("thresholds.anomaly must not be negative")
	}

	if d, err := ParseDuration(f.Agent.Interval); err != nil || d < minInterval {
		add(`agent.interval must be a duration of at least 5s, such as "30s" (got %q)`, f.Agent.Interval)
	}
	if d, err := ParseDuration(f.Agent.Retention); err != nil || d < minRetention {
		add(`agent.retention must be a duration of at least 1h, such as "14d" (got %q)`, f.Agent.Retention)
	}
	if l := f.Agent.MetricsListen; l != "" {
		if _, _, err := net.SplitHostPort(l); err != nil {
			add(`agent.metrics_listen must look like "127.0.0.1:9477" (got %q)`, l)
		}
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

// AgentInterval is how often the agent records.
func (f File) AgentInterval() time.Duration {
	d, err := ParseDuration(f.Agent.Interval)
	if err != nil || d < minInterval {
		return 30 * time.Second
	}
	return d
}

// AgentRetention is how long the agent keeps history.
func (f File) AgentRetention() time.Duration {
	d, err := ParseDuration(f.Agent.Retention)
	if err != nil || d < minRetention {
		return 14 * 24 * time.Hour
	}
	return d
}

// MetricsPath is where the history database lives: the path in the settings,
// or metrics.db in the state directory.
func (f File) MetricsPath() (string, error) {
	if f.Agent.Path != "" {
		return f.Agent.Path, nil
	}
	dir, err := StateDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, metricsFile), nil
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
	return f.Dashboard == o.Dashboard && f.Thresholds == o.Thresholds && f.Agent == o.Agent && f.LLM == o.LLM &&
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
# Percent of memory and of a filesystem in use at which a finding is raised.
# Setting a value to 0 turns that level off.
memory_warn = 80.0
memory_crit = 90.0
disk_warn = 85.0
disk_crit = 95.0

# Five-minute load average per CPU, and how many CPUs to judge it against
# (0 means detect).
load_warn = 1.5
load_crit = 3.0
cpus = 0

# Percent of a filesystem's inodes in use. With none left, no file can be
# created even if there is free space.
inodes_warn = 90.0
inodes_crit = 98.0

# Pressure: the percent of the last 10 seconds that work was stalled waiting
# for the CPU, memory or the disk. It says "slow" more directly than "busy".
pressure_cpu_warn = 40.0
pressure_cpu_crit = 80.0
pressure_memory_warn = 10.0
pressure_memory_crit = 30.0
pressure_io_warn = 20.0
pressure_io_crit = 50.0

# Percent of all memory that one process holds.
process_memory_warn = 50.0
process_memory_crit = 70.0

# How many zombie processes, and how many TCP connections stuck in
# CLOSE_WAIT or half-open (SYN_RECV), before a finding is raised.
zombies = 10
close_wait = 100
syn_recv = 100

# How far back kernel events (out-of-memory kills, crashes, disk errors) count.
# Durations accept h, m, s and also d for days.
kernel_window = "24h"

# These need the agent's history (see [agent] below).
# Warn when a filesystem is predicted to fill within this time; critical within
# the second one.
disk_full_warn = "7d"
disk_full_crit = "24h"
# Warn about a process whose memory grew steadily by at least this factor.
# 0 turns it off.
memory_leak_growth = 1.5
# Warn when CPU, memory, load or pressure is this many "typical spreads" above
# what is normal for this time of day. Higher means fewer warnings. 0 turns it off.
anomaly = 4.0

[ignore]
# Containers and systemd units that should never raise findings, such as
# one-off jobs or things you know are noisy. Patterns use * and ? wildcards:
#   containers = ["buildkit*", "tmp-*"]
#   units = ["fwupd-refresh.service", "*.mount"]
containers = []
units = []

[agent]
# "nocturn agent run" records readings so nocturn can spot trends, learn what
# is normal, and remember when each problem began and ended.
# How often to record (at least 5s) and how long to keep it (at least 1h).
interval = "30s"
retention = "14d"
# Where the history is kept. By default: metrics.db in the state directory.
# path = "/var/lib/nocturn/metrics.db"
# Serve Prometheus metrics at http://ADDRESS/metrics while the agent runs. Empty
# (the default) opens no port. There is no authentication, so keep it on
# 127.0.0.1 unless the network is trusted.
# metrics_listen = "127.0.0.1:9477"

[llm]
# Needed for "nocturn explain" and the dashboard's "e" key. Use a model name
# from "ollama list".
# model = "qwen2.5-coder:3b"
# url = "http://127.0.0.1:11434"
# Only set this if your model server is NOT on this machine. Prompts contain
# data from your servers.
# allow_remote = false
`
