// Package detector turns a Snapshot into a short list of findings: the
// things a person on call would want to look at first.
//
// It is plain rules, no AI. That is deliberate: the findings are the facts
// the AI later explains, so they must be predictable and testable.
package detector

import (
	"cmp"
	"errors"
	"fmt"
	"path"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/Varun0856/nocturn/internal/collector"
)

// Severity says how urgent a finding is. Higher is more urgent.
type Severity int

const (
	Info Severity = iota
	Warning
	Critical
)

func (s Severity) String() string {
	switch s {
	case Info:
		return "info"
	case Warning:
		return "warning"
	default:
		return "critical"
	}
}

// Kinds of log source a finding can point at.
const (
	LogDocker  = "docker"
	LogSystemd = "systemd"
)

// LogRef names where the logs for a finding can be read.
type LogRef struct {
	Kind string // LogDocker or LogSystemd
	Name string // container name or unit name
}

// Finding is one thing that looks wrong.
type Finding struct {
	ID       string // stable, e.g. "unit-failed:nginx.service"
	Severity Severity
	Subject  string // what it is about: a unit, a container, "memory"
	Title    string // one line
	Detail   string // supporting facts
	Logs     *LogRef
}

// Config holds the thresholds. A threshold of 0 turns that level off.
type Config struct {
	CPUs               int      // used to judge load; 0 means 1
	MemWarn, MemCrit   float64  // percent of memory in use
	DiskWarn, DiskCrit float64  // percent of the disk in use
	LoadWarn, LoadCrit float64  // 5-minute load average per CPU
	IgnoreContainers   []string // wildcard patterns (see path.Match) for containers that never raise findings
	IgnoreUnits        []string // the same for systemd units
	// Settings for the findings that come from the wider collectors. A value
	// of 0 turns a rule off. The config file cannot set these yet.
	InodeWarn, InodeCrit       float64       // percent of a filesystem's inodes in use
	PSICPUWarn, PSICPUCrit     float64       // CPU pressure: percent of the last 10 seconds
	PSIMemWarn, PSIMemCrit     float64       // memory pressure
	PSIIOWarn, PSIIOCrit       float64       // disk pressure
	ProcMemWarn, ProcMemCrit   float64       // percent of all memory one process holds
	ZombieWarn                 int           // how many zombie processes
	CloseWaitWarn, SynRecvWarn int           // TCP connections stuck in those states
	KernelWindow               time.Duration // how far back kernel events still count
	// Trend rules, which need the agent's history. A value of 0 turns a rule off.
	DiskFullWarn, DiskFullCrit time.Duration // how long until a filesystem fills up
	LeakGrowth                 float64       // a process that steadily grew by this factor, e.g. 1.5
	AnomalyZ                   float64       // how far from normal counts as unusual
}

// DefaultConfig returns thresholds that suit most servers.
func DefaultConfig() Config {
	return Config{
		CPUs:    runtime.NumCPU(),
		MemWarn: 80, MemCrit: 90,
		DiskWarn: 85, DiskCrit: 95,
		LoadWarn: 1.5, LoadCrit: 3.0,

		InodeWarn: 90, InodeCrit: 98,
		PSICPUWarn: 40, PSICPUCrit: 80,
		PSIMemWarn: 10, PSIMemCrit: 30,
		PSIIOWarn: 20, PSIIOCrit: 50,
		ProcMemWarn: 50, ProcMemCrit: 70,
		ZombieWarn:    10,
		CloseWaitWarn: 100, SynRecvWarn: 100,
		KernelWindow: 24 * time.Hour,

		DiskFullWarn: 7 * 24 * time.Hour, DiskFullCrit: 24 * time.Hour,
		LeakGrowth: 1.5,
		AnomalyZ:   4,
	}
}

// Detect applies every rule to snap. The result is sorted with the most
// urgent first, then by ID, so the same snapshot always gives the same list.
func Detect(snap collector.Snapshot, cfg Config) []Finding {
	var out []Finding
	if snap.Errors["system"] == nil {
		out = append(out, systemFindings(snap.System, cfg)...)
	}
	out = append(out, containerFindings(snap.Containers, cfg.IgnoreContainers)...)
	out = append(out, unitFindings(snap.Units, cfg.IgnoreUnits)...)
	out = append(out, extraFindings(snap, cfg)...)
	out = append(out, errorFindings(snap.Errors)...)

	slices.SortFunc(out, func(a, b Finding) int {
		if c := cmp.Compare(b.Severity, a.Severity); c != 0 {
			return c
		}
		return strings.Compare(a.ID, b.ID)
	})
	return out
}

func levelFor(v, warn, crit float64) (Severity, bool) {
	switch {
	case crit > 0 && v >= crit:
		return Critical, true
	case warn > 0 && v >= warn:
		return Warning, true
	}
	return 0, false
}

func gib(n uint64) float64 { return float64(n) / (1 << 30) }

func systemFindings(s collector.SystemStats, cfg Config) []Finding {
	var out []Finding

	if sev, ok := levelFor(s.MemUsedPercent(), cfg.MemWarn, cfg.MemCrit); ok {
		out = append(out, Finding{
			ID:       "memory",
			Severity: sev,
			Subject:  "memory",
			Title:    fmt.Sprintf("Memory is %.0f%% used", s.MemUsedPercent()),
			Detail:   fmt.Sprintf("%.1f GiB available of %.1f GiB", gib(s.MemAvailable), gib(s.MemTotal)),
		})
	}

	if sev, ok := levelFor(s.DiskUsedPercent(), cfg.DiskWarn, cfg.DiskCrit); ok {
		out = append(out, Finding{
			ID:       "disk",
			Severity: sev,
			Subject:  "disk",
			Title:    fmt.Sprintf("Disk is %.0f%% full", s.DiskUsedPercent()),
			Detail:   fmt.Sprintf("%.1f GiB free of %.1f GiB", gib(s.DiskFree), gib(s.DiskTotal)),
		})
	}

	cpus := max(cfg.CPUs, 1)
	perCPU := s.Load5 / float64(cpus)
	if sev, ok := levelFor(perCPU, cfg.LoadWarn, cfg.LoadCrit); ok {
		out = append(out, Finding{
			ID:       "load",
			Severity: sev,
			Subject:  "load",
			Title:    fmt.Sprintf("Load is high: %.2f per CPU (5-minute average)", perCPU),
			Detail:   fmt.Sprintf("load averages %.2f %.2f %.2f on %d CPU(s)", s.Load1, s.Load5, s.Load15, cpus),
		})
	}
	return out
}

var exitCodeRe = regexp.MustCompile(`^Exited \((\d+)\)`)

// exitCode reads the code out of Docker's status text, "Exited (137) 2m ago".
func exitCode(status string) (int, bool) {
	m := exitCodeRe.FindStringSubmatch(status)
	if m == nil {
		return 0, false
	}
	code, err := strconv.Atoi(m[1])
	return code, err == nil
}

func exitHint(code int) string {
	switch code {
	case 137:
		return "exit code 137 means it was killed (SIGKILL), either by the out-of-memory killer or a forced stop"
	case 139:
		return "exit code 139 means it crashed with a segmentation fault"
	}
	return ""
}

func containerFindings(list []collector.Container, ignore []string) []Finding {
	var out []Finding
	for _, c := range list {
		name := c.Name
		if name == "" {
			name = c.ID
		}
		if matchesAny(ignore, name) {
			continue
		}
		ref := &LogRef{Kind: LogDocker, Name: name}
		add := func(rule string, sev Severity, title, detail string) {
			out = append(out, Finding{
				ID: rule + ":" + name, Severity: sev, Subject: name,
				Title: title, Detail: detail, Logs: ref,
			})
		}

		switch {
		case c.State == "restarting":
			add("container-restarting", Critical,
				fmt.Sprintf("Container %s keeps restarting", name), c.Status)
		case c.State == "dead":
			add("container-dead", Critical,
				fmt.Sprintf("Container %s is dead", name), c.Status)
		case c.State == "exited":
			code, ok := exitCode(c.Status)
			if !ok || code == 0 {
				continue // a clean exit is normal for one-off jobs
			}
			sev, detail := Warning, c.Status
			if code == 143 {
				sev = Info
				detail += " (stopped by SIGTERM, usually a normal stop)"
			} else if hint := exitHint(code); hint != "" {
				detail += ": " + hint
			}
			add("container-exited", sev,
				fmt.Sprintf("Container %s exited with code %d", name, code), detail)
		case c.State == "running" && strings.Contains(c.Status, "(unhealthy)"):
			add("container-unhealthy", Warning,
				fmt.Sprintf("Container %s is failing its health check", name), c.Status)
		}
	}
	return out
}

func unitFindings(list []collector.Unit, ignore []string) []Finding {
	var out []Finding
	for _, u := range list {
		if matchesAny(ignore, u.Name) {
			continue
		}

		detail := u.Active + "/" + u.Sub
		if u.Description != "" {
			detail = u.Description + " (" + detail + ")"
		}
		ref := &LogRef{Kind: LogSystemd, Name: u.Name}

		switch {
		case u.Active == "failed":
			out = append(out, Finding{
				ID: "unit-failed:" + u.Name, Severity: Critical, Subject: u.Name,
				Title: fmt.Sprintf("Service %s has failed", u.Name), Detail: detail, Logs: ref,
			})
		case u.Active == "activating" && u.Sub == "auto-restart":
			out = append(out, Finding{
				ID: "unit-restarting:" + u.Name, Severity: Warning, Subject: u.Name,
				Title: fmt.Sprintf("Service %s is restarting after a failure", u.Name), Detail: detail, Logs: ref,
			})
		}
	}
	return out
}

// errorFindings reports collectors that broke. A source that is simply not
// installed (ErrUnavailable) is normal and is not a finding.
func errorFindings(errs map[string]error) []Finding {
	var out []Finding
	for name, err := range errs {
		if err == nil || errors.Is(err, collector.ErrUnavailable) {
			continue
		}
		out = append(out, Finding{
			ID: "collector:" + name, Severity: Warning, Subject: name,
			Title: fmt.Sprintf("Could not read %s", name), Detail: err.Error(),
		})
	}
	return out
}

// matchesAny reports whether name matches one of the wildcard patterns. A
// malformed pattern matches nothing; config validation reports those.
func matchesAny(patterns []string, name string) bool {
	for _, p := range patterns {
		if ok, err := path.Match(p, name); err == nil && ok {
			return true
		}
	}
	return false
}
