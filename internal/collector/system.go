package collector

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// SystemStats is a point-in-time view of the machine's health.
type SystemStats struct {
	Load1, Load5, Load15 float64
	MemTotal             uint64 // bytes
	MemAvailable         uint64 // bytes
	DiskTotal            uint64 // bytes
	DiskFree             uint64 // bytes available to normal users
	Uptime               time.Duration
}

// MemUsedPercent returns memory in use as 0-100.
func (s SystemStats) MemUsedPercent() float64 {
	if s.MemTotal == 0 {
		return 0
	}
	return 100 * float64(s.MemTotal-min(s.MemAvailable, s.MemTotal)) / float64(s.MemTotal)
}

// DiskUsedPercent returns disk in use as 0-100.
func (s SystemStats) DiskUsedPercent() float64 {
	if s.DiskTotal == 0 {
		return 0
	}
	return 100 * float64(s.DiskTotal-min(s.DiskFree, s.DiskTotal)) / float64(s.DiskTotal)
}

// CPUSample is one reading of the kernel's cumulative CPU counters.
// CPU usage is the change between two samples, so you need two.
type CPUSample struct {
	Idle, Total uint64
}

// CPUPercent returns CPU busy time between two samples as 0-100.
func CPUPercent(prev, cur CPUSample) float64 {
	if cur.Total <= prev.Total || cur.Idle < prev.Idle {
		return 0 // no time passed, or the counters reset
	}
	dTotal := float64(cur.Total - prev.Total)
	dIdle := float64(cur.Idle - prev.Idle)
	return 100 * (1 - dIdle/dTotal)
}

// SystemCollector reads Linux's /proc filesystem. It is Linux-only for now.
// ProcDir is configurable so tests can point it at fake files.
type SystemCollector struct {
	ProcDir  string // usually /proc
	DiskPath string // which filesystem to report, usually /
}

// NewSystemCollector returns a SystemCollector that reads the real /proc.
func NewSystemCollector() *SystemCollector {
	return &SystemCollector{ProcDir: "/proc", DiskPath: "/"}
}

// Collect reads load, memory, uptime and disk usage.
// The context is accepted so it satisfies SystemSource; reading /proc is
// instant, so it is not used yet.
func (s *SystemCollector) Collect(_ context.Context) (SystemStats, error) {
	var st SystemStats

	data, err := s.read("loadavg")
	if err != nil {
		return st, err
	}
	if st.Load1, st.Load5, st.Load15, err = parseLoadavg(data); err != nil {
		return st, err
	}

	if data, err = s.read("meminfo"); err != nil {
		return st, err
	}
	if st.MemTotal, st.MemAvailable, err = parseMeminfo(data); err != nil {
		return st, err
	}

	if data, err = s.read("uptime"); err != nil {
		return st, err
	}
	if st.Uptime, err = parseUptime(data); err != nil {
		return st, err
	}

	var fs syscall.Statfs_t
	if err := syscall.Statfs(s.DiskPath, &fs); err != nil {
		return st, fmt.Errorf("disk: statfs %s: %w", s.DiskPath, err)
	}
	st.DiskTotal = fs.Blocks * uint64(fs.Bsize)
	st.DiskFree = fs.Bavail * uint64(fs.Bsize)
	return st, nil
}

// CPUSample reads the cumulative CPU counters from /proc/stat.
func (s *SystemCollector) CPUSample() (CPUSample, error) {
	data, err := s.read("stat")
	if err != nil {
		return CPUSample{}, err
	}
	return parseCPUStat(data)
}

func (s *SystemCollector) read(name string) (string, error) {
	b, err := os.ReadFile(filepath.Join(s.ProcDir, name))
	if err != nil {
		return "", fmt.Errorf("system: %w", err)
	}
	return string(b), nil
}

// parseLoadavg parses "0.52 0.58 0.59 1/467 12345".
func parseLoadavg(data string) (l1, l5, l15 float64, err error) {
	f := strings.Fields(data)
	if len(f) < 3 {
		return 0, 0, 0, fmt.Errorf("system: loadavg: expected 3+ fields, got %d", len(f))
	}
	vals := make([]float64, 3)
	for i := range vals {
		if vals[i], err = strconv.ParseFloat(f[i], 64); err != nil {
			return 0, 0, 0, fmt.Errorf("system: loadavg: %w", err)
		}
	}
	return vals[0], vals[1], vals[2], nil
}

// parseMeminfo reads MemTotal and MemAvailable (reported in kB) as bytes.
func parseMeminfo(data string) (total, avail uint64, err error) {
	var haveTotal, haveAvail bool
	for _, line := range strings.Split(data, "\n") {
		key, rest, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		f := strings.Fields(rest)
		if len(f) == 0 {
			continue
		}
		switch key {
		case "MemTotal", "MemAvailable":
			kb, perr := strconv.ParseUint(f[0], 10, 64)
			if perr != nil {
				return 0, 0, fmt.Errorf("system: meminfo %s: %w", key, perr)
			}
			if key == "MemTotal" {
				total, haveTotal = kb*1024, true
			} else {
				avail, haveAvail = kb*1024, true
			}
		}
	}
	if !haveTotal || !haveAvail {
		return 0, 0, fmt.Errorf("system: meminfo is missing MemTotal or MemAvailable")
	}
	return total, avail, nil
}

// parseUptime parses "12345.67 54321.00" and keeps the first number.
func parseUptime(data string) (time.Duration, error) {
	f := strings.Fields(data)
	if len(f) < 1 {
		return 0, fmt.Errorf("system: uptime is empty")
	}
	secs, err := strconv.ParseFloat(f[0], 64)
	if err != nil {
		return 0, fmt.Errorf("system: uptime: %w", err)
	}
	return time.Duration(secs * float64(time.Second)), nil
}

// parseCPUStat reads the aggregate "cpu" line of /proc/stat:
//
//	cpu  user nice system idle iowait irq softirq steal guest guest_nice
//
// guest time is already counted inside user, so only the first eight
// numbers are summed. idle and iowait both count as "not busy".
func parseCPUStat(data string) (CPUSample, error) {
	for _, line := range strings.Split(data, "\n") {
		f := strings.Fields(line)
		if len(f) == 0 || f[0] != "cpu" {
			continue
		}
		if len(f) < 9 {
			return CPUSample{}, fmt.Errorf("system: stat: cpu line has %d fields, want 9+", len(f))
		}
		var nums [8]uint64
		for i := range nums {
			n, err := strconv.ParseUint(f[i+1], 10, 64)
			if err != nil {
				return CPUSample{}, fmt.Errorf("system: stat: %w", err)
			}
			nums[i] = n
		}
		var total uint64
		for _, n := range nums {
			total += n
		}
		return CPUSample{Idle: nums[3] + nums[4], Total: total}, nil
	}
	return CPUSample{}, fmt.Errorf("system: stat: no aggregate cpu line")
}
