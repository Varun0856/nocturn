package collector

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// Pressure says how much work was stalled waiting for a resource during the
// last 10 seconds, as a percentage of that time. It comes from the kernel's
// pressure stall information (PSI) and is the most direct measure of "the
// machine feels slow": it measures waiting, not just how busy things are.
//
// "Some" is the share of time at least one task was waiting; "full" is the
// share of time every task was stalled.
type Pressure struct {
	CPUSome    float64
	MemorySome float64
	MemoryFull float64
	IOSome     float64
	IOFull     float64
}

// PressureCollector reads /proc/pressure.
type PressureCollector struct {
	ProcDir string // usually /proc
}

// NewPressureCollector returns a PressureCollector that reads the real /proc.
func NewPressureCollector() *PressureCollector { return &PressureCollector{ProcDir: "/proc"} }

// Collect reads the three pressure files. Kernels older than 4.20, or built
// or started without pressure information, do not have them: that is
// reported as unavailable, not as a failure.
func (c *PressureCollector) Collect(_ context.Context) (Pressure, error) {
	var p Pressure
	files := []struct {
		name       string
		some, full *float64
	}{
		{"cpu", &p.CPUSome, nil},
		{"memory", &p.MemorySome, &p.MemoryFull},
		{"io", &p.IOSome, &p.IOFull},
	}
	for _, f := range files {
		data, err := os.ReadFile(filepath.Join(c.ProcDir, "pressure", f.name))
		if err != nil {
			return Pressure{}, fmt.Errorf("pressure: %w: %w (the kernel needs pressure stall information, available since Linux 4.20)", ErrUnavailable, err)
		}
		some, full, err := parsePressure(string(data))
		if err != nil {
			return Pressure{}, fmt.Errorf("pressure: %s: %w", f.name, err)
		}
		*f.some = some
		if f.full != nil {
			*f.full = full
		}
	}
	return p, nil
}

// parsePressure reads the 10-second averages from
//
//	some avg10=0.00 avg60=0.00 avg300=0.00 total=0
//	full avg10=0.00 avg60=0.00 avg300=0.00 total=0
func parsePressure(data string) (some, full float64, err error) {
	seen := false
	for _, line := range strings.Split(data, "\n") {
		f := strings.Fields(line)
		if len(f) < 2 {
			continue
		}
		for _, kv := range f[1:] {
			v, ok := strings.CutPrefix(kv, "avg10=")
			if !ok {
				continue
			}
			n, perr := strconv.ParseFloat(v, 64)
			if perr != nil {
				return 0, 0, perr
			}
			switch f[0] {
			case "some":
				some, seen = n, true
			case "full":
				full = n
			}
		}
	}
	if !seen {
		return 0, 0, errors.New("no \"some\" line")
	}
	return some, full, nil
}
