package collector

import (
	"context"
	"sync"
	"time"
)

// The small interfaces below let the Snapshot code be tested with fakes.

// SystemSource provides machine health numbers.
type SystemSource interface {
	Collect(ctx context.Context) (SystemStats, error)
}

// ContainerSource provides the container list.
type ContainerSource interface {
	Collect(ctx context.Context) ([]Container, error)
}

// UnitSource provides the service list.
type UnitSource interface {
	Collect(ctx context.Context) ([]Unit, error)
}

// ProcessSource provides the process list.
type ProcessSource interface {
	Collect(ctx context.Context) ([]Process, error)
}

// NetworkSource provides listening sockets and connection counts.
type NetworkSource interface {
	Collect(ctx context.Context) (Network, error)
}

// FilesystemSource provides the mounted filesystems.
type FilesystemSource interface {
	Collect(ctx context.Context) ([]Filesystem, error)
}

// PressureSource provides pressure stall information.
type PressureSource interface {
	Collect(ctx context.Context) (Pressure, error)
}

// KernelSource provides notable kernel events.
type KernelSource interface {
	Collect(ctx context.Context) ([]KernelEvent, error)
}

// Snapshot is everything nocturn knows about the machine at one moment.
// A source that failed is missing from the data and listed in Errors, so one
// broken collector never blanks the whole dashboard.
type Snapshot struct {
	Time         time.Time
	System       SystemStats
	Pressure     Pressure
	HavePressure bool // false when pressure information is missing, so a zero means "unknown"
	Containers   []Container
	Units        []Unit
	Processes    []Process
	Network      Network
	Filesystems  []Filesystem
	KernelEvents []KernelEvent

	// Errors holds sources that failed. Keys: "system", "docker", "systemd",
	// "processes", "network", "filesystems", "pressure", "kernel".
	Errors map[string]error
}

// Collectors bundles the sources that make up a Snapshot. Any may be nil.
type Collectors struct {
	System      SystemSource
	Containers  ContainerSource
	Units       UnitSource
	Processes   ProcessSource
	Network     NetworkSource
	Filesystems FilesystemSource
	Pressure    PressureSource
	Kernel      KernelSource
}

// Default returns collectors wired to this machine.
func Default() *Collectors {
	return &Collectors{
		System:      NewSystemCollector(),
		Containers:  NewDockerCollector(DefaultDockerSocket()),
		Units:       NewSystemdCollector(SafeRunner{}),
		Processes:   NewProcessCollector(),
		Network:     NewNetworkCollector(),
		Filesystems: NewFilesystemCollector(),
		Pressure:    NewPressureCollector(),
		Kernel:      NewKernelCollector(SafeRunner{}),
	}
}

// Collect queries all sources at the same time and merges the results.
func (c *Collectors) Collect(ctx context.Context) Snapshot {
	snap := Snapshot{Time: time.Now(), Errors: map[string]error{}}

	var (
		wg sync.WaitGroup
		mu sync.Mutex // guards snap.Errors, the only thing goroutines share
	)
	// Each source writes to its own field of snap, so they never collide. A
	// source that fails leaves its field empty.
	run := func(name string, collect func() error) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := collect(); err != nil {
				mu.Lock()
				snap.Errors[name] = err
				mu.Unlock()
			}
		}()
	}

	if c.System != nil {
		run("system", func() error {
			v, err := c.System.Collect(ctx)
			if err == nil {
				snap.System = v
			}
			return err
		})
	}
	if c.Containers != nil {
		run("docker", func() error {
			v, err := c.Containers.Collect(ctx)
			if err == nil {
				snap.Containers = v
			}
			return err
		})
	}
	if c.Units != nil {
		run("systemd", func() error {
			v, err := c.Units.Collect(ctx)
			if err == nil {
				snap.Units = v
			}
			return err
		})
	}
	if c.Processes != nil {
		run("processes", func() error {
			v, err := c.Processes.Collect(ctx)
			if err == nil {
				snap.Processes = v
			}
			return err
		})
	}
	if c.Network != nil {
		run("network", func() error {
			v, err := c.Network.Collect(ctx)
			if err == nil {
				snap.Network = v
			}
			return err
		})
	}
	if c.Filesystems != nil {
		run("filesystems", func() error {
			v, err := c.Filesystems.Collect(ctx)
			if err == nil {
				snap.Filesystems = v
			}
			return err
		})
	}
	if c.Pressure != nil {
		run("pressure", func() error {
			v, err := c.Pressure.Collect(ctx)
			if err == nil {
				snap.Pressure, snap.HavePressure = v, true
			}
			return err
		})
	}
	if c.Kernel != nil {
		run("kernel", func() error {
			v, err := c.Kernel.Collect(ctx)
			if err == nil {
				snap.KernelEvents = v
			}
			return err
		})
	}

	wg.Wait()
	return snap
}
