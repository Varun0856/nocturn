package collector

import (
	"context"
	"sync"
	"time"
)

// The three small interfaces below let the Snapshot code be tested with fakes.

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

// Snapshot is everything nocturn knows about the machine at one moment.
// A source that failed is missing from the data and listed in Errors, so one
// broken collector never blanks the whole dashboard.
type Snapshot struct {
	Time       time.Time
	System     SystemStats
	Containers []Container
	Units      []Unit
	Errors     map[string]error // keys: "system", "docker", "systemd"
}

// Collectors bundles the sources that make up a Snapshot.
type Collectors struct {
	System     SystemSource
	Containers ContainerSource
	Units      UnitSource
}

// Default returns collectors wired to this machine.
func Default() *Collectors {
	return &Collectors{
		System:     NewSystemCollector(),
		Containers: NewDockerCollector("/var/run/docker.sock"),
		Units:      NewSystemdCollector(SafeRunner{}),
	}
}

// Collect queries all sources at the same time and merges the results.
func (c *Collectors) Collect(ctx context.Context) Snapshot {
	snap := Snapshot{Time: time.Now(), Errors: map[string]error{}}

	var (
		wg sync.WaitGroup
		mu sync.Mutex // guards snap.Errors, the only thing goroutines share
	)
	fail := func(name string, err error) {
		mu.Lock()
		defer mu.Unlock()
		snap.Errors[name] = err
	}

	// Each goroutine writes to its own field of snap, so they never collide.
	if c.System != nil {
		wg.Add(1)
		go func() {
			defer wg.Done()
			v, err := c.System.Collect(ctx)
			if err != nil {
				fail("system", err)
				return
			}
			snap.System = v
		}()
	}
	if c.Containers != nil {
		wg.Add(1)
		go func() {
			defer wg.Done()
			v, err := c.Containers.Collect(ctx)
			if err != nil {
				fail("docker", err)
				return
			}
			snap.Containers = v
		}()
	}
	if c.Units != nil {
		wg.Add(1)
		go func() {
			defer wg.Done()
			v, err := c.Units.Collect(ctx)
			if err != nil {
				fail("systemd", err)
				return
			}
			snap.Units = v
		}()
	}

	wg.Wait()
	return snap
}
